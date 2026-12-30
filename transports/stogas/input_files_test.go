package stogas

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/tidwall/gjson"
)

func TestImagesHoldOneImageAndPreserveProviderPayload(t *testing.T) {
	for _, route := range []string{"chat/completions", "responses"} {
		for _, source := range []string{"https://example.invalid/image.png", "data:image/png;base64,aGVsbG8="} {
			t.Run(route+"/"+source, func(t *testing.T) {
				block := `{"type":"image_url","image_url":{"url":"` + source + `"}}`
				field := "messages"
				if route == "responses" {
					block = `{"type":"input_image","image_url":"` + source + `"}`
					field = "input"
				}
				resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/" + route, Body: []byte(`{"model":"provider:openai gpt-5.5","` + field + `":[{"role":"user","content":[` + block + `]}]}`)})
				if err != nil {
					t.Fatal(err)
				}
				if estimate, ok := resolved.EstimatedInputTokens(); !ok || estimate < catalog.ImageHoldTokens || estimate >= 2*catalog.ImageHoldTokens {
					t.Fatalf("a request with one image holds %d input tokens, want about %d", estimate, catalog.ImageHoldTokens)
				}
				if text, _ := resolved.InputTextBytes(); text != 0 {
					t.Fatalf("binary payload counted as %d text bytes", text)
				}
				files := resolved.InputFiles()
				if files.Count != 1 || source[0] == 'h' && files.URLs != 1 || source[0] == 'd' && files.InlineBytes != 5 {
					t.Fatalf("wrong attachment quantities: %+v", files)
				}
				state := NewState(resolved, "sk-test")
				if err := ValidateRequest(state); err != nil {
					t.Fatal(err)
				}
				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
				request, err := resolved.ToBifrost(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if err := PrepareProviderRequest(ctx, state, request); err != nil {
					t.Fatal(err)
				}
				resolved.ReleaseInput()
				body := preparedProviderBody(t, ctx)
				if !bytes.Contains(body, []byte(source)) {
					t.Fatal("provider payload lost or altered attachment")
				}
			})
		}
	}
}

// TestEveryModelGetsAnImageUnderTheTypeOfItsBytes sends a JPEG under each recorded type, in a message and in a
// tool's result, on every interface. Each provider gets it as image/jpeg, the one type under which all of them
// read it.
func TestEveryModelGetsAnImageUnderTheTypeOfItsBytes(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "openai/image-media-types")
	for _, provider := range []string{"openai", "claude", "gemini"} {
		answered(t, recorded, provider+": image/jpeg", http.StatusOK)
	}
	types, sent := regexp.MustCompile(`(?i)(image/[a-z*]+|application/octet-stream)(;charset=utf-8)?`), 0
	for name, exchange := range recorded {
		declared, ok := strings.CutPrefix(name, "openai: ")
		if !ok {
			continue
		}
		url := gjson.GetBytes(exchange.Request.Body, "input.0.content.0.image_url").String()
		_, payload, _ := strings.Cut(url, ",")
		chat, responses := `{"type":"image_url","image_url":{"url":"`+url+`"}}`, `{"type":"input_image","image_url":"`+url+`"}`
		claude := `{"type":"image","source":{"type":"base64","media_type":"` + declared + `","data":"` + payload + `"}}`
		for _, request := range []struct{ name, path, body string }{
			{"a message", "/v1/chat/completions", `"messages":[{"role":"user","content":[` + chat + `]}]`},
			{"a message", "/v1/responses", `"input":[{"role":"user","content":[` + responses + `]}]`},
			{"a message", "/v1/messages", `"max_tokens":100,"messages":[{"role":"user","content":[` + claude + `]}]`},
			{"a result", "/v1/chat/completions", `"messages":[{"role":"user","content":"Look."},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"look","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":[` + chat + `]}],"tools":[{"type":"function","function":{"name":"look"}}]`},
			{"a result", "/v1/responses", `"input":[{"role":"user","content":"Look."},{"type":"function_call","call_id":"call_1","name":"look","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":[` + responses + `]}],"tools":[{"type":"function","name":"look"}]`},
			{"a result", "/v1/messages", `"max_tokens":100,"messages":[{"role":"user","content":"Look."},{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"look","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[` + claude + `]}]}],"tools":[{"name":"look","input_schema":{"type":"object"}}]`},
		} {
			for _, deployment := range []string{
				"provider:openai gpt-5.5", "deployment:azure-gpt-5.6-sol", "deployment:anthropic-claude-haiku-5-5", "deployment:aws-claude-haiku-5-5",
				"deployment:google-ai-studio-gemini-4-hydrogen", "deployment:google-cloud-gemini-3.1-flash-lite",
			} {
				if request.path == "/v1/messages" && !strings.Contains(deployment, "claude") {
					continue
				}
				fields, _, _ := providerBody(t, request.path, `{"model":"`+deployment+`",`+request.body+`}`)
				body := encodeJSON(t, fields)
				if got := types.FindAllString(body, -1); strings.Count(body, payload) != 1 || !slices.Equal(got, []string{"image/jpeg"}) {
					t.Errorf("%s in %s to %s on %s: %d copies of the image as %q", declared, request.name, deployment, request.path, strings.Count(body, payload), got)
				}
				sent++
			}
		}
	}
	if sent != 7*(4*6+2*2) {
		t.Errorf("sent %d requests", sent)
	}
}

// TestMalformedAttachmentsAreRefused refuses an attachment that no provider can read, or that belongs to the other
// interface, with the part and what is wrong with it, whichever model the request goes to.
func TestMalformedAttachmentsAreRefused(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		file  = " requires exactly one of file_data, file_url and file_id"
		image = " requires exactly one of image_url and file_id"
		url   = " requires an HTTP(S) URL or base64 data URL"
		// The part's place stands at the percent sign, and otherwise first.
		missing = "Missing required parameter: '%"
		kind    = "Invalid type for '%"
	)
	for path, tests := range map[string]map[string]string{
		"/v1/chat/completions": {
			`{"type":"image_url"}`: missing + ".image_url'.",
			`{"type":"image_url","image_url":"https://example.com/a.png"}`: kind + ".image_url': expected an object, but got a string instead.",
			`{"type":"image_url","image_url":{"url":["a.png"]}}`:           kind + ".image_url.url': expected a string, but got an array instead.",
			`{"type":"image_url","image_url":{"detail":"high"}}`:           missing + ".image_url.url'.",
			`{"type":"image_url","image_url":{"url":""}}`:                  missing + ".image_url.url'.",
			`{"type":"image_url","image_url":{"file_id":"file-1"}}`:        missing + ".image_url.url'.",
			`{"type":"image_url","image_url":{"url":"iVBORw0KGgo="}}`:      url,
			`{"type":"image_url","image_url":{"url":"file:///tmp/a.png"}}`: url,
			`{"type":"file"}`:                             missing + ".file'.",
			`{"type":"file","file":"a.pdf"}`:              kind + ".file': expected an object, but got a string instead.",
			`{"type":"file","file":{"filename":"a.pdf"}}`: file,
			`{"type":"file","file":{"file_data":"data:application/pdf,JVBERi0xLjQK"}}`:                               " requires a data URL with a media type and base64, such as data:application/pdf;base64,JVBERi0xLjQK",
			`{"type":"file","file":{"file_type":"pdf/","file_data":"JVBERi0xLjQK"}}`:                                 " requires a media type in file_type, such as application/pdf",
			`{"type":"file","file":{"file_type":"text/csv","file_data":"data:application/pdf;base64,JVBERi0xLjQK"}}`: " has the file_type text/csv, but its data URL says application/pdf",
			`{"type":"video_url","video_url":{"url":" "}}`:                                                           url,
			`{"type":"input_audio","input_audio":"AAAA"}`:                                                            kind + ".input_audio': expected an object, but got a string instead.",
			`{"type":"input_audio","input_audio":{}}`:                                                                missing + ".input_audio.data'.",
			`{"type":"video_url","video_url":{"url":5}}`:                                                             kind + ".video_url.url': expected a string, but got an integer instead.",
			`{"type":"video_url","video_url":{"url":null}}`:                                                          missing + ".video_url.url'.",
		},
		"/v1/responses": {
			`{"type":"input_image"}`: image,
			`{"type":"input_image","image_url":"https://example.com/a.png","file_id":"file-1"}`: image,
			`{"type":"input_image","image_url":{"url":"https://example.com/a.png"}}`:            kind + ".image_url': expected a string, but got an object instead.",
			`{"type":"input_file","file_id":7}`:                                                 kind + ".file_id': expected a string, but got an integer instead.",
			`{"type":"input_video","video_url":""}`:                                             missing + ".video_url'.",
			`{"type":"input_image","image_url":"ftp://example.com/a.png"}`:                      url,
			`{"type":"input_file","filename":"a.pdf"}`:                                          file,
			`{"type":"input_file","file":{"file_data":"JVBERi0xLjQK"}}`:                         file,
			`{"type":"input_file","file_data":"JVBERi0xLjQK","file_id":"file-1"}`:               file,
		},
	} {
		for part, want := range tests {
			body, place := `"messages":[{"role":"user","content":[`+part+`]}]}`, "messages[0].content[0]"
			if path == "/v1/responses" {
				body, place = `"input":[{"role":"user","content":[`+part+`]}]}`, "input[0].content[0]"
			}
			if before, after, named := strings.Cut(want, "%"); named {
				want = before + place + after
			} else {
				want = place + want
			}
			for _, model := range []string{"openai-gpt-6-luna", "anthropic-claude-haiku-5-5", "google-cloud-gemini-3.8-flash"} {
				err := requestCheckError(t, path, `{"model":"deployment:`+model+`",`+body)
				if refusal := catalog.PublicError(err); err == nil || refusal.StatusCode != http.StatusBadRequest || refusal.Message != want {
					t.Errorf("%s, %s: %v, want %q", model, part, err, want)
				}
			}
		}
	}
}

func TestTextExtractionPrecedesASCIIAndRedaction(t *testing.T) {
	for _, route := range []string{"chat/completions", "responses"} {
		for _, tc := range []struct {
			name, processing, data   string
			ascii, reject, encrypted bool
		}{
			{"opt in", `"textExtraction":{"text":"always"}`, "aGVsbG8=", false, false, false},
			{"redaction after extraction", `"textExtraction":{"text":"always"},"redaction":{"customPattern":"hello"}`, "aGVsbG8=", false, false, false},
			{"encrypted redaction after extraction", `"textExtraction":{"text":"always"},"redaction":{"customPattern":"hello"}`, "aGVsbG8=", false, false, true},
			{"ASCII after extraction", `"textExtraction":{"text":"always"}`, "w6k=", true, true, false},
			{"opaque cannot bypass ASCII", `"textExtraction":{"text":"off"}`, "aGVsbG8=", true, true, false},
			{"opaque cannot bypass redaction", `"textExtraction":{"text":"off"},"redaction":{"customPattern":"hello"}`, "aGVsbG8=", false, true, false},
			{"auto before redaction", `"textExtraction":{"text":"auto"},"redaction":{"customPattern":"hello"}`, "aGVsbG8=", false, false, false},
			{"no extraction before redaction", `"redaction":{"customPattern":"hello"}`, "aGVsbG8=", false, true, false},
			{"another family's extraction before redaction", `"textExtraction":{"office":"always"},"redaction":{"customPattern":"hello"}`, "aGVsbG8=", false, true, false},
		} {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				ascii := "false"
				if tc.ascii {
					ascii = "true"
				}
				var source *policy.Source
				var err error
				if tc.encrypted {
					key, parseErr := customerkey.Parse("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
					if parseErr != nil {
						t.Fatal(parseErr)
					}
					defer key.Clear()
					// Independently generated with Node crypto for this organization and purpose.
					const envelope = `{"version":1,"keyId":"58da98ce208b741d140475026e9bcf4411bd5683175e6ca5eb2c57466d7df174fd3e660ec36167fec58656ff1873586aa42f10fa5d1b5f2e644bdc7ad60304c4","salt":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM","nonce":"BAQEBAQEBAQEBAQE","blob":"Ss-jz83_LE6i8oafV1ntHfxwC7H7pwLhMmtnt1V6KaTnX1Iy4yEg3yQ"}`
					document := []byte(`{"plugins":{"textExtraction":{"text":"always"},"redaction":{"encrypted":` + envelope + `}}}`)
					if _, missingErr := policy.OpenSource(document, "org-test", nil); missingErr == nil {
						t.Fatal("encrypted redaction accepted without key")
					}
					source, err = policy.OpenSource(document, "org-test", customerkey.Keys{"default": key})
				} else {
					source, err = policy.CompileSource([]byte(`{"plugins":{` + tc.processing + `},"input":{"asciiOnly":` + ascii + `}}`))
				}
				if err != nil {
					t.Fatal(err)
				}
				config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
				if err != nil {
					t.Fatal(err)
				}
				file := `"file_data":"data:text/plain;base64,` + tc.data + `","filename":"note.txt"`
				block, field := `{"type":"file","file":{`+file+`}}`, "messages"
				if route == "responses" {
					block, field = `{"type":"input_file",`+file+`}`, "input"
				}
				resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/" + route, Policy: config, Body: []byte(`{"model":"provider:openai gpt-5.5","` + field + `":[{"role":"user","content":[` + block + `]}]}`)})
				if tc.reject {
					if err == nil {
						t.Fatal("inspection policy bypassed")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if estimate, _ := resolved.EstimatedInputTokens(); estimate >= catalog.FileHoldTokens || !resolved.ShowsItsInput() {
					t.Fatalf("extracted text holds %d input tokens, as a file would", estimate)
				}
				if resolved.InputFiles().InlineBytes != 5 || resolved.InputFiles().Opaque != "" {
					t.Fatal("extracted file statistics incorrect")
				}
				state := NewState(resolved, "sk-test")
				if err := ValidateRequest(state); err != nil {
					t.Fatal(err)
				}
				if metrics := state.ProcessingMetrics.TextExtraction; metrics == nil || metrics.FilesExtracted != 1 {
					t.Fatalf("the record does not count the extracted file: %+v", metrics)
				}
				raw, err := json.Marshal(resolved.RawBody())
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(raw, []byte("base64")) || !bytes.Contains(raw, []byte("note.txt")) {
					t.Fatal("file was not replaced with text and its filename")
				}
				if strings.Contains(tc.processing, "customPattern") && bytes.Contains(raw, []byte("hello")) {
					t.Fatal("extracted text bypassed redaction")
				}
			})
		}
	}
}

func TestAProviderFileIDNeedsACustomersCredential(t *testing.T) {
	resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(`{"model":"provider:openai gpt-5.5","input":[{"role":"user","content":[{"type":"input_file","file_id":"file-owned-by-someone-else"}]}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	state := NewState(resolved, "sk-test")
	if err := ValidateRequest(state); err == nil || !strings.Contains(err.Error(), "BYOK") {
		t.Fatalf("file ID accepted without customer credential: %v", err)
	}
}

// customerOpenAICredential prepares a customer's own encrypted OpenAI
// credential, as the gateway does for each pair.
func customerOpenAICredential(t *testing.T) (*billing.KeyConfigSnapshot, *billing.PreparedCredential) {
	t.Helper()
	key, err := customerkey.Parse("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
	if err != nil {
		t.Fatal(err)
	}
	defer key.Clear()
	const id = "0198f4cc-6c25-7000-8000-000000000001"
	// Node crypto fixture: HKDF-SHA512 + AES-256-GCM, bound to org-test/byok/openai.
	const envelope = `{"version":1,"keyId":"58da98ce208b741d140475026e9bcf4411bd5683175e6ca5eb2c57466d7df174fd3e660ec36167fec58656ff1873586aa42f10fa5d1b5f2e644bdc7ad60304c4","salt":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","nonce":"CQkJCQkJCQkJCQkJ","blob":"fzd3VULCt0ow_RBCPBB56Dsqu7F7bLBpOitWdU7PKMd0BdGJSgM1"}`
	snapshot := &billing.KeyConfigSnapshot{
		Claims: &billing.APIKeyClaims{OrganizationID: "org-test"},
		Config: &policy.Config{}, EncryptionKeys: map[string]string{"default": key.ID()},
		Credentials: map[string][]billing.CredentialSelection{"openai": {{Mode: "encrypted", ID: id, Credential: &billing.CachedCredential{ID: id, OrganizationID: "org-test", Provider: "openai", Kind: "encrypted", Enabled: true, EncryptionKeyID: key.ID(), EncryptedSecret: envelope}}}},
	}
	prepared, err := (&billing.Service{}).PrepareCredential(snapshot, "openai", 0, customerkey.Keys{"default": key})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(prepared.Clear)
	return snapshot, prepared
}

// A file ID that the client uploaded with its own key reaches OpenAI, and holds what an image or a
// file holds whose size the request does not show.
func TestProviderFileIDsWithPreparedBYOK(t *testing.T) {
	_, prepared := customerOpenAICredential(t)
	for kind, tokens := range map[string]int{"input_file": catalog.FileHoldTokens, "input_image": catalog.ImageHoldTokens} {
		t.Run(kind, func(t *testing.T) {
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(`{"model":"provider:openai gpt-5.5","max_output_tokens":100,"input":[{"role":"user","content":[{"type":"` + kind + `","file_id":"file-customer-owned"}]}]}`)})
			if err != nil {
				t.Fatal(err)
			}
			// One dollar per token makes the expected hold independent of catalog prices.
			resolved.Deployment.Pricing = billing.Pricing{billing.MeterInputTokens: {billing.RatePerMillionTokens: "1000000"}, billing.MeterOutputTokens: {billing.RatePerMillionTokens: "1000000"}}
			state := NewState(resolved, "sk-test")
			state.PreparedCredential = prepared
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatal(err)
			}
			if input := heldInput(state); input < tokens || input >= tokens+1000 || state.Hold.EstimatedUpstreamCostUSD != strconv.Itoa(input+100) {
				t.Fatalf("held %d input tokens, want about %d: %+v", input, tokens, state.Hold)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
			request, err := resolved.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatal(err)
			}
			resolved.ReleaseInput()
			if !bytes.Contains(preparedProviderBody(t, ctx), []byte(`"file_id":"file-customer-owned"`)) {
				t.Fatal("provider lost file ID")
			}
		})
	}
}

func TestAnthropicAttachmentLoopHoldAndProviderToolCaps(t *testing.T) {
	// Files that fill the input limit of each deployment, however little the tools add.
	report := `{"type":"input_file","file_url":"https://example.invalid/report.pdf"}`
	reports := strings.Repeat(report+",", 24) + report
	for _, model := range []string{"provider:anthropic deployment:anthropic-claude-opus-5-fast-us", "provider:azure deployment:azure-claude-opus-4-8-v2"} {
		for _, tool := range []string{"web_search_20250305", "web_fetch_20250910"} {
			for _, tc := range []struct {
				name, cap, cache string
				perTool, want    int
			}{
				{"a lower cap of the request", `,"max_tool_calls":2`, "", 9, 2},
				{"a lower cap of the tool", `,"max_tool_calls":9`, "", 2, 2},
				{"matching caps", `,"max_tool_calls":2`, "", 2, 2},
				{"a cap of the request that Claude refuses", `,"max_tool_calls":0`, "", 2, 0},
				{"the tool's cap alone", "", "", 12, 12},
				{"cache with narrow cap", `,"max_tool_calls":2`, `,"cache_control":{"type":"ephemeral"}`, 2, 2},
			} {
				t.Run(model+"/"+tool+"/"+tc.name, func(t *testing.T) {
					raw := `{"model":"` + model + `","max_output_tokens":100,"input":[{"role":"user","content":[` + reports + `]}],"tools":[{"type":"` + tool + `","max_uses":` + strconv.Itoa(tc.perTool) + `} ]` + tc.cap + tc.cache + `}`
					resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(raw)})
					if err != nil {
						t.Fatal(err)
					}
					resolved.Deployment.Pricing = billing.Pricing{
						billing.MeterInputTokens:             {billing.RatePerMillionTokens: "1"},
						billing.MeterOutputTokens:            {billing.RatePerMillionTokens: "2"},
						billing.MeterCacheWrite5mInputTokens: {billing.RatePerMillionTokens: "1.25"},
						billing.MeterCachedInputTokens:       {billing.RatePerMillionTokens: "0.1"},
						meterAnthropicWebSearchCalls:         {billing.RatePerThousandCalls: "10"},
					}
					state := NewState(resolved, "sk-test")
					if err := ValidateRequest(state); err != nil {
						t.Fatal(err)
					}
					if err := state.Adapter.SanitizeRequest(state); err != nil {
						t.Fatal(err)
					}
					if err := state.Adapter.EstimateHold(state); err != nil {
						t.Fatal(err)
					}
					// The files fill each pass's input limit, and a pass follows each call that
					// the hold covers: the cap, or ten where it is above them or no cap.
					full := resolved.Deployment.MaxInputTokens
					held := min(10, tc.want)
					if held < 1 {
						held = 10
					}
					passes := 1 + min(9, held)
					if tc.cache != "" {
						if findMeter(state.Hold.Meters, billing.MeterCacheWrite5mInputTokens, strconv.Itoa(full)) == nil || findMeter(state.Hold.Meters, billing.MeterCachedInputTokens, strconv.Itoa(full*(passes-1))) == nil {
							t.Fatalf("enabled cache loop hold: %+v", state.Hold)
						}
					} else if findMeter(state.Hold.Meters, billing.MeterInputTokens, strconv.Itoa(full*passes)) == nil {
						t.Fatalf("uncached loop hold: %+v", state.Hold)
					}
					if strings.HasPrefix(tool, "web_search") && findMeter(state.Hold.Meters, meterAnthropicWebSearchCalls, strconv.Itoa(held)) == nil {
						t.Fatalf("wrong call allowance: %+v", state.Hold)
					}
					ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
					ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
					request, err := resolved.ToBifrost(ctx)
					if err != nil {
						t.Fatal(err)
					}
					if err := PrepareProviderRequest(ctx, state, request); err != nil {
						t.Fatal(err)
					}
					resolved.ReleaseInput()
					body := preparedProviderBody(t, ctx)
					var upstream struct {
						Tools []struct {
							Type    string `json:"type"`
							MaxUses *int   `json:"max_uses"`
						} `json:"tools"`
					}
					if err := json.Unmarshal(body, &upstream); err != nil {
						t.Fatal(err)
					}
					matched := false
					for _, native := range upstream.Tools {
						if strings.HasPrefix(native.Type, strings.Split(tool, "_20")[0]) {
							matched = true
							if native.MaxUses == nil || *native.MaxUses != tc.want {
								t.Fatalf("upstream max_uses=%v, want %d", native.MaxUses, tc.want)
							}
						}
					}
					if !matched {
						t.Fatal("upstream lost hosted tool")
					}
				})
			}
		}
	}
}

func TestNativeDocumentsPreserveProviderContent(t *testing.T) {
	for _, model := range []string{"provider:openai gpt-5.5", "provider:anthropic deployment:anthropic-claude-opus-5-fast-us"} {
		for _, route := range []string{"chat/completions", "responses"} {
			for _, file := range []struct{ name, fields, expected string }{
				{"PDF", `"file_data":"data:application/pdf;base64,JVBERi0xLjcK","filename":"note.pdf"`, "JVBERi0xLjcK"},
				{"PDF in file_url", `"file_url":"data:application/pdf;base64,JVBERi0xLjcK","filename":"note.pdf"`, "JVBERi0xLjcK"},
				{"URL", `"file_url":"https://example.invalid/document.pdf"`, "https://example.invalid/document.pdf"},
				{"URL in file_data", `"file_data":"https://example.invalid/document.pdf","filename":"document.pdf"`, "https://example.invalid/document.pdf"},
			} {
				t.Run(model+"/"+route+"/"+file.name, func(t *testing.T) {
					block, field := `{"type":"file","file":{`+file.fields+`}}`, "messages"
					if route == "responses" {
						block, field = `{"type":"input_file",`+file.fields+`}`, "input"
					}
					resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/" + route, Body: []byte(`{"model":"` + model + `","` + field + `":[{"role":"user","content":[` + block + `]}]}`)})
					// No OpenAI Chat deployment fetches a URL, so routing refuses one.
					if model == "provider:openai gpt-5.5" && route == "chat/completions" && strings.HasPrefix(file.name, "URL") {
						if catalog.PublicError(err).Code != catalog.AttachmentUnsupported {
							t.Fatalf("OpenAI Chat admitted a URL requiring gateway fetch: %v", err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					state := NewState(resolved, "sk-test")
					if err := ValidateRequest(state); err != nil {
						t.Fatal(err)
					}
					ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
					ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
					request, err := resolved.ToBifrost(ctx)
					if err != nil {
						t.Fatal(err)
					}
					if err := PrepareProviderRequest(ctx, state, request); err != nil {
						t.Fatal(err)
					}
					resolved.ReleaseInput()
					body := preparedProviderBody(t, ctx)
					if !bytes.Contains(body, []byte(file.expected)) {
						t.Fatal("provider document lost content")
					}
					if strings.HasPrefix(file.name, "PDF") && !bytes.Contains(body, []byte("application/pdf")) {
						t.Fatal("provider document lost MIME type")
					}
				})
			}
		}
	}
}

func TestNativeFileFormatsFollowSelectedRouteAfterTextExtraction(t *testing.T) {
	const (
		chatPart      = "messages[0].content[0]"
		responsesPart = "input[0].content[0]"
		subject       = " any deployment that this request can use"
		hint          = ". Set plugins.textExtraction.text to auto to send it as text"
		// text is "hello", and binary are bytes that no format's signature matches.
		text   = "aGVsbG8="
		binary = "AAECAwQ="
	)
	for _, tc := range []struct {
		name, model, route, mime, filename, payload string
		// mode is the policy's text extraction mode, or "" for no policy.
		mode string
		raw  bool
		// refusal is the error of a file that the model's one deployment cannot read.
		refusal string
	}{
		{"OpenAI Chat PDF", "deployment:openai-gpt-5.6-luna", "chat/completions", "application/pdf", "note.pdf", binary, "", false, ""},
		{"OpenAI Chat CSV", "deployment:openai-gpt-5.6-luna", "chat/completions", "text/csv", "note.csv", text, "", false, chatPart + " is text/csv, which is not supported by" + subject + hint},
		{"OpenAI Chat CSV where needed", "deployment:openai-gpt-5.6-luna", "chat/completions", "text/csv", "note.csv", text, "auto", false, ""},
		{"OpenAI Chat untyped source file", "deployment:openai-gpt-5.6-luna", "chat/completions", "", "main.rs", text, "off", true, chatPart + " has no media type, and its filename extension is not supported by" + subject + hint},
		{"OpenAI Chat extracted CSV", "deployment:openai-gpt-5.6-luna", "chat/completions", "text/csv", "note.csv", text, "always", false, ""},
		{"OpenAI Responses CSV", "deployment:openai-gpt-5.6-luna", "responses", "text/csv", "note.csv", text, "", false, ""},
		{"OpenAI Responses DOCX", "deployment:openai-gpt-5.6-luna", "responses", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "note.docx", binary, "", false, ""},
		{"OpenAI Responses unknown binary", "deployment:openai-gpt-5.6-luna", "responses", "application/x-unknown", "note.pdf", binary, "", false, responsesPart + " is application/x-unknown, which is not supported by" + subject},
		{"OpenAI raw PDF filename", "deployment:openai-gpt-5.6-luna", "chat/completions", "", "note.PDF", binary, "", true, ""},
		{"OpenAI unknown filename", "deployment:openai-gpt-5.6-luna", "responses", "", "note.unknown", binary, "", true, responsesPart + " has no media type, and its filename extension is not supported by" + subject},
		{"OpenAI octet-stream PDF filename", "deployment:openai-gpt-5.6-luna", "responses", "application/octet-stream", "note.pdf", binary, "", false, ""},
		{"Anthropic plain text", "deployment:anthropic-claude-opus-4-8", "responses", "text/plain", "note.txt", text, "", false, ""},
		{"Anthropic untyped raw binary", "deployment:anthropic-claude-opus-4-8", "responses", "", "note.txt", binary, "", true, responsesPart + " needs a base64 data URL that names its media type, such as application/pdf, for" + subject},
		{"Anthropic extracted CSV", "deployment:anthropic-claude-opus-4-8", "responses", "text/csv", "note.csv", text, "always", false, ""},
		{"Azure Responses PDF", "deployment:azure-gpt-5.6-luna", "responses", "application/pdf", "note.pdf", binary, "", false, ""},
		{"Azure PDF that only Responses read", "deployment:azure-gpt-5.6-luna", "chat/completions", "application/pdf", "note.pdf", binary, "", false, ""},
		{"Azure Chat PDF", "deployment:azure-gpt-5.6-luna route:azure-chat-completions", "chat/completions", "application/pdf", "note.pdf", binary, "", false, chatPart + " documents are not supported by" + subject},
		{"Azure extracted text", "deployment:azure-gpt-5.6-luna", "chat/completions", "text/plain", "note.txt", text, "always", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var config *policy.Config
			if tc.mode != "" {
				config = organizationPolicy(t, `{"plugins":{"textExtraction":{"text":"`+tc.mode+`"}}}`)
			}
			// A file that stays a file remains opaque: the gateway checks its type, and the
			// provider parses it and applies its size limits.
			data := tc.payload
			if !tc.raw {
				data = "data:" + tc.mime + ";base64," + data
			}
			file := `"file_data":"` + data + `","filename":"` + tc.filename + `"`
			block, field := `{"type":"file","file":{`+file+`}}`, "messages"
			if tc.route == "responses" {
				block, field = `{"type":"input_file",`+file+`}`, "input"
			}
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/" + tc.route, Policy: config, Body: []byte(`{"model":"` + tc.model + `","` + field + `":[{"role":"user","content":[` + block + `]}]}`)})
			// The model has one deployment, so routing refuses a file that it cannot read.
			if tc.refusal != "" {
				if public := catalog.PublicError(err); public.Code != catalog.AttachmentUnsupported || public.Message != tc.refusal {
					t.Fatalf("want %q: %v", tc.refusal, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			state := NewState(resolved, "sk-test")
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			// The gateway reads a text file, as a file or as extracted text, and holds its tokens.
			// Any other file holds the figure of a file of unknown length.
			estimate, _ := resolved.EstimatedInputTokens()
			if opaque := resolved.InputFiles().Opaque != ""; opaque != (tc.payload == binary) || opaque != (estimate >= catalog.FileHoldTokens) {
				t.Fatalf("opaque %v, hold %d", opaque, estimate)
			}
		})
	}
}

// A text file stays a file wherever the deployment reads plain text, declared as the provider
// reads it, and its name and type never decide that: source files reach a browser with no media
// type, and providers list few text types. Elsewhere it needs text extraction.
func TestTextFilesReachTheProviderAsItReadsThem(t *testing.T) {
	const (
		claude = "deployment:anthropic-claude-opus-4-8"
		openai = "deployment:openai-gpt-5.6-luna"
	)
	// claudeText is how Claude reads a text file: the source that Claude took for a CSV file in the
	// capture, which also shows that it refuses the file's own type and text in base64.
	var taken struct {
		Messages []struct {
			Content []struct {
				Source struct {
					Type      string `json:"type"`
					MediaType string `json:"media_type"`
				} `json:"source"`
			} `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(exchange(t, providerCapture(t, "aws/claude-document-sources"), "CSV as text/plain").Request.Body, &taken); err != nil {
		t.Fatal(err)
	}
	source := taken.Messages[0].Content[0].Source
	// Anthropic's own API and Azure take and refuse the same sources as Bedrock.
	for _, capture := range []string{"aws/claude-document-sources", "azure/claude-document-sources", "anthropic/claude-document-sources"} {
		for name, status := range map[string]int{
			"text/plain in base64": 400, "text/csv as text": 400, "Word file in base64": 400,
			"CSV as text/plain": 200, "PDF in base64": 200,
		} {
			if got := exchange(t, providerCapture(t, capture), name).Response.Status; got != status {
				t.Fatalf("%s %s: status %d, want %d", capture, name, got, status)
			}
		}
	}
	claudeText := `"source":{"type":"` + source.Type + `","media_type":"` + source.MediaType + `","data":"hello"}`
	for _, tc := range []struct {
		name, model, route, policy, file string
		// want is in the provider's request, and opaque whether the gateway could not read the file.
		want   string
		opaque bool
	}{
		{"Claude reads Markdown as plain text", claude, "responses", `{}`, `"file_data":"data:text/markdown;base64,aGVsbG8=","filename":"README.md"`, claudeText, false},
		{"Claude reads a type that core does not convert", claude, "chat/completions", `{}`, `"file_data":"data:application/toml;base64,aGVsbG8=","filename":"Cargo.toml"`, claudeText, false},
		{"Claude reads a source file with no type", claude, "responses", `{}`, `"file_data":"aGVsbG8=","filename":"main.rs"`, claudeText, false},
		{"Claude reads a source file that a browser calls binary", claude, "chat/completions", `{}`, `"file_data":"data:application/octet-stream;base64,aGVsbG8=","filename":"main.go"`, claudeText, false},
		{"Claude reads raw text with file_type", claude, "chat/completions", `{}`, `"file_data":"aGVsbG8=","file_type":"text/plain","filename":"note.txt"`, claudeText, false},
		{"auto keeps a file that Claude reads", claude, "responses", `{"plugins":{"textExtraction":{"text":"auto"}}}`, `"file_data":"data:text/x-python;base64,aGVsbG8=","filename":"main.py"`, claudeText, false},
		{"Claude reads UTF-16 as UTF-8", claude, "responses", `{}`, `"file_data":"data:text/csv;base64,//5oAGUAbABsAG8A","filename":"orders.csv"`, claudeText, false},
		{"Claude reads UTF-16 that says it is plain text", claude, "chat/completions", `{}`, `"file_data":"data:text/plain;base64,/v8AaABlAGwAbABv","filename":"note.txt"`, claudeText, false},
		{"OpenAI reads UTF-16 as UTF-8", openai, "responses", `{}`, `"file_data":"data:text/csv;base64,//5oAGUAbABsAG8A","filename":"orders.csv"`, `"file_data":"data:text/csv;base64,aGVsbG8="`, false},
		{"OpenAI Responses reads a type that it lists as it is", openai, "responses", `{}`, `"file_data":"data:text/csv;base64,aGVsbG8=","filename":"orders.csv"`, `"file_data":"data:text/csv;base64,aGVsbG8="`, false},
		{"OpenAI Responses reads a type that it does not list as plain text", openai, "responses", `{}`, `"file_data":"data:text/x-zig;base64,aGVsbG8=","filename":"main.zig"`, `"file_data":"data:text/plain;base64,aGVsbG8="`, false},
		// Core names the type of a file that names none, from its content.
		{"OpenAI Responses reads an extension that it lists", openai, "responses", `{}`, `"file_data":"aGVsbG8=","filename":"main.py"`, `"file_data":"data:text/plain;base64,aGVsbG8="`, false},
		{"OpenAI Responses reads an extension that it does not list", openai, "responses", `{}`, `"file_data":"aGVsbG8=","filename":"main.zig"`, `"file_data":"data:text/plain;base64,aGVsbG8="`, false},
		{"OpenAI Chat needs extraction", openai, "chat/completions", `{"plugins":{"textExtraction":{"text":"auto"}}}`, `"file_data":"data:text/csv;base64,aGVsbG8=","filename":"orders.csv"`, `"text":"orders.csv (text/csv)\nhello"`, false},
		{"extraction names a file with no type", openai, "chat/completions", `{"plugins":{"textExtraction":{"text":"auto"}}}`, `"file_data":"aGVsbG8=","filename":"main.rs"`, `"text":"main.rs\nhello"`, false},
		{"always extracts a file that the deployment reads", openai, "responses", `{"plugins":{"textExtraction":{"text":"always"}}}`, `"file_data":"aGVsbG8=","filename":"main.py"`, `"text":"main.py\nhello"`, false},
		// "café" in Latin-1 starts as text and is not UTF-8.
		{"text in another encoding with no type stays a file", openai, "responses", `{"plugins":{"textExtraction":{"text":"always"}}}`, `"file_data":"Y2Fm6Q==","filename":"note.txt"`, `"file_data":"data:text/plain;base64,Y2Fm6Q=="`, true},
		{"the provider decides on text in another encoding", openai, "responses", `{}`, `"file_data":"data:text/x-zig;base64,Y2Fm6Q==","filename":"main.zig"`, `"file_data":"data:text/plain;base64,Y2Fm6Q=="`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := organizationPolicy(t, tc.policy)
			block, field := `{"type":"file","file":{`+tc.file+`}}`, "messages"
			if tc.route == "responses" {
				block, field = `{"type":"input_file",`+tc.file+`}`, "input"
			}
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/" + tc.route, Policy: config, Body: []byte(`{"model":"` + tc.model + `","` + field + `":[{"role":"user","content":[` + block + `]}]}`)})
			if err != nil {
				t.Fatal(err)
			}
			estimate, _ := resolved.EstimatedInputTokens()
			if opaque := resolved.InputFiles().Opaque != ""; opaque != tc.opaque || opaque != (estimate >= catalog.FileHoldTokens) {
				t.Fatalf("opaque %v, hold %d", opaque, estimate)
			}
			state := NewState(resolved, "sk-test")
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolved.RequestType)
			request, err := resolved.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatal(err)
			}
			resolved.ReleaseInput()
			body := preparedProviderBody(t, ctx)
			if !bytes.Contains(body, []byte(tc.want)) {
				t.Fatalf("provider request lacks %s: %s", tc.want, body)
			}
		})
	}
}

// Claude gets a text file as text, so one in an encoding that nothing names has no form for it, on any interface.
func TestClaudeGetsNoTextInAnotherEncoding(t *testing.T) {
	const problem = " is not text in UTF-8, or in UTF-16 with a byte order mark, which the selected model requires"
	for path, tc := range map[string]struct{ content, place string }{
		"/v1/chat/completions": {`{"type":"file","file":{"file_data":"data:text/plain;base64,Y2Fm6Q=="}}`, "messages[0].content[0]"},
		"/v1/responses":        {`{"type":"input_file","file_data":"data:text/csv;base64,Y2Fm6Q=="}`, "input[0].content[0]"},
		"/v1/messages":         {`{"type":"document","source":{"type":"base64","media_type":"text/plain","data":"Y2Fm6Q=="}}`, "messages.0.content.0"},
	} {
		prompt := `"max_tokens":9,"messages"`
		if path == "/v1/responses" {
			prompt = `"input"`
		}
		err := requestCheckError(t, path, `{"model":"deployment:anthropic-claude-haiku-5-5",`+prompt+`:[{"role":"user","content":[`+tc.content+`]}]}`)
		if refusal := catalog.PublicError(err); err == nil || refusal.StatusCode != http.StatusBadRequest || refusal.Message != tc.place+problem || refusal.Param != tc.place {
			t.Errorf("%s: %d %q, param %q", path, refusal.StatusCode, refusal.Message, refusal.Param)
		}
	}
}

// Auto extraction turns a text file into prompt text where the selected deployment reads no text
// file, or where input checks must read it.
func TestAutoTextExtractionFollowsTheDeployment(t *testing.T) {
	for _, tc := range []struct {
		name, model, route, mime, policy string
		extracted                        bool
	}{
		{"Anthropic reads plain text", "deployment:anthropic-claude-opus-4-8", "responses", "text/plain", `{"plugins":{"textExtraction":{"text":"auto"}}}`, false},
		{"Anthropic reads CSV as plain text", "deployment:anthropic-claude-opus-4-8", "responses", "text/csv", `{"plugins":{"textExtraction":{"text":"auto"}}}`, false},
		{"OpenAI Responses reads CSV", "deployment:openai-gpt-5.6-luna", "responses", "text/csv", `{"plugins":{"textExtraction":{"text":"auto"}}}`, false},
		{"OpenAI Chat does not read CSV", "deployment:openai-gpt-5.6-luna", "chat/completions", "text/csv", `{"plugins":{"textExtraction":{"text":"auto"}}}`, true},
		{"input checks read the text", "deployment:openai-gpt-5.6-luna", "responses", "text/csv", `{"plugins":{"textExtraction":{"text":"auto"}},"input":{"asciiOnly":true}}`, true},
		{"redaction reads the text", "deployment:anthropic-claude-opus-4-8", "responses", "text/plain", `{"plugins":{"textExtraction":{"text":"auto"},"redaction":{"presets":["email_address"]}}}`, true},
		{"always", "deployment:anthropic-claude-opus-4-8", "responses", "text/plain", `{"plugins":{"textExtraction":{"text":"always"}}}`, true},
		{"a media type that is always extracted", "deployment:anthropic-claude-opus-4-8", "responses", "text/csv", `{"plugins":{"textExtraction":{"text":"auto","text/csv":"always"}}}`, true},
		{"another media type of the same policy", "deployment:anthropic-claude-opus-4-8", "responses", "text/plain", `{"plugins":{"textExtraction":{"text":"auto","text/csv":"always"}}}`, false},
		{"a media type alone", "deployment:openai-gpt-5.6-luna", "chat/completions", "text/csv", `{"plugins":{"textExtraction":{"text/csv":"auto"}}}`, true},
		{"a media type that stays a file in an extracted family", "deployment:openai-gpt-5.6-luna", "responses", "text/csv", `{"plugins":{"textExtraction":{"text":"always","text/csv":"auto"}}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := organizationPolicy(t, tc.policy)
			file := `"file_data":"data:` + tc.mime + `;base64,aGVsbG8=","filename":"note"`
			block, field := `{"type":"file","file":{`+file+`}}`, "messages"
			if tc.route == "responses" {
				block, field = `{"type":"input_file",`+file+`}`, "input"
			}
			body := []byte(`{"model":"` + tc.model + `","` + field + `":[{"role":"user","content":[` + block + `]}]}`)
			resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/" + tc.route, Policy: config, Body: body})
			if err != nil {
				t.Fatal(err)
			}
			// The name of a file counts as text, and extraction adds the file's text to it.
			if text, _ := resolved.InputTextBytes(); (text != len("note")) != tc.extracted || resolved.InputFiles().Count != 1 {
				t.Fatalf("%d text bytes, files %+v", text, resolved.InputFiles())
			}
			state := NewState(resolved, "sk-test")
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// heldInput is the input tokens that a state's hold reserves.
func heldInput(state *State) int {
	for _, meter := range state.Hold.Meters {
		if meter.MeterKey == billing.MeterInputTokens {
			quantity, _ := strconv.Atoi(meter.Quantity)
			return quantity
		}
	}
	return 0
}

// OpenAI bills audio as input tokens, 1,200 a minute, and a reply's input_tokens counts a clip by
// its length (capture openai/audio-understanding), so settlement prices audio from usage as it
// prices text. The gateway takes the requests that OpenAI took and refuses the ones that it
// refused: Chat's audio object on Responses, and audio for a model that reads none.
func TestOpenAIAudioOnResponsesIsCountedByItsLength(t *testing.T) {
	catalogtest.UseFallback(t)
	exchanges := providerCapture(t, "openai/audio-understanding")
	inputTokens := func(name string) int {
		usage := exchange(t, exchanges, name).responsesReply(t).Usage
		if usage == nil {
			t.Fatalf("%s has no usage", name)
		}
		return usage.InputTokens
	}
	text, short, long := inputTokens("text"), inputTokens("one second"), inputTokens("six seconds")
	if second := (long - short) / 5; short <= text || second < 19 || second > 21 {
		t.Fatalf("input tokens: text %d, one second %d, six seconds %d", text, short, long)
	}

	validate := func(name, model string) error {
		request := map[string]json.RawMessage{}
		if err := json.Unmarshal(exchange(t, exchanges, name).Request.Body, &request); err != nil {
			t.Fatal(err)
		}
		request["model"] = json.RawMessage(strconv.Quote(model))
		body, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: http.MethodPost, Path: "/v1/responses", Body: body})
		if err != nil {
			return err
		}
		state := testPair(resolution)
		return ValidateRequest(state)
	}
	for _, name := range []string{"text", "one second", "six seconds", "two clips"} {
		if err := validate(name, "deployment:openai-gpt-6.3-astra"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// OpenAI's Chat Completions take no audio for the model, so a client of theirs goes through
	// Responses, unless its request names the route that takes none.
	chat := `{"model":"deployment:openai-gpt-6.3-astra","messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"AAAA","format":"wav"}},{"type":"text","text":"What is this?"}]}]}`
	const heard = `[{"type":"message","role":"user","content":[{"type":"input_audio","audio_url":"data:audio/wav;base64,AAAA"},{"type":"input_text","text":"What is this?"}]}]`
	if sent, _, _ := providerBody(t, "/v1/chat/completions", chat); !sameJSON(t, sent["input"], []byte(heard)) {
		t.Errorf("Chat Completions audio became %s, want %s", sent["input"], heard)
	}
	named := strings.Replace(chat, "astra", "astra route:openai-chat-completions", 1)
	if _, err := catalog.ResolveRequest(catalog.RequestInput{Method: http.MethodPost, Path: "/v1/chat/completions", Body: []byte(named)}); err == nil || !strings.Contains(err.Error(), "audio input is not supported") {
		t.Errorf("audio on the Chat Completions route: %v", err)
	}
	for name, refusal := range map[string]struct{ model, words string }{
		"Chat Completions' audio object": {"deployment:openai-gpt-6.3-astra", "input[0].content[0] requires exactly one of audio_url and file_id"},
		"another model":                  {"deployment:openai-gpt-6-luna", "audio input is not supported"},
	} {
		if err := validate(name, refusal.model); err == nil || !strings.Contains(err.Error(), refusal.words) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
