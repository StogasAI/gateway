package stogas

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// Videos as clients write them, after OpenAI's guide (developers.openai.com/api/docs/guides/tools-video-understanding):
// one that the client reads for the model, by any name, and one that OpenAI reads, by the ID of its file.
const (
	clientVideo = `{"type":"input_video_reference","execution":"client","video_id":"clip"}`
	hostedVideo = `{"type":"input_video_reference","execution":"server","file_id":"file-1"}`

	videoAsk        = `{"role":"user","content":[{"type":"input_text","text":"What happens?"},` + clientVideo + `]}`
	hostedVideoAsk  = `{"role":"user","content":[` + hostedVideo + `,{"type":"input_text","text":"What happens?"}]}`
	videoProperties = `{"type":"video_metadata_call","id":"vmc_1","call_id":"call_1","execution":"client","video_id":"clip"}`
	videoIs         = `{"type":"video_metadata_call_output","call_id":"call_1","execution":"client","output":{"duration_seconds":12.5,"width":1280,"height":720,"source_fps":30,"has_audio":true}}`
	videoPiece      = `{"type":"video_read_call","id":"vrc_1","call_id":"call_2","status":"completed","execution":"client","video_id":"clip","start_seconds":0,"end_seconds":2,` +
		`"modalities":["frames","audio"],"frames":{"fps":1,"size":{"width":768,"height":432},"crop":{"x":0,"y":0,"width":640,"height":360}},"compression":0.5}`
	videoShows = `{"type":"video_read_call_output","call_id":"call_2","status":"completed","execution":"client","output":{` +
		`"frames":[{"timestamp_seconds":0,"image_url":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="},{"timestamp_seconds":1,"image_url":"https://example.com/1.png"}],` +
		`"audio":{"start_seconds":0,"audio_url":"data:audio/wav;base64,UklGRiQAAABXQVZF"},"prompt_cache_breakpoint":{"mode":"explicit"}}}`
	videoFailed = `{"type":"video_read_call_output","call_id":"call_2","status":"completed","execution":"client","output":"The clip has 12.5 seconds."}`
)

// videoRequest is a Responses request with the tool that reads videos, for a model filter.
func videoRequest(model, execution, input, more string) string {
	return `{"model":"` + model + `","input":[` + input + `],"tools":[{"type":"video_read","execution":"` + execution + `"}]` + more + `}`
}

// A video, and what was read of it, stands in the conversation. So it goes as the client wrote it to a model with OpenAI's
// video_read tool, also when another provider of the model comes first, and a request that no such model may serve is
// refused with the place of the video. The tool alone is an offer, which any other model goes without
// (TestEachBuiltInToolRunsOrIsNamed).
func TestAVideoGoesOnlyToAModelThatReadsVideos(t *testing.T) {
	catalogtest.UseFallback(t)
	// OpenAI is the last of the model's providers by name.
	openAILast := organizationPolicy(t, `{"routing":{"sort":[{"by":"provider.id"},{"by":"deployment.id"}]}}`)
	provider := func(body string) schemas.ModelProvider {
		t.Helper()
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: http.MethodPost, Path: "/v1/responses", Policy: openAILast, Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return resolution.Provider
	}
	if first := provider(`{"model":"gpt-6.3-astra","input":"hi"}`); first == "openai" {
		t.Fatal("OpenAI serves any request, so the cases below show nothing")
	}
	for _, test := range []struct{ name, execution, input, place string }{
		{"a video that the client reads", "client", videoAsk, "input[0].content[1]"},
		{"a video that OpenAI reads", "server", hostedVideoAsk, "input[0].content[0]"},
		{"a question about a video", "client", `{"role":"user","content":"hi"},` + videoProperties, "input[1]"},
		{"its properties alone", "client", videoIs, "input[0]"},
		{"a piece that the client returned", "client", videoShows, "input[0]"},
		{"a whole conversation", "client", videoAsk + "," + videoProperties + "," + videoIs + "," + videoPiece + "," + videoShows + "," + videoPiece + "," + videoFailed, "input[0].content[1]"},
	} {
		t.Run(test.name, func(t *testing.T) {
			sent, lost, err := servedRequest(t, "/v1/responses", videoRequest("deployment:openai-gpt-6.3-astra", test.execution, test.input, ""))
			if err != nil || len(lost) > 0 || gjson.Get(sent, "tools").Raw != `[{"type":"video_read","execution":"`+test.execution+`"}]` ||
				!sameJSON(t, []byte(gjson.Get(sent, "input").Raw), []byte("["+test.input+"]")) {
				t.Errorf("OpenAI gets %s without %v: %v", sent, lost, err)
			}
			if got := provider(videoRequest("gpt-6.3-astra", test.execution, test.input, "")); got != "openai" {
				t.Errorf("%s serves it", got)
			}
			for _, deployment := range []string{"openai-gpt-6-luna", "azure-gpt-6.3-astra", "google-cloud-gpt-6.3-astra", "aws-kimi-k3", "anthropic-claude-haiku-5-5", "google-ai-studio-gemini-3.8-flash"} {
				_, _, err := servedRequest(t, "/v1/responses", videoRequest("deployment:"+deployment, test.execution, test.input, ""))
				if refusal := catalog.PublicError(err); err == nil || refusal.StatusCode != http.StatusBadRequest || refusal.Code != "unsupported_tool" ||
					refusal.Param != test.place || !strings.Contains(refusal.Message, "video_read, which "+test.place+" asks for") {
					t.Errorf("%s: %+v", deployment, refusal)
				}
			}
		})
	}
	// A request can ask for the tool in each way that OpenAI and OpenRouter document.
	for _, choice := range []string{`{"type":"video_read"}`, `{"type":"allowed_tools","mode":"required","tools":[{"type":"video_read"}]}`, `"required"`} {
		sent, lost, err := servedRequest(t, "/v1/responses", videoRequest("deployment:openai-gpt-6.3-astra", "client", videoAsk, `,"tool_choice":`+choice+`,"max_tool_calls":4`))
		if err != nil || len(lost) > 0 || !sameJSON(t, []byte(gjson.Get(sent, "tool_choice").Raw), []byte(choice)) || gjson.Get(sent, "max_tool_calls").Int() != 4 {
			t.Errorf("tool_choice %s: OpenAI gets %s without %v: %v", choice, sent, lost, err)
		}
	}
}

// A video at OpenAI is a file of one account, whose content no policy can check. A video that the client reads is only a
// name, and what the client returns of it are images and audio like any other.
func TestPoliciesCheckAVideoAsTheAttachmentsThatItIs(t *testing.T) {
	catalogtest.UseFallback(t)
	const read = videoAsk + "," + videoPiece + "," + videoShows
	for _, test := range []struct {
		name, policy, execution, input, want string
		credentials                          []int
	}{
		{"one account", `{}`, "server", hostedVideoAsk, "", []int{0}},
		{"two accounts that could hold the file", `{}`, "server", hostedVideoAsk, "input[0].content[0] is a provider file ID, which only the credential of the account that holds the file can read, and this request can use 2 credentials; use a key with one credential for this model", []int{0, 1}},
		{"two accounts for a video of the client", `{}`, "client", read, "", []int{0, 1}},
		{"a check of text at OpenAI's video", `{"input":{"asciiOnly":true}}`, "server", hostedVideoAsk, "input[0].content[0] is an attachment, which input.asciiOnly cannot check", nil},
		{"a check of text at a video of the client", `{"input":{"asciiOnly":true}}`, "client", videoAsk, "", nil},
		{"a check of text at frames", `{"input":{"asciiOnly":true}}`, "client", read, "input[2].output.frames[0] is an attachment, which input.asciiOnly cannot check", nil},
		{"images alone at OpenAI's video", `{"input":{"mediaTypes":{"allow":["image/*"]}}}`, "server", hostedVideoAsk, "input[0].content[0] has no media type that input.mediaTypes can check; send it inline with its media type", nil},
		{"any video at OpenAI's video", `{"input":{"mediaTypes":{"allow":["video/*"]}}}`, "server", hostedVideoAsk, "", nil},
		{"images and audio at what the client read", `{"input":{"mediaTypes":{"allow":["image/*","audio/*"]}}}`, "client", read, "", nil},
		{"no audio at what the client read", `{"input":{"mediaTypes":{"deny":["audio/*"]}}}`, "client", read, "input[2].output.audio is audio/wav, which input.mediaTypes refuses", nil},
		{"no tool that the client runs", `{"routing":{"filter":"!('video_read' in request.clientTools)"}}`, "client", videoAsk, "leave no deployment for this request", nil},
		{"no such tool, and OpenAI reads", `{"routing":{"filter":"!('video_read' in request.clientTools)"}}`, "server", hostedVideoAsk, "", nil},
	} {
		input := catalog.RequestInput{Method: http.MethodPost, Path: "/v1/responses", Policy: organizationPolicy(t, test.policy),
			Body: []byte(videoRequest("deployment:openai-gpt-6.3-astra", test.execution, test.input, ""))}
		if test.credentials != nil {
			input.AvailableCredentials = map[string][]int{"openai": test.credentials}
		}
		_, err := catalog.ResolveRequest(input)
		if (err == nil) != (test.want == "") || err != nil && !strings.Contains(catalog.PublicError(err).Message, test.want) {
			t.Errorf("%s: %v, want %q", test.name, err, test.want)
		}
	}
	state, err := recordedState(t, "/v1/responses", map[string]json.RawMessage{"model": json.RawMessage(`"deployment:openai-gpt-6.3-astra"`), "input": json.RawMessage("[" + hostedVideoAsk + "]")})
	if err != nil {
		t.Fatal(err)
	}
	state.PreparedCredential = nil // An account of ours holds no customer's file.
	if err := ValidateRequest(state); err == nil || !strings.Contains(err.Error(), "only a BYOK credential can read") {
		t.Errorf("our own credential: %v", err)
	}
}

// OpenAI reads a video within its reply, and a video of the client ends the reply until the client answers. The record
// counts and names each call so, although the event that starts a call does not say yet who runs it (capture
// openai/video-read).
func TestTheRecordSaysWhoReadsAVideo(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "openai/video-read")
	checked := func(exchange providerExchange) *State {
		t.Helper()
		var request map[string]json.RawMessage
		decodeExactly(t, exchange.Request.Body, &request)
		request["model"] = json.RawMessage(`"deployment:openai-gpt-6.3-astra"`)
		state, err := recordedState(t, "/v1/responses", request)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	check := func(name string, state *State, client bool, count int) {
		t.Helper()
		reply := state.reply
		calls := reply.loggedToolCalls()
		if len(calls) != count || slices.ContainsFunc(calls, func(call billing.ToolCallInput) bool {
			return call.Type != "video_read_call" || (call.CallID != "") != client
		}) ||
			client && (reply.clientCalls() != count || reply.hostedCalls != 0) || !client && (reply.hostedCalls != count || reply.clientCalls() != 0) {
			t.Errorf("%s: logged %+v, %d calls of the client and %d of the provider", name, calls, reply.clientCalls(), reply.hostedCalls)
		}
	}
	hosted, first := exchange(t, recorded, "a video that OpenAI reads"), exchange(t, recorded, "a video that the client reads, request 1")

	state := checked(first)
	if err := state.reply.readResponses(first.responsesReply(t)); err != nil {
		t.Fatal(err)
	}
	check("the client reads", state, true, 1)

	state = checked(hosted)
	if err := replayLocalToolStream(state, hosted.responsesStream(t)); err != nil {
		t.Fatal(err)
	}
	check("OpenAI reads", state, false, 1)

	asks := changedStream(t, hosted, func(item map[string]any) {
		if item["execution"] != nil {
			item["execution"] = "client"
		}
	})
	state = checked(first)
	if err := replayLocalToolStream(state, asks[:3]); err != nil {
		t.Fatal(err)
	}
	check("a stream that ends before the call says who reads", state, true, 0)
	if err := replayLocalToolStream(state, asks[:4]); err != nil {
		t.Fatal(err)
	}
	check("the client reads, streamed", state, true, 1)
	if started, ended := responsesEventOutput(asks[2]), responsesEventOutput(asks[3]); started != stepOutput || ended != answerOutput {
		t.Errorf("a call that waits for the client is output of the kinds %d and %d", started, ended)
	}
}

// A reply that waits for the client has no document yet, so none is checked or repaired. A call that the provider ran
// stands before the model's answer, which is.
func TestOnlyACallThatWaitsForTheClientEndsAReplyBeforeItsDocument(t *testing.T) {
	const container = `"environment":{"type":"container_reference","container_id":"cntr_1"}`
	const fenced = "```json\n{\"n\":4}\n```"
	for call, waits := range map[string]bool{
		`{"type":"function_call","call_id":"call_1","name":"look","arguments":"{}"}`:                           true,
		`{"type":"custom_tool_call","call_id":"call_1","name":"patch","input":"a"}`:                            true,
		`{"type":"shell_call","call_id":"call_1","action":{"commands":["ls"]},"environment":{"type":"local"}}`: true,
		`{"type":"shell_call","call_id":"call_1","action":{"commands":["ls"]},` + container + `}`:              false,
		`{"type":"shell_call_output","call_id":"call_1","output":[]}`:                                          false,
		`{"type":"apply_patch_call","call_id":"call_1","operation":{"type":"delete_file","path":"a"}}`:         true,
		`{"type":"computer_call","call_id":"call_1","actions":[{"type":"screenshot"}]}`:                        true,
		`{"type":"tool_search_call","call_id":"call_1","execution":"client","arguments":{}}`:                   true,
		`{"type":"tool_search_call","execution":"server","arguments":{}}`:                                      false,
		videoProperties: true, videoPiece: true, videoShows: false,
		strings.ReplaceAll(videoProperties, "client", "server"):                                                    false,
		strings.ReplaceAll(videoPiece, "client", "server"):                                                         false,
		`{"type":"mcp_approval_request","id":"mcpr_1","server_label":"wiki","name":"search","arguments":"{}"}`:     true,
		`{"type":"mcp_call","id":"mcp_1","server_label":"wiki","name":"search","arguments":"{}","output":"found"}`: false,
		`{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"a"}}`:       false,
		`{"type":"nap_call","id":"nap_1","call_id":"call_1"}`:                                                      true,
		`{"type":"nap_call","id":"nap_1"}`:                                                                         false,
		`{"type":"nap_call_output","id":"nap_2","call_id":"call_1"}`:                                               false,
	} {
		state := resolvedResponseValidationState(t, `{"model":"provider:openai gpt-5.5","input":"hi","plugins":[{"id":"response-healing"}],`+
			`"text":{"format":{"type":"json_schema","name":"answer","schema":{"type":"object","properties":{"n":{"type":"integer"}},"required":["n"]}}}}`)
		state.Resolution.RequestType = schemas.ResponsesRequest
		var item schemas.ResponsesMessage
		decodeExactly(t, []byte(call), &item)
		reply := validUnaryResponsesProviderResponse("resp_1")
		reply.Status = schemas.Ptr(schemas.ResponsesResponseStatusCompleted)
		reply.Output = []schemas.ResponsesMessage{item, responsesMessageItem("msg_1", responsesText(fenced))}
		if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ResponsesResponse: reply}, nil); err != nil {
			t.Fatalf("%s: %v", call, err)
		}
		checks := strings.Join(strings.Fields(checkMeters(state))[2:], " ")
		healed := *HealReply(state, state.Response, nil).ResponsesResponse.Output[1].Content.ContentBlocks[0].Text
		if want := map[bool]string{true: "- -", false: "1 1"}[waits]; checks != want || (healed == fenced) != waits {
			t.Errorf("%s: %s documents checked and invalid, want %s, and the client gets %q", call, checks, want, healed)
		}
	}
}
