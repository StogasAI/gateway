package catalog

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction/redactionconfig"
)

// The first deployment in the order is the one that cannot read the part, and the policy allows
// one pair, so a request reaches the second deployment only where routing skips the first.
func TestRoutingSkipsDeploymentsThatCannotReadTheAttachments(t *testing.T) {
	const (
		pdf   = `"data:application/pdf;base64,JVBERi0xLjcK"`
		text  = `"data:text/plain;base64,aGVsbG8="`
		image = `"data:image/png;base64,iVBORw0KGgo="`
		video = `"data:video/mp4;base64,AAAAIGZ0eXA="`

		wordType = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	)
	document, err := os.ReadFile("../inputfiles/testdata/office/report.docx")
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(document)
	word := `"data:` + wordType + `;base64,` + encoded + `"`
	invoice, err := os.ReadFile("../inputfiles/testdata/pdf/invoice.pdf")
	if err != nil {
		t.Fatal(err)
	}
	readablePDF := `"data:application/pdf;base64,` + base64.StdEncoding.EncodeToString(invoice) + `"`
	off, auto, always := policy.TextExtractionOff, policy.TextExtractionAuto, policy.TextExtractionAlways
	chatFile := func(data string) string {
		return `{"type":"file","file":{"filename":"a","file_data":` + data + `}}`
	}
	responsesFile := func(data string) string {
		return `{"type":"input_file","filename":"a","file_data":` + data + `}`
	}
	gpt := []string{"azure-gpt-5.6-sol", "openai-gpt-5.6-sol"}
	claude := []string{"aws-claude-fable-5-1", "aws-claude-fable-5-1-anthropic-hosted"}
	gemini := []string{"google-cloud-gemini-3.8-flash", "google-cloud-gemini-3.8-flash-eu"}
	for _, tc := range []struct {
		name, model, path, part, want, wantErr string
		order                                  []string
		// textOnly leaves the first deployment text only, and audio gives the second audio.
		textOnly, audio bool
		// extraction is the policy's text extraction, or nil for a policy that sets none.
		extraction policy.TextExtraction
	}{
		{name: "chat text", part: `{"type":"text","text":"hello"}`, want: gpt[0]},
		{name: "chat PDF", part: chatFile(pdf), want: gpt[1]},
		{name: "chat PDF with extraction where needed", part: chatFile(readablePDF), want: gpt[0], extraction: policy.TextExtraction{"pdf": auto}},
		{name: "chat PDF with Office extraction alone", part: chatFile(readablePDF), want: gpt[1], extraction: policy.TextExtraction{"office": always}},
		{name: "chat PDF whose media type is off in its family", part: chatFile(readablePDF), want: gpt[1], extraction: policy.TextExtraction{"pdf": always, "application/pdf": off}},
		{name: "chat image", part: `{"type":"image_url","image_url":{"url":` + image + `}}`, want: gpt[0]},
		{name: "chat image without the modality", part: `{"type":"image_url","image_url":{"url":` + image + `}}`, want: gpt[1], textOnly: true},
		{name: "chat audio", part: `{"type":"input_audio","input_audio":{"data":"AAAA","format":"wav"}}`, want: gpt[1], textOnly: true, audio: true},
		{name: "chat audio that no candidate reads", part: `{"type":"input_audio","input_audio":{"data":"AAAA","format":"wav"}}`, wantErr: "messages[0].content[1]: audio input is not supported by any deployment that this request can use.", textOnly: true},
		{name: "responses audio", path: "/v1/responses", part: `{"type":"input_audio","audio_url":"data:audio/wav;base64,AAAA"}`, want: gpt[1], textOnly: true, audio: true},
		{name: "responses audio by file ID", path: "/v1/responses", part: `{"type":"input_audio","file_id":"file-1"}`, want: gpt[1], textOnly: true, audio: true},
		{name: "responses audio for a model that reads none", model: "claude-fable-5-1", order: claude, path: "/v1/responses", part: `{"type":"input_audio","audio_url":"data:audio/wav;base64,AAAA"}`, wantErr: "input[0].content[1]: audio input is not supported by any deployment that this request can use."},
		{name: "responses audio through Chat Completions", model: "gemini-3.8-flash", order: gemini, path: "/v1/responses", part: `{"type":"input_audio","audio_url":"data:audio/wav;base64,AAAA"}`, want: gemini[1], textOnly: true, audio: true},
		{name: "responses audio by file ID through Chat Completions", model: "gemini-3.8-flash", order: gemini, path: "/v1/responses", part: `{"type":"input_audio","file_id":"file-1"}`, wantErr: "'input[0].content[1]' is not supported on deployment google-cloud-gemini-3.8-flash. Remove it, or choose another deployment."},
		{name: "responses audio by URL through Chat Completions", model: "gemini-3.8-flash", order: gemini, path: "/v1/responses", part: `{"type":"input_audio","audio_url":"https://example.com/a.wav"}`, wantErr: "'input[0].content[1]' is not supported on deployment google-cloud-gemini-3.8-flash. Remove it, or choose another deployment."},
		{name: "raw samples through Chat Completions", model: "gemini-3.8-flash", order: gemini, path: "/v1/responses", part: `{"type":"input_audio","audio_url":"data:audio/pcm;base64,AAAA","format":{"type":"audio/pcm","sample_rate":16000}}`, wantErr: "'input[0].content[1]' is not supported on deployment google-cloud-gemini-3.8-flash. Remove it, or choose another deployment."},
		{name: "raw samples without a format through Chat Completions", model: "gemini-3.8-flash", order: gemini, path: "/v1/responses", part: `{"type":"input_audio","audio_url":"data:Audio/PCM;base64,AAAA"}`, wantErr: "'input[0].content[1]' is not supported on deployment google-cloud-gemini-3.8-flash. Remove it, or choose another deployment."},
		{name: "a video in a file", model: "gemini-3.8-flash", order: gemini, part: chatFile(video), want: gemini[1], textOnly: true},
		{name: "a video in a file whose name alone tells it", model: "gemini-3.8-flash", order: gemini, part: `{"type":"file","file":{"filename":"a.mp4","file_data":"AAAAIGZ0eXA="}}`, want: gemini[1], textOnly: true},
		{name: "a binary file whose name tells a video", model: "gemini-3.8-flash", order: gemini, path: "/v1/responses", part: `{"type":"input_file","filename":"a.mov","file_data":"data:application/octet-stream;base64,AAAAIGZ0eXA="}`, want: gemini[1], textOnly: true},
		{name: "audio in a file", model: "gemini-3.8-flash", order: gemini, path: "/v1/responses", part: responsesFile(`"data:audio/mpeg;base64,SUQz"`), want: gemini[1], textOnly: true},
		{name: "an image in a file", model: "gemini-3.8-flash", order: gemini, part: chatFile(image), want: gemini[1], textOnly: true},
		{name: "a PDF for a model without media", model: "gemini-3.8-flash", order: gemini, part: chatFile(pdf), want: gemini[0], textOnly: true},
		{name: "a file of an unknown type", model: "gemini-3.8-flash", order: gemini, part: `{"type":"file","file":{"filename":"a.bin","file_data":"data:application/octet-stream;base64,AAAA"}}`, wantErr: "'messages[0].content[1]' has no media type, and its filename extension is not supported by any deployment that this request can use."},
		{name: "a file of a type that Gemini does not read", model: "gemini-3.8-flash", order: gemini, part: chatFile(`"data:application/zip;base64,UEsDBA=="`), wantErr: "'messages[0].content[1]' is application/zip, which is not supported by any deployment that this request can use."},
		{name: "a file whose base64 names a type beside its data URL", model: "gemini-3.8-flash", order: gemini, part: `{"type":"file","file":{"file_type":"video/webm","file_data":` + video + `}}`, wantErr: "'messages[0].content[1]' has the 'file_type' video/webm, but its data URL declares video/mp4."},
		{name: "a URL of an invalid type", model: "gemini-3.8-flash", order: gemini, part: `{"type":"file","file":{"file_url":"https://example.com/a","file_type":"pdf/"}}`, wantErr: "'messages[0].content[1]' requires a media type in 'file_type', such as application/pdf."},
		{name: "a video for a model that reads none", part: chatFile(video), wantErr: "messages[0].content[1]: video input is not supported by any deployment that this request can use."},
		{name: "a video part", model: "gemini-3.8-flash", order: gemini, part: `{"type":"video_url","video_url":{"url":` + video + `}}`, want: gemini[1], textOnly: true},
		{name: "a video part of Responses", model: "gemini-3.8-flash", order: gemini, path: "/v1/responses", part: `{"type":"input_video","video_url":` + video + `}`, want: gemini[1], textOnly: true},
		{name: "a linked video for a model that reads none", part: `{"type":"video_url","video_url":{"url":"https://example.com/a"}}`, wantErr: "messages[0].content[1]: video input is not supported by any deployment that this request can use."},
		{name: "a linked video of Responses for Claude", model: "claude-fable-5-1", order: claude, path: "/v1/responses", part: `{"type":"input_video","video_url":"https://example.com/a"}`, wantErr: "input[0].content[1]: video input is not supported by any deployment that this request can use."},
		{name: "an image by its ID at a provider, for Claude", model: "claude-fable-5-1", order: claude, path: "/v1/responses", part: `{"type":"input_image","file_id":"file-1"}`, want: claude[1]},
		{name: "an image by its ID at a provider, for Claude that AWS runs", model: "claude-fable-5-1", order: claude[:1], path: "/v1/responses", part: `{"type":"input_image","file_id":"file-1"}`, wantErr: "input[0].content[1]: file IDs are not supported by any deployment that this request can use."},
		{name: "a file whose type stands beside it, for GPT", part: `{"type":"file","file":{"filename":"a","file_type":"application/pdf","file_data":"JVBERi0xLjcK"}}`, wantErr: "messages[0].content[1]: 'file_type' is not supported by any deployment that this request can use. Name the media type in a base64 data URL."},
		{name: "a file URL that names a video, for Claude", model: "claude-fable-5-1", order: claude, path: "/v1/responses", part: `{"type":"input_file","file_url":"https://example.com/a.mp4"}`, wantErr: "input[0].content[1]: video input is not supported by any deployment that this request can use."},
		{name: "a video for Claude", model: "claude-fable-5-1", order: claude, part: chatFile(video), wantErr: "messages[0].content[1]: video input is not supported by any deployment that this request can use."},
		{name: "chat file URL", part: `{"type":"file","file":{"file_url":"https://example.com/a.pdf"}}`, wantErr: "messages[0].content[1]: file URLs in Chat Completions are not supported by any deployment that this request can use. Send the file in 'file_data', or use the Responses API."},
		{name: "responses PDF", path: "/v1/responses", part: responsesFile(pdf), want: gpt[0]},
		{name: "responses text file", path: "/v1/responses", part: responsesFile(text), want: gpt[1]},
		{name: "responses text file with extraction off", path: "/v1/responses", part: responsesFile(text), want: gpt[1], extraction: policy.TextExtraction{"text": off}},
		{name: "responses text file with extraction where needed", path: "/v1/responses", part: responsesFile(text), want: gpt[0], extraction: policy.TextExtraction{"text": auto}},
		{name: "responses text file with extraction", path: "/v1/responses", part: responsesFile(text), want: gpt[0], extraction: policy.TextExtraction{"text": always}},
		{name: "responses Word file", path: "/v1/responses", part: responsesFile(word), want: gpt[1]},
		{name: "responses Word file with extraction where needed", path: "/v1/responses", part: responsesFile(word), want: gpt[0], extraction: policy.TextExtraction{"office": auto}},
		{name: "chat Word file", part: chatFile(word), wantErr: "'messages[0].content[1]' is " + wordType + ", which is not supported by openai-gpt-5.6-sol. To send it as text, set textExtraction.office to \"auto\" in a policy."},
		{name: "chat Word file with text extraction alone", part: chatFile(word), wantErr: "To send it as text, set textExtraction.office to \"auto\" in a policy.", extraction: policy.TextExtraction{"text": always}},
		{name: "chat Word file with extraction where needed", part: chatFile(word), want: gpt[0], extraction: policy.TextExtraction{"office": auto}},
		{name: "chat Word file with its media type extracted", part: chatFile(word), want: gpt[0], extraction: policy.TextExtraction{wordType: auto}},
		{name: "chat Word file whose media type is off in its family", part: chatFile(word), wantErr: "To send it as text, set textExtraction." + wordType + " to \"auto\" in a policy.", extraction: policy.TextExtraction{"office": always, wordType: off}},
		{name: "chat Word file with another media type extracted", part: chatFile(word), wantErr: "To send it as text, set textExtraction.office to \"auto\" in a policy.", extraction: policy.TextExtraction{"application/vnd.oasis.opendocument.text": always}},
		{name: "chat Word file named by its extension, with its media type extracted", part: `{"type":"file","file":{"filename":"a.docx","file_data":"data:application/octet-stream;base64,` + encoded + `"}}`, want: gpt[0], extraction: policy.TextExtraction{wordType: auto}},
		{name: "chat Word file named by its extension", part: `{"type":"file","file":{"filename":"a.docx","file_data":"data:application/octet-stream;base64,` + encoded + `"}}`, want: gpt[0], extraction: policy.TextExtraction{"office": auto}},
		{name: "responses image without the modality", path: "/v1/responses", part: `{"type":"input_image","image_url":` + image + `}`, want: gpt[1], textOnly: true},
		{name: "two sources go to the checks", path: "/v1/responses", part: `{"type":"input_file","file_data":` + text + `,"file_url":"https://example.com/a.txt"}`, wantErr: "'input[0].content[1]' requires exactly one of 'file_data', 'file_url' and 'file_id'."},
		{name: "image URL where AWS runs Claude", model: "claude-fable-5-1", order: claude, part: `{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}`, want: claude[1]},
		{name: "inline image where AWS runs Claude", model: "claude-fable-5-1", order: claude, part: `{"type":"image_url","image_url":{"url":` + image + `}}`, want: claude[0]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := loadTestCatalog(t)
			model, order, path := tc.model, tc.order, tc.path
			if model == "" {
				model, order = "gpt-5.6-sol", gpt
			}
			if path == "" {
				path = "/v1/chat/completions"
			}
			setModalities := func(id string, modalities ...string) {
				deployment := snap.graph.Deployments[id]
				for routeID, route := range deployment.Routes {
					route.InputModalities = modalities
					deployment.Routes[routeID] = route
				}
			}
			if tc.textOnly {
				setModalities(order[0], "text")
			}
			if tc.audio {
				setModalities(order[1], "text", "image", "audio")
			}
			config := policyConfig(1)
			config.Routing.Nodes = allowDeployments(order...)
			config.Routing.Query = orderedQuery(t, "", order...)
			if tc.extraction != nil {
				config.Processing = &policy.Processing{TextExtraction: tc.extraction}
			}
			messages, part := `"messages":[{"role":"user","content":[{"type":"text","text":"read this"},`+tc.part+`]}]`, "messages[0].content[1]"
			if path == "/v1/responses" {
				messages, part = `"input":[{"role":"user","content":[{"type":"input_text","text":"read this"},`+tc.part+`]}]`, "input[0].content[1]"
			}
			var checked []schemas.ModelProvider
			resolved, err := ResolveRequest(RequestInput{
				Body: []byte(`{"model":"` + model + `",` + messages + `}`), Path: path, Policy: config,
				CheckCandidate: func(provider schemas.ModelProvider, _ int, _ Deployment) error {
					checked = append(checked, provider)
					return nil
				},
			})
			if tc.wantErr != "" {
				if public := PublicError(err); err == nil || !strings.Contains(err.Error(), tc.wantErr) || public.StatusCode != 400 || !strings.HasPrefix(public.Param, part) {
					t.Fatalf("want an error with %q about %s: resolved=%v error=%v about %s", tc.wantErr, part, resolved, err, public.Param)
				}
				return
			}
			if err != nil || resolved.Deployment.ID != tc.want || len(checked) != 1 {
				t.Fatalf("want %s: resolved=%v checked=%v error=%v", tc.want, resolved, checked, err)
			}
		})
	}
}

// Where no candidate can read a part, routing refuses the request before it prepares a
// credential, with each reason that the candidates give and the deployments that give it.
func TestRoutingRefusesAnAttachmentThatNoCandidateCanRead(t *testing.T) {
	snap := loadTestCatalog(t)
	routes := snap.graph.Deployments["openai-gpt-5.6-sol"].Routes
	route := routes["openai-chat-completions"]
	route.DocumentFormats = DocumentFormats{MediaTypes: []string{"text/plain"}, Extensions: []string{".txt"}}
	routes["openai-chat-completions"] = route
	config := policyConfig(3)
	config.Routing.Nodes = allowDeployments("azure-gpt-5.6-sol", "openai-gpt-5.6-sol")
	checks := 0
	_, err := ResolveRequest(RequestInput{
		Body: []byte(`{"model":"gpt-5.6-sol","messages":[{"role":"user","content":[{"type":"text","text":"x"},{"type":"file","file":{"file_data":"data:application/pdf;base64,JVBERi0xLjcK"}}]}]}`),
		Path: "/v1/chat/completions", Policy: config,
		CheckCandidate: func(schemas.ModelProvider, int, Deployment) error { checks++; return nil },
	})
	public := PublicError(err)
	if public.StatusCode != 400 || checks != 0 || public.Message != "messages[0].content[1]: documents are not supported by azure-gpt-5.6-sol. 'messages[0].content[1]' is application/pdf, which is not supported by openai-gpt-5.6-sol. To send it as text, set textExtraction.pdf to \"auto\" in a policy." ||
		public.Code != AttachmentUnsupported || public.Param != "messages[0].content[1]" {
		t.Fatalf("the request was not refused before credential preparation: %+v, %d", public, checks)
	}
}

// Provider file IDs resolve only through a customer's own credential, and only where one such
// credential can serve the request, since a file ID names a file in one account. A Stogas
// credential leaves without using the request's one pair, even where it shares the customer
// credential's policy, and refusals come before any credential is prepared.
func TestRoutingSendsProviderFileIDsOnlyThroughCustomerCredentials(t *testing.T) {
	// Stogas serves this deployment with its own account too, so its credentials reach it.
	loadTestCatalog(t).graph.Deployments["openai-gpt-5.6-sol"].StogasManaged = true
	const (
		part   = "input[0].content[1]"
		shared = "'" + part + "' is a file of one provider account, but this request can use "
	)
	for _, tc := range []struct {
		name, model string
		// credentials are the key's credentials by provider, and byok marks the customer's own.
		credentials map[string][]int
		byok        map[string][]bool
		want        int
		wantErr     string
	}{
		{name: "a customer credential after a Stogas one", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1}},
			byok: map[string][]bool{"openai": {false, true}}, want: 1},
		{name: "Stogas credentials only", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1}},
			byok: map[string][]bool{"openai": {false, false}}, wantErr: "'" + part + "' is a provider file ID. File IDs work only with your own provider credentials."},
		{name: "two customer credentials of a provider", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1}},
			byok: map[string][]bool{"openai": {true, true}}, wantErr: shared + "2 credentials. Use an API key with one credential for this model."},
		{name: "customer credentials of two providers", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0, 1}},
			byok:    map[string][]bool{"azure": {true}, "openai": {true, true}},
			wantErr: shared + "3 credentials. Name the provider in 'model', such as provider:azure, or use an API key with one credential for this model."},
		{name: "a provider named in the model", model: "provider:azure gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0, 1}},
			byok: map[string][]bool{"azure": {true}, "openai": {true, true}}, want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := policyConfig(1)
			var checked []int
			resolved, err := ResolveRequest(RequestInput{
				Body: []byte(`{"model":"` + tc.model + `","input":[{"role":"user","content":[{"type":"input_text","text":"read this"},{"type":"input_file","file_id":"file-abc"}]}]}`),
				Path: "/v1/responses", Policy: config, AvailableCredentials: tc.credentials,
				CredentialKind: func(provider schemas.ModelProvider, index int) string {
					if tc.byok[string(provider)][index] {
						return CredentialStored
					}
					return CredentialManaged
				},
				CheckCandidate: func(_ schemas.ModelProvider, index int, _ Deployment) error {
					checked = append(checked, index)
					return nil
				},
			})
			if tc.wantErr == "" {
				if err != nil || resolved.CredentialIndex != tc.want || len(checked) != 1 {
					t.Fatalf("want credential %d: resolved=%v checked=%v error=%v", tc.want, resolved, checked, err)
				}
				return
			}
			public := PublicError(err)
			if public.StatusCode != 400 || public.Code != AttachmentUnsupported || public.Param != part || public.Message != tc.wantErr || len(checked) != 0 {
				t.Fatalf("want a refusal before any credential is prepared: %+v, checked=%v", public, checked)
			}
		})
	}
}

// A deny period removes only a pair that could otherwise serve the request, so a client that waits
// for the period to end is not refused for another reason then.
func TestRoutingDeniesOnlyPairsThatReadTheAttachments(t *testing.T) {
	loadTestCatalog(t)
	const week = `[{"days":["mon","tue","wed","thu","fri","sat","sun"],"start":"00:00","end":"24:00","timeZone":"UTC"}]`
	for _, tc := range []struct{ name, input, code string }{
		{"a pair that reads the attachment", `{"asciiOnly":false}`, "schedule_denied"},
		{"a pair whose policy cannot check the attachment", `{"asciiOnly":true}`, AttachmentUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, err := policy.CompileSource([]byte(`{"input":` + tc.input + `,"rules":{"closed":{"when":"provider.id == 'openai'","access":{"schedule":{"deny":` + week + `}}}}}`))
			if err != nil {
				t.Fatal(err)
			}
			config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = ResolveRequest(RequestInput{
				Body: []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":[{"type":"text","text":"read this"},{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0xLjcK"}}]}]}`),
				Path: "/v1/chat/completions", Policy: config,
			})
			if code := PublicError(err).Code; code != tc.code {
				t.Fatalf("want %s: %v", tc.code, err)
			}
		})
	}
}

// An attachment stays opaque where text extraction does not turn it into prompt text, and a
// policy that inspects input refuses an opaque attachment. Routing skips a pair with such a
// policy as it skips a deployment that cannot read the attachment.
func TestRoutingSkipsPairsWhosePolicyRefusesOpaqueAttachments(t *testing.T) {
	loadTestCatalog(t)
	gpt := []string{"azure-gpt-5.6-sol", "openai-gpt-5.6-sol"}
	const (
		pdf  = `{"type":"input_file","filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0xLjcK"}`
		text = `{"type":"input_file","filename":"a.txt","file_data":"data:text/plain;base64,aGVsbG8="}`
	)
	document, err := os.ReadFile("../inputfiles/testdata/office/report.docx")
	if err != nil {
		t.Fatal(err)
	}
	word := `{"type":"input_file","filename":"a.docx","file_data":"data:application/octet-stream;base64,` + base64.StdEncoding.EncodeToString(document) + `"}`
	type setting func(*policy.Config)
	asciiOnly := func(config *policy.Config) { config.Input = &policy.Input{ASCIIOnly: true} }
	redaction := func(config *policy.Config) {
		config.Processing = &policy.Processing{Redaction: &redactionconfig.Config{Presets: []string{"ip_address"}}}
	}
	extraction := func(text, office string) setting {
		return func(config *policy.Config) {
			if config.Processing == nil {
				config.Processing = &policy.Processing{}
			}
			config.Processing.TextExtraction = policy.TextExtraction{}
			if text != "" {
				config.Processing.TextExtraction["text"] = text
			}
			if office != "" {
				config.Processing.TextExtraction["office"] = office
			}
		}
	}
	for _, tc := range []struct {
		name, part, want, wantErr string
		azure, openai             []setting
	}{
		{name: "input limited to ASCII", part: pdf, azure: []setting{asciiOnly}, want: gpt[1]},
		{name: "redaction", part: pdf, azure: []setting{redaction}, want: gpt[1]},
		{name: "inspection on every pair", part: pdf, azure: []setting{asciiOnly}, openai: []setting{redaction},
			wantErr: "'input[0].content[1]' is an attachment, which input.asciiOnly cannot check. 'input[0].content[1]' is an attachment, which redaction cannot check. To send it as text, set textExtraction.pdf to \"auto\" in a policy."},
		{name: "an extracted text file", part: text, azure: []setting{asciiOnly, extraction("always", "")}, want: gpt[0]},
		{name: "a text file extracted where inspection needs it", part: text, azure: []setting{asciiOnly, extraction("auto", "")}, openai: []setting{redaction}, want: gpt[0]},
		{name: "a Word file extracted where inspection needs it", part: word, azure: []setting{asciiOnly}, openai: []setting{redaction, extraction("", "auto")}, want: gpt[1]},
		{name: "a Word file that no pair extracts", part: word, azure: []setting{asciiOnly, extraction("auto", "")}, openai: []setting{redaction, extraction("", "off")},
			wantErr: "'input[0].content[1]' has no media type, and its filename extension is not supported by azure-gpt-5.6-sol. 'input[0].content[1]' is an attachment, which redaction cannot check. To send it as text, set textExtraction.office to \"auto\" in a policy."},
		{name: "a text file that no pair extracts", part: text, azure: []setting{asciiOnly}, openai: []setting{redaction, extraction("off", "auto")},
			wantErr: "'input[0].content[1]' is text/plain, which is not supported by azure-gpt-5.6-sol. 'input[0].content[1]' is an attachment, which redaction cannot check. To send it as text, set textExtraction.text to \"auto\" in a policy."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configure := func(settings []setting) *policy.Config {
				config := policyConfig(1)
				config.Routing.Nodes = allowDeployments(gpt...)
				config.Routing.Query = orderedQuery(t, "", gpt...)
				for _, set := range settings {
					set(config)
				}
				return config
			}
			azure, openai := configure(tc.azure), configure(tc.openai)
			resolved, err := ResolveRequest(RequestInput{
				Body: []byte(`{"model":"gpt-5.6-sol","input":[{"role":"user","content":[{"type":"input_text","text":"read this"},` + tc.part + `]}]}`),
				Path: "/v1/responses", Policy: configure(nil),
				CredentialPolicy: func(provider schemas.ModelProvider, _ int) (RequestPolicy, error) {
					if provider == schemas.Azure {
						return RequestPolicy{Config: azure}, nil
					}
					return RequestPolicy{Config: openai}, nil
				},
			})
			if tc.wantErr != "" {
				public := PublicError(err)
				if public.StatusCode != 400 || public.Code != AttachmentUnsupported || public.Message != tc.wantErr {
					t.Fatalf("want %q: %+v", tc.wantErr, public)
				}
				return
			}
			if err != nil || resolved.Deployment.ID != tc.want {
				t.Fatalf("want %s: resolved=%v error=%v", tc.want, resolved, err)
			}
		})
	}
}

// A policy's input.mediaTypes refuse attachments by the type that their part and the start of
// their content show. Routing skips a pair whose policy refuses one, and a type that the gateway
// cannot check is refused wherever it could decide.
func TestRoutingSkipsPairsWhosePolicyRefusesMediaTypes(t *testing.T) {
	loadTestCatalog(t)
	gpt := []string{"azure-gpt-5.6-sol", "openai-gpt-5.6-sol"}
	const (
		pdf     = `{"type":"input_file","filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0xLjcK"}`
		fakePDF = `{"type":"input_file","filename":"a.txt","file_data":"data:text/plain;base64,JVBERi0xLjcK"}`
		text    = `{"type":"input_file","filename":"a.txt","file_data":"data:text/plain;base64,aGVsbG8="}`
		linked  = `{"type":"input_file","file_url":"https://example.com/a.pdf"}`
		image   = `{"type":"input_image","image_url":"https://example.com/a.png"}`
		jpg     = `{"type":"input_image","image_url":"data:image/jpg;base64,/9j/4AAQ"}`
		fakePNG = `{"type":"input_image","image_url":"data:image/png;base64,R0lGODlh"}`
	)
	types := func(allow, deny []string) *policy.Input {
		return &policy.Input{MediaTypes: &policy.MediaTypes{Allow: allow, Deny: deny}}
	}
	for _, tc := range []struct {
		name, part, want, wantErr string
		azure, openai             *policy.Input
	}{
		{name: "one pair denies", part: pdf, azure: types(nil, []string{"application/pdf"}), want: gpt[1]},
		{name: "one pair allows other types", part: pdf, azure: types([]string{"image/*"}, nil), want: gpt[1]},
		{name: "every pair denies", part: pdf, azure: types(nil, []string{"application/*"}), openai: types(nil, []string{"application/pdf"}),
			wantErr: "'input[0].content[1]' is application/pdf, which input.mediaTypes does not allow."},
		{name: "a declared type that the content contradicts", part: fakePDF, azure: types(nil, []string{"application/pdf"}), openai: types(nil, []string{"application/pdf"}),
			wantErr: "'input[0].content[1]' declares text/plain, but its content is application/pdf."},
		{name: "a URL that a deny list could cover", part: linked, azure: types(nil, []string{"audio/*"}), openai: types(nil, []string{"audio/*"}),
			wantErr: "'input[0].content[1]' has no media type that input.mediaTypes can check. Send it inline with its media type."},
		{name: "an image URL that a class allows", part: image, azure: types([]string{"image/*"}, nil), want: gpt[0]},
		{name: "an image URL that a deny list of other classes leaves", part: image, azure: types(nil, []string{"audio/*"}), want: gpt[0]},
		{name: "an image URL that a type could deny", part: image, azure: types(nil, []string{"image/gif"}), want: gpt[1]},
		{name: "an image under another name of its type", part: jpg, azure: types([]string{"image/jpeg"}, nil), want: gpt[0]},
		{name: "an image of another type than it declares", part: fakePNG, azure: types(nil, []string{"image/gif"}), openai: types([]string{"image/png"}, nil),
			wantErr: "'input[0].content[1]' is image/gif, which input.mediaTypes does not allow."},
		{name: "a refused text file gets no extraction hint", part: text, azure: types(nil, []string{"text/*"}), openai: types(nil, []string{"text/plain"}),
			wantErr: "'input[0].content[1]' is text/plain, which input.mediaTypes does not allow."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configure := func(input *policy.Input) *policy.Config {
				config := policyConfig(1)
				config.Routing.Nodes = allowDeployments(gpt...)
				config.Routing.Query = orderedQuery(t, "", gpt...)
				config.Input = input
				return config
			}
			azure, openai := configure(tc.azure), configure(tc.openai)
			resolved, err := ResolveRequest(RequestInput{
				Body: []byte(`{"model":"gpt-5.6-sol","input":[{"role":"user","content":[{"type":"input_text","text":"read this"},` + tc.part + `]}]}`),
				Path: "/v1/responses", Policy: configure(nil),
				CredentialPolicy: func(provider schemas.ModelProvider, _ int) (RequestPolicy, error) {
					if provider == schemas.Azure {
						return RequestPolicy{Config: azure}, nil
					}
					return RequestPolicy{Config: openai}, nil
				},
			})
			if tc.wantErr != "" {
				public := PublicError(err)
				if public.StatusCode != 400 || public.Code != AttachmentUnsupported || public.Message != tc.wantErr {
					t.Fatalf("want %q: %+v", tc.wantErr, public)
				}
				return
			}
			if err != nil || resolved.Deployment.ID != tc.want {
				t.Fatalf("want %s: resolved=%v error=%v", tc.want, resolved, err)
			}
		})
	}
}

// Google fetches a URL for Gemini, which reads whatever the URL holds, whatever media type the
// request names (capture google-cloud/generate-content-files). Routing therefore sends a URL only
// to a deployment that reads audio and video, as the catalog prices them there, and a policy's
// input.mediaTypes cannot check the URL's type. An inline file goes where the deployment reads its
// type.
func TestGeminiReadsMediaAndURLsOnlyWhereItsDeploymentDoes(t *testing.T) {
	gemini := []string{"google-cloud-gemini-3.8-flash", "google-cloud-gemini-3.8-flash-eu"}
	const (
		image     = `{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}`
		inline    = `{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="}}`
		unread    = "messages[0].content[1]: URLs are not supported by any deployment that this request can use. Send the content inline."
		unchecked = "'messages[0].content[1]' has no media type that input.mediaTypes can check. Send it inline with its media type."
		video     = `{"type":"file","file":{"file_data":"data:video/mp4;base64,AAAAEGZ0eXBtcDQyAAAAAA=="}}`
		audio     = `{"type":"file","file":{"filename":"a.mp3","file_data":"SUQzBAAA"}}`
		linked    = `{"type":"video_url","video_url":{"url":"https://www.youtube.com/watch?v=a"}}`
		opaque    = `{"type":"file","file":{"filename":"a.mov","file_data":"data:application/octet-stream;base64,AAAAEGZ0eXBxdCAgAAAAAA=="}}`
	)
	every := []string{"text", "image", "audio", "video"}
	allow := func(types ...string) *policy.Input {
		return &policy.Input{MediaTypes: &policy.MediaTypes{Allow: types}}
	}
	deny := func(types ...string) *policy.Input { return &policy.Input{MediaTypes: &policy.MediaTypes{Deny: types}} }
	for _, tc := range []struct {
		name, part, want, wantErr string
		modalities                []string
		input                     *policy.Input
	}{
		{name: "an image URL", part: image, modalities: every, want: gemini[0]},
		{name: "a file URL", part: `{"type":"file","file":{"file_url":"https://example.com/a.pdf"}}`, modalities: every, want: gemini[0]},
		{name: "a file URL with its media type", part: `{"type":"file","file":{"file_url":"https://example.com/a","file_type":"application/pdf"}}`, modalities: every, want: gemini[0]},
		{name: "an image URL where Gemini reads no video", part: image, modalities: []string{"text", "image", "audio"}, wantErr: unread},
		{name: "an image URL where Gemini reads no audio", part: image, modalities: []string{"text", "image", "video"}, wantErr: unread},
		{name: "an image URL that a class allows", part: image, modalities: every, input: allow("image/*"), wantErr: unchecked},
		{name: "an image URL that a deny list of other classes leaves", part: image, modalities: every, input: deny("audio/*"), wantErr: unchecked},
		{name: "an inline image that a class allows", part: inline, modalities: every, input: allow("image/*"), want: gemini[0]},
		{name: "a video", part: video, modalities: every, want: gemini[0]},
		{name: "a video where Gemini reads none", part: video, modalities: []string{"text", "image", "audio"}, wantErr: "messages[0].content[1]: video input is not supported by any deployment that this request can use."},
		{name: "a video that a class allows", part: video, modalities: every, input: allow("video/*"), want: gemini[0]},
		{name: "a video that a class denies", part: video, modalities: every, input: deny("video/*"), wantErr: "'messages[0].content[1]' is video/mp4, which input.mediaTypes does not allow."},
		{name: "a video that the list does not allow", part: video, modalities: every, input: allow("image/*", "application/pdf"), wantErr: "'messages[0].content[1]' is video/mp4, which input.mediaTypes does not allow."},
		{name: "a video that only its name tells", part: opaque, modalities: every, want: gemini[0]},
		{name: "a linked video", part: linked, modalities: every, want: gemini[0]},
		{name: "a linked video where Gemini reads no audio", part: linked, modalities: []string{"text", "image", "video"}, wantErr: unread},
		{name: "a linked video that a list cannot check", part: linked, modalities: every, input: allow("video/*"), wantErr: unchecked},
		{name: "a video that only its name tells and a class allows", part: opaque, modalities: every, input: allow("video/*"), want: gemini[0]},
		{name: "a video that only its name tells and a class denies", part: opaque, modalities: every, input: deny("video/*"), wantErr: "'messages[0].content[1]' is video/quicktime, which input.mediaTypes does not allow."},
		{name: "a PDF behind a text, which only its name tells", part: `{"type":"file","file":{"filename":"a.pdf","file_data":"Tm90ZXMKJVBERi0xLjcK"}}`, modalities: every, input: allow("text/*"), wantErr: "'messages[0].content[1]' has a filename for application/pdf, but its content is text/plain."},
		{name: "unknown data without a name", part: `{"type":"file","file":{"file_data":"AAECAwQFBgc="}}`, modalities: every, input: deny("video/*"), wantErr: unchecked},
		{name: "audio that only its name tells", part: audio, modalities: every, want: gemini[0]},
		{name: "audio that a class allows by its content", part: audio, modalities: every, input: allow("audio/*"), want: gemini[0]},
		{name: "audio where Gemini reads none", part: audio, modalities: []string{"text", "image", "video"}, wantErr: "'messages[0].content[1]' is audio/mpeg, which is not supported by any deployment that this request can use."},
		{name: "a Word file at a URL", part: `{"type":"file","file":{"file_url":"https://example.com/a.docx"}}`, modalities: every, wantErr: "'messages[0].content[1]' is application/vnd.openxmlformats-officedocument.wordprocessingml.document, which is not supported by any deployment that this request can use."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := loadTestCatalog(t)
			for _, id := range gemini {
				deployment := snap.graph.Deployments[id]
				for routeID, route := range deployment.Routes {
					route.InputModalities = tc.modalities
					deployment.Routes[routeID] = route
				}
			}
			config := policyConfig(1)
			config.Routing.Nodes = allowDeployments(gemini...)
			config.Routing.Query = orderedQuery(t, "", gemini...)
			config.Input = tc.input
			resolved, err := ResolveRequest(RequestInput{
				Body: []byte(`{"model":"gemini-3.8-flash","messages":[{"role":"user","content":[{"type":"text","text":"read this"},` + tc.part + `]}]}`),
				Path: "/v1/chat/completions", Policy: config,
				AvailableCredentials: map[string][]int{string(ProviderGoogleCloud): {0}},
			})
			if tc.wantErr != "" {
				public := PublicError(err)
				if public.StatusCode != 400 || public.Code != AttachmentUnsupported || public.Message != tc.wantErr {
					t.Fatalf("want %q: %+v", tc.wantErr, public)
				}
				return
			}
			if err != nil || resolved.Deployment.ID != tc.want {
				t.Fatalf("want %s: resolved=%v error=%v", tc.want, resolved, err)
			}
		})
	}
}

// The screenshot of a computer_call_output is an image of the input: routing names it by the item's
// output, refuses it where no deployment reads images, and gives it a policy's checks of attachments.
func TestRoutingReadsComputerScreenshotsAsImages(t *testing.T) {
	gpt := []string{"azure-gpt-5.6-sol", "openai-gpt-5.6-sol"}
	const body = `{"model":"gpt-5.6-sol","input":[{"role":"user","content":"Click the button."},` +
		`{"type":"computer_call","call_id":"call_1","actions":[{"type":"screenshot"}]},` +
		`{"type":"computer_call_output","call_id":"call_1","output":{"type":"computer_screenshot","image_url":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="}}]}`
	for _, tc := range []struct {
		name, want, wantErr string
		textOnly            []string
		input               *policy.Input
	}{
		{name: "a deployment that reads images", want: gpt[0]},
		{name: "no deployment with images", textOnly: gpt,
			wantErr: "input[2].output: image input is not supported by any deployment that this request can use."},
		{name: "a refused media type", input: &policy.Input{MediaTypes: &policy.MediaTypes{Deny: []string{"image/png"}}},
			wantErr: "'input[2].output' is image/png, which input.mediaTypes does not allow."},
		{name: "input limited to ASCII", input: &policy.Input{ASCIIOnly: true},
			wantErr: "'input[2].output' is an attachment, which input.asciiOnly cannot check."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := loadTestCatalog(t)
			for _, id := range tc.textOnly {
				deployment := snap.graph.Deployments[id]
				for routeID, route := range deployment.Routes {
					route.InputModalities = []string{"text"}
					deployment.Routes[routeID] = route
				}
			}
			config := policyConfig(1)
			config.Routing.Nodes = allowDeployments(gpt...)
			config.Routing.Query = orderedQuery(t, "", gpt...)
			config.Input = tc.input
			resolved, err := ResolveRequest(RequestInput{Body: []byte(body), Path: "/v1/responses", Policy: config})
			if tc.wantErr != "" {
				public := PublicError(err)
				if public.StatusCode != 400 || public.Code != AttachmentUnsupported || public.Param != "input[2].output" || !strings.HasPrefix(public.Message, tc.wantErr) {
					t.Fatalf("want %q: %+v", tc.wantErr, public)
				}
				return
			}
			if err != nil || resolved.Deployment.ID != tc.want {
				t.Fatalf("want %s: resolved=%v error=%v", tc.want, resolved, err)
			}
			if estimate := resolved.EstimatedInputTokens(); estimate < ImageHoldTokens || estimate >= 2*ImageHoldTokens {
				t.Fatalf("a request with one screenshot holds %d input tokens, want about %d", estimate, ImageHoldTokens)
			}
		})
	}
}

// Routing reads a data URL's header and the start of its payload, however the JSON escapes it,
// so that it sniffs the bytes that the request's preparation sniffs.
func TestStringHeadKeepsTheBytesThatSniffingReads(t *testing.T) {
	payload := strings.Repeat("ab/c", 400)
	escaped := strings.ReplaceAll(payload, "/", `\/`)
	for _, raw := range []string{`"data:text/plain;base64,` + escaped + `"`, `"` + escaped + `"`} {
		var head string
		if err := json.Unmarshal(stringHead(json.RawMessage(raw)), &head); err != nil {
			t.Fatal(err)
		}
		_, got, _ := strings.Cut(head, ",")
		if !strings.HasPrefix(raw, `"data:`) {
			got = head
		}
		if len(got) < inputfiles.SniffChars || !strings.HasPrefix(payload, got) {
			t.Fatalf("head keeps %d characters", len(got))
		}
	}
}

// Each attachment has a deployment that reads it, but none reads both, so the refusal names the
// attachments to send apart.
func TestRoutingNamesAttachmentsThatNoDeploymentReadsTogether(t *testing.T) {
	snap := loadTestCatalog(t)
	gpt := []string{"azure-gpt-5.6-sol", "openai-gpt-5.6-sol"}
	for id, modalities := range map[string][]string{gpt[0]: {"text", "image"}, gpt[1]: {"text", "audio"}} {
		deployment := snap.graph.Deployments[id]
		for routeID, route := range deployment.Routes {
			route.InputModalities = modalities
			deployment.Routes[routeID] = route
		}
	}
	config := policyConfig(2)
	config.Routing.Nodes = allowDeployments(gpt...)
	_, err := ResolveRequest(RequestInput{
		Body: []byte(`{"model":"gpt-5.6-sol","messages":[{"role":"user","content":[{"type":"text","text":"x"},` +
			`{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}},` +
			`{"type":"input_audio","input_audio":{"data":"AAAA","format":"wav"}}]}]}`),
		Path: "/v1/chat/completions", Policy: config,
	})
	public := PublicError(err)
	const want = "messages[0].content[1], messages[0].content[2] are not supported together by any deployment that this request can use. Send them in separate requests."
	if public.StatusCode != 400 || public.Code != AttachmentUnsupported || public.Param != "messages[0].content[1]" || public.Message != want {
		t.Fatalf("want %q: %+v", want, public)
	}
}

// A pair that leaves for another reason reports that reason only where its deployment reads the
// attachments, since fixing the reason serves the request only there.
func TestRoutingReportsTheErrorOfAPairThatCouldReadTheAttachments(t *testing.T) {
	disabled := APIError{StatusCode: 403, Code: "credential_disabled", Type: "permission_error", Message: "The credential is disabled"}
	for _, tc := range []struct {
		name     string
		audio    bool
		wantCode string
	}{
		{"the deployment reads the attachment", true, disabled.Code},
		{"no deployment reads the attachment", false, AttachmentUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := loadTestCatalog(t)
			gpt := []string{"azure-gpt-5.6-sol", "openai-gpt-5.6-sol"}
			modalities := map[string][]string{gpt[0]: {"text"}, gpt[1]: {"text"}}
			if tc.audio {
				modalities[gpt[1]] = []string{"text", "audio"}
			}
			for id, values := range modalities {
				deployment := snap.graph.Deployments[id]
				for routeID, route := range deployment.Routes {
					route.InputModalities = values
					deployment.Routes[routeID] = route
				}
			}
			config := policyConfig(2)
			config.Routing.Nodes = allowDeployments(gpt...)
			_, err := ResolveRequest(RequestInput{
				Body: []byte(`{"model":"gpt-5.6-sol","messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"AAAA","format":"wav"}}]}]}`),
				Path: "/v1/chat/completions", Policy: config,
				CredentialPolicy: func(provider schemas.ModelProvider, _ int) (RequestPolicy, error) {
					if provider == schemas.Azure {
						return RequestPolicy{Config: config}, nil
					}
					return RequestPolicy{}, disabled
				},
			})
			if code := PublicError(err).Code; code != tc.wantCode {
				t.Fatalf("want %s: %v", tc.wantCode, err)
			}
		})
	}
}

// Routing reads a long value only in part: a data URL's header and as much of its payload as
// content sniffing reads, and as much of another value.
func TestAttachmentStringReadsTheStartOfALongValue(t *testing.T) {
	payload := strings.Repeat("QUJD", 4096)
	backslash := string(rune(92))
	for _, tc := range []struct {
		name, raw, want string
		ok              bool
	}{
		{"absent", ``, "", true},
		{"null", `null`, "", false},
		{"short", `"data:application/pdf;base64,JVBE"`, "data:application/pdf;base64,JVBE", true},
		{"long data URL", `"data:application/pdf;base64,` + payload + `"`, "data:application/pdf;base64," + payload[:attachmentHeadBytes], true},
		{"escaped slash", `"data:application\/pdf;base64,` + payload + `"`, "data:application/pdf;base64," + payload[:attachmentHeadBytes], true},
		{"raw base64", `"` + payload + `"`, payload[:attachmentHeadBytes-1], true},
		{"escape without a comma", `"` + backslash + "u0041" + payload + `"`, "A" + payload[:attachmentHeadBytes-7], true},
		{"long data URL header", `"data:text/plain;name=` + strings.Repeat("a", 2*attachmentHeadBytes) + `;base64,` + payload + `"`, "data:text/plain;name=" + strings.Repeat("a", 2*attachmentHeadBytes) + ";base64," + payload[:attachmentHeadBytes], true},
		{"escaped slashes in raw base64", `"` + strings.Repeat("QUJ"+backslash+"/", 2*attachmentHeadBytes) + `"`, strings.Repeat("QUJ/", (attachmentHeadBytes-1)/5) + "QUJ", true},
		{"short escape at the cut", `"` + strings.Repeat("A", attachmentHeadBytes-2) + backslash + "/" + payload + `"`, strings.Repeat("A", attachmentHeadBytes-2), true},
		{"unicode escape at the cut", `"` + strings.Repeat("A", attachmentHeadBytes-4) + backslash + "u0041" + payload + `"`, strings.Repeat("A", attachmentHeadBytes-4), true},
		{"two-byte character at the cut", `"` + strings.Repeat("A", attachmentHeadBytes-2) + "é" + payload + `"`, strings.Repeat("A", attachmentHeadBytes-2), true},
		{"three-byte character at the cut", `"` + strings.Repeat("A", attachmentHeadBytes-3) + "€" + payload + `"`, strings.Repeat("A", attachmentHeadBytes-3), true},
		{"whitespace", `"   "`, "", false},
		{"number", `12`, "", false},
	} {
		got, ok := attachmentString(json.RawMessage(tc.raw), true)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("%s: got %d bytes, %.40q, %t", tc.name, len(got), got, ok)
		}
	}
}
