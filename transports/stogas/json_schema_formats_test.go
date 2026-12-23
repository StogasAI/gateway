package stogas

import (
	"net/http"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// TestJSONSchemaFormatsMeanTheSameOnBothInterfaces sends the formats of the capture openai/json-schema-formats.
// A schema that says nothing of strict guides a reply on Chat Completions and holds it on Responses, which
// refuses the schemas that it cannot hold a reply to. So a Chat Completions request that goes through Responses
// says strict false, and so does a null, which a decoded request no longer tells from a missing field.
func TestJSONSchemaFormatsMeanTheSameOnBothInterfaces(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "openai/json-schema-formats")
	const open, null, guides, holds = "an open schema", "an open schema, strict null", "an open schema, not strict", "an open schema, strict"
	const muse = "muse on Agent Platform"
	chatFormat := func(form string) string {
		return gjson.GetBytes(exchange(t, recorded, "openai chat: "+form).Request.Body, "response_format").Raw
	}
	textFormat := func(form string) string {
		return gjson.GetBytes(exchange(t, recorded, "openai responses: "+form).Request.Body, "text.format").Raw
	}
	chat := func(model, form string) string {
		return `{"model":"` + model + `","messages":[{"role":"user","content":"Name the capital of France."}],"response_format":` + chatFormat(form) + `}`
	}
	responses := func(model, form string) string {
		return `{"model":"` + model + `","input":"Name the capital of France.","text":{"format":` + textFormat(form) + `}}`
	}
	// gets checks the format that the provider gets, which is that of an exchange with the status.
	gets := func(t *testing.T, path, request, took string, status int) {
		t.Helper()
		body, _, _ := providerBody(t, path, request)
		sent := answered(t, recorded, took, status).Request.Body
		member, got := "text.format", gjson.GetBytes(body["text"], "format").Raw
		if format := body["response_format"]; format != nil {
			member, got = "response_format", string(format)
		}
		if want := gjson.GetBytes(sent, member).Raw; want == "" || !sameJSON(t, []byte(got), []byte(want)) {
			t.Errorf("%s: the provider got %s, want %s", took, got, want)
		}
	}
	for provider, model := range openAIModels {
		for form, same := range map[string]struct {
			throughResponses, onResponses string
			// What the provider answers on Chat Completions and on Responses.
			chat, responses int
		}{
			open:   {guides, open, http.StatusOK, http.StatusBadRequest},
			null:   {guides, guides, http.StatusOK, http.StatusOK},
			guides: {guides, guides, http.StatusOK, http.StatusOK},
			holds:  {holds, holds, http.StatusBadRequest, http.StatusBadRequest},
		} {
			gets(t, "/v1/chat/completions", chat(model+" route:"+provider+"-chat-completions", form), provider+" chat: "+form, same.chat)
			gets(t, "/v1/responses", responses(model, form), provider+" responses: "+same.onResponses, same.responses)
			// Tools beside reasoning go through Responses.
			through := `{"reasoning_effort":"low","tools":[{"type":"function","function":{"name":"lookup"}}],` + chat(model, form)[1:]
			gets(t, "/v1/chat/completions", through, provider+" responses: "+same.throughResponses, map[bool]int{true: http.StatusBadRequest, false: http.StatusOK}[form == holds])
		}
	}
	for form, took := range map[string][2]string{open: {guides, open}, null: {guides, guides}, guides: {guides, guides}} {
		gets(t, "/v1/chat/completions", chat(conversationModels[muse], form), muse+": "+took[0], http.StatusOK)
		gets(t, "/v1/responses", responses(conversationModels[muse], form), muse+": "+took[1], http.StatusOK)
	}

	t.Run("an update of the format", func(t *testing.T) {
		for form, want := range map[string]string{open: open, null: guides, guides: guides} {
			// Azure's models take no format inside a conversation, so the request gets it.
			for model, field := range map[string]string{openAIModels["openai"]: `input.#(type=="configuration_update").text.format`, openAIModels["azure"]: "text.format"} {
				body, _, _ := providerBody(t, "/v1/responses", `{"model":"`+model+`","input":[{"role":"user","content":"Say hi."},{"role":"assistant","content":"Hi."},`+
					`{"type":"configuration_update","text":{"format":`+textFormat(form)+`}},{"role":"user","content":"Name the capital of France."}]}`)
				if got := gjson.Get(encodeJSON(t, body), field).Raw; got == "" || !sameJSON(t, []byte(got), []byte(textFormat(want))) {
					t.Errorf("%s on %s: sent %s, want %s", form, model, got, textFormat(want))
				}
			}
		}
	})

	t.Run("no schema", func(t *testing.T) {
		for _, form := range []string{"no schema", "a null schema"} {
			for _, provider := range []string{"openai chat: ", "openai responses: ", "azure chat: ", "azure responses: ", muse + ": "} {
				answered(t, recorded, provider+form, http.StatusBadRequest)
			}
			for _, model := range []string{openAIModels["openai"], openAIModels["azure"], conversationModels[muse], conversationModels["claude"], conversationModels["gemini on Agent Platform"]} {
				if err := requestCheckError(t, "/v1/chat/completions", chat(model, form)); err == nil || err.Error() != "response_format.json_schema.schema must be an object" {
					t.Errorf("%s: %s on Chat Completions: %v", model, form, err)
				}
				if err := requestCheckError(t, "/v1/responses", responses(model, form)); err == nil || err.Error() != "text.format.schema must be an object" {
					t.Errorf("%s: %s on Responses: %v", model, form, err)
				}
			}
		}
	})
}
