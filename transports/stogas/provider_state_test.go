package stogas

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// customerState resolves and checks a request that a customer's own OpenAI credential serves.
func customerState(t *testing.T, route, fields string) (*State, error) {
	t.Helper()
	return customerRequestState(t, route, []byte(`{"model":"provider:openai gpt-5.5",`+fields+`}`))
}

// customerRequestState resolves and checks a request body that a customer's own credential serves.
func customerRequestState(t *testing.T, route string, body []byte) (*State, error) {
	t.Helper()
	_, customer := customerOpenAICredential(t)
	resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/" + route, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	state := NewState(resolved, "sk-test", nil, AdapterFor(resolved.Provider))
	state.PreparedCredential = customer
	return state, ValidateRequest(state)
}

// A customer's own OpenAI account gets the store value that the request asks for, and the
// request's metadata only when it stores, which the metadata then labels. A request that
// continues a stored reply stores its own unless it says not to, as OpenAI's default does, and
// nothing else stays at the provider.
func TestCustomerRequestBodyKeepsProviderState(t *testing.T) {
	for _, tc := range []struct {
		name, route, fields string
		store, metadata     bool
		continues           string
	}{
		{name: "a stored completion", route: "chat/completions", fields: `"messages":[{"role":"user","content":"hi"}],"store":true,"metadata":{"team":"evals"}`, store: true, metadata: true},
		{name: "a completion", route: "chat/completions", fields: `"messages":[{"role":"user","content":"hi"}],"metadata":{"team":"evals"}`},
		{name: "a stored reply", route: "responses", fields: `"input":"hi","store":true,"metadata":{"team":"evals"}`, store: true, metadata: true},
		{name: "a reply", route: "responses", fields: `"input":"hi","metadata":{"team":"evals"}`},
		{name: "a continued reply", route: "responses", fields: `"input":"hi","previous_response_id":"resp_1"`, store: true, continues: `"previous_response_id":"resp_1"`},
		{name: "a continued reply that stores nothing", route: "responses", fields: `"input":"hi","previous_response_id":"resp_1","store":false,"metadata":{"team":"evals"}`,
			continues: `"previous_response_id":"resp_1"`},
		{name: "a conversation", route: "responses", fields: `"input":"hi","conversation":{"id":"conv_1"}`, store: true, continues: `"conversation":{"id":"conv_1"}`},
		{name: "a conversation by ID", route: "responses", fields: `"input":"hi","conversation":"conv_1"`, store: true, continues: `"conversation":"conv_1"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, err := customerState(t, tc.route, tc.fields)
			if err != nil {
				t.Fatal(err)
			}
			resolved := state.Resolution
			if err := state.Adapter.SanitizeRequest(state); err != nil {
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
			var body []byte
			if request.ChatRequest != nil {
				body = preparedProviderBody(t, ctx)
			} else {
				body = preparedProviderBody(t, ctx)
			}
			var wire struct {
				Store    *bool             `json:"store"`
				Metadata map[string]string `json:"metadata"`
			}
			if err := json.Unmarshal(body, &wire); err != nil {
				t.Fatal(err)
			}
			if wire.Store == nil || *wire.Store != tc.store || (wire.Metadata["team"] == "evals") != tc.metadata {
				t.Fatalf("store %v and metadata %v, want %t and %t: %s", wire.Store, wire.Metadata, tc.store, tc.metadata, body)
			}
			if tc.continues != "" && !strings.Contains(string(body), tc.continues) {
				t.Fatalf("provider lost %s: %s", tc.continues, body)
			}
			// The request log names the fields, never their IDs.
			if logged := state.RequestSettings.ProviderState; !slices.Equal(logged, resolved.ProviderState().Fields) || tc.store != slices.Contains(logged, "store") {
				t.Fatalf("request settings name %v", logged)
			}
		})
	}
}

// A request that continues what the provider holds answers calls that only the provider has. The
// provider matches calls and outputs, also in a request that continues nothing.
func TestContinuedResponsesAnswerCallsThatTheProviderHolds(t *testing.T) {
	const (
		output   = `{"type":"function_call_output","call_id":"call_1","output":"42"}`
		approval = `{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true}`
	)
	for _, tc := range []struct{ name, fields string }{
		{"a tool result", `"previous_response_id":"resp_1","tools":[{"type":"function","name":"lookup"}],"input":[` + output + `]`},
		{"a tool result in a conversation", `"conversation":"conv_1","tools":[{"type":"function","name":"lookup"}],"input":[` + output + `]`},
		{"an approval", `"previous_response_id":"resp_1","tools":[` + mcpServerTool + `],"input":[` + approval + `]`},
		{"a screenshot", `"previous_response_id":"resp_1","tools":[{"type":"computer"}],"input":[{"type":"computer_call_output","call_id":"call_1",` +
			`"output":{"type":"computer_screenshot","image_url":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="}}]`},
		{"an approval that nothing asked for", `"tools":[` + mcpServerTool + `],"input":[{"role":"user","content":"hi"},` + approval + `]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := customerState(t, "responses", tc.fields); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A reply tells the client what its request asked for of the state that the provider holds, whatever the
// provider writes there, and whether the provider stored the reply, in the provider's own word.
func TestProviderResponsesEchoOnlyTheRequestedProviderState(t *testing.T) {
	const reported = `"store":true,"previous_response_id":"resp_9","conversation":{"id":"conv_9"}`
	for name, test := range map[string]struct{ fields, want string }{
		"nothing":           {``, `{"store":true}`},
		"a stored reply":    {`,"store":true`, `{"store":true}`},
		"a continued reply": {`,"previous_response_id":"resp_1"`, `{"store":true,"previous_response_id":"resp_1"}`},
		"a conversation":    {`,"conversation":"conv_1"`, `{"store":true,"conversation":{"id":"conv_1"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			state, err := customerState(t, "responses", `"input":"hi"`+test.fields)
			if err != nil {
				t.Fatal(err)
			}
			var response schemas.BifrostResponsesResponse
			if err := json.Unmarshal([]byte(`{"id":"resp_2","object":"response","status":"completed","output":[],`+reported+`}`), &response); err != nil {
				t.Fatal(err)
			}
			if err := observeResponsesReply(state, &response); err != nil {
				t.Fatal(err)
			}
			got := map[string]json.RawMessage{}
			for member, value := range parsedJSON(t, encodeJSON(t, &response)).(map[string]any) {
				if value != nil && (member == "store" || member == "previous_response_id" || member == "conversation") {
					got[member] = json.RawMessage(encodeJSON(t, value))
				}
			}
			if !sameJSON(t, []byte(encodeJSON(t, got)), []byte(test.want)) {
				t.Fatalf("the client gets %s, want %s", encodeJSON(t, got), test.want)
			}
		})
	}
}

// The replies that OpenAI and Azure gave to requests that keep or continue a stored response pass
// the checks of the same requests through the gateway, which echo what each asked for (capture
// openai/stored-responses).
func TestRecordedStoredResponsesPassTheReplyChecks(t *testing.T) {
	exchanges := providerCapture(t, "openai/stored-responses")
	for name, model := range map[string]string{
		"openai stored reply": "provider:openai gpt-5.5", "openai continued reply": "provider:openai gpt-5.5",
		"azure stored reply": "deployment:azure-gpt-5.6-sol", "azure continued reply": "deployment:azure-gpt-5.6-sol",
		"conversation turn": "provider:openai gpt-5.5",
	} {
		t.Run(name, func(t *testing.T) {
			recorded := exchange(t, exchanges, name)
			var body map[string]json.RawMessage
			if err := json.Unmarshal(recorded.Request.Body, &body); err != nil {
				t.Fatal(err)
			}
			body["model"], _ = json.Marshal(model)
			request, _ := json.Marshal(body)
			state, err := customerRequestState(t, "responses", request)
			if err != nil {
				t.Fatal(err)
			}
			reply := recorded.responsesReply(t)
			provided := *reply
			if err := observeResponsesReply(state, reply); err != nil {
				t.Fatal(err)
			}
			if reply.Store == nil || !*reply.Store || !state.Resolution.ProviderState().Store {
				t.Fatalf("store = %v for a request that stores", reply.Store)
			}
			if (provided.PreviousResponseID == nil) != (reply.PreviousResponseID == nil) ||
				reply.PreviousResponseID != nil && *reply.PreviousResponseID != *provided.PreviousResponseID {
				t.Fatalf("previous_response_id = %v, provider gave %v", reply.PreviousResponseID, provided.PreviousResponseID)
			}
			if provided.Conversation != nil && (reply.Conversation == nil || reply.Conversation.ResponsesResponseConversationStruct == nil ||
				reply.Conversation.ResponsesResponseConversationStruct.ID != provided.Conversation.ResponsesResponseConversationStruct.ID) {
				t.Fatalf("conversation = %+v, provider gave %+v", reply.Conversation, provided.Conversation)
			}
		})
	}
}
