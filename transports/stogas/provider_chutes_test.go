package stogas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/money"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func TestChutesChatWireUsesVerifiedOpenAICompatibleFields(t *testing.T) {
	state := resolveChutesState(t, `{
		"model":"provider:chutes qwen3.6-27b",
		"provider":"chutes",
		"messages":[{"role":"system","content":"Be concise."},{"role":"user","content":"Reply with JSON."}],
		"metadata":{"tenant":"must-not-reach-provider"},
		"store":false,
		"max_completion_tokens":7,
		"temperature":3,
		"top_p":1.1,
		"top_k":0,
		"repetition_penalty":0,
		"frequency_penalty":-3,
		"presence_penalty":3,
		"seed":-1,
		"stop":"DONE",
		"response_format":{"type":"json_schema","json_schema":{"name":"answer","strict":true,"schema":{"type":"object","properties":{"ok":{"type":"boolean"}},"required":["ok"],"additionalProperties":false}}},
		"tools":[{"type":"function","function":{"name":"lookup","description":"Look up a value","parameters":{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}}}],
		"tool_choice":{"type":"function","function":{"name":"lookup"}},
		"parallel_tool_calls":false
	}`)

	if err := state.Adapter.ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	if state.Resolution.OutputTokenLimit() != 7 {
		t.Fatalf("output token limit = %d, want 7", state.Resolution.OutputTokenLimit())
	}

	request, err := state.Resolution.ToBifrost(&schemas.BifrostContext{})
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	if request.ChatRequest == nil || request.ChatRequest.Params == nil {
		t.Fatalf("expected chat request, got %#v", request)
	}
	if request.ChatRequest.Provider != catalog.ProviderChutes {
		t.Fatalf("provider = %q, want Chutes", request.ChatRequest.Provider)
	}
	if limit := request.ChatRequest.Params.MaxCompletionTokens; limit == nil || *limit != 7 {
		t.Fatalf("max_completion_tokens = %v, want the resolved limit 7", limit)
	}

	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, request.RequestType)
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatalf("PrepareProviderRequest returned error: %v", err)
	}
	encoded := preparedProviderBody(t, ctx)
	var body map[string]json.RawMessage
	if err := sonic.Unmarshal(encoded, &body); err != nil {
		t.Fatalf("decode Chutes wire request: %v", err)
	}
	var model string
	if err := sonic.Unmarshal(body["model"], &model); err != nil || model != "Qwen/Qwen3.6-27B-TEE" {
		t.Fatalf("model = %s, want the selected Chutes deployment", body["model"])
	}
	assertRawNumber(t, body, "max_completion_tokens", 7)
	assertRawNumber(t, body, "temperature", 3)
	assertRawNumber(t, body, "top_p", 1.1)
	assertRawNumber(t, body, "repetition_penalty", 0)
	assertRawNumber(t, body, "frequency_penalty", -3)
	assertRawNumber(t, body, "presence_penalty", 3)
	assertRawNumber(t, body, "seed", -1)
	assertRawNumber(t, body, "top_k", 0)
	var stops []string
	if err := sonic.Unmarshal(body["stop"], &stops); err != nil || len(stops) != 1 || stops[0] != "DONE" {
		t.Fatalf("stop = %s, want [DONE]", body["stop"])
	}
	// max_tokens leaves reasoning unbounded on some Standard chutes, so only max_completion_tokens
	// limits output. The gateway itself keeps a reply to one tool call.
	for _, name := range []string{"max_tokens", "metadata", "provider", "store", "extra_params", "parallel_tool_calls"} {
		if _, exists := body[name]; exists {
			t.Fatalf("Chutes wire contains field %q that it must not send: %s", name, encoded)
		}
	}
	for _, name := range []string{"response_format", "tools", "tool_choice"} {
		if !rawJSONValueSet(body[name]) {
			t.Fatalf("Chutes wire omitted %s: %s", name, encoded)
		}
	}
}

func TestChutesChatWireStreamingForcesUsage(t *testing.T) {
	state := resolveChutesState(t, `{"model":"qwen3.6-27b","messages":[{"role":"user","content":"hi"}],"stream":true}`)
	if err := state.Adapter.ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	request, err := state.Resolution.ToBifrost(&schemas.BifrostContext{})
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	encoded, bifrostErr := prepareChutesChatBody(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), request.ChatRequest, true)
	if bifrostErr != nil {
		t.Fatalf("prepareChutesChatBody returned error: %v", bifrostErr)
	}
	var body struct {
		Stream        bool `json:"stream"`
		StreamOptions struct {
			IncludeUsage bool `json:"include_usage"`
		} `json:"stream_options"`
	}
	if err := sonic.Unmarshal(encoded, &body); err != nil {
		t.Fatalf("decode Chutes wire request: %v", err)
	}
	if !body.Stream || !body.StreamOptions.IncludeUsage {
		t.Fatalf("stream controls = %#v, want stream with usage\n%s", body, encoded)
	}
}

// A request without an output limit reaches Chutes without one, as the client sent it, and the hold
// covers the deployment's whole output limit.
func TestChutesOmittedOutputLimitSendsNoneAndHoldsTheDeploymentLimit(t *testing.T) {
	for name, field := range map[string]string{
		"omitted": "", "max_completion_tokens null": `"max_completion_tokens":null`, "max_tokens null": `"max_tokens":null`,
	} {
		t.Run(name, func(t *testing.T) {
			assertChutesSendsNoOutputLimit(t, resolveChutesState(t, chutesBody(field)))
		})
	}
}

// A limit above the deployment's maximum asks for no less than the deployment writes, so the request
// reaches Chutes as one without a limit. GLM-5.2's deployment on Azure writes 70,000 tokens, so the
// request is valid, and the request's provider order puts Chutes first.
func TestChutesOutputLimitAboveTheDeploymentMaximumSendsNone(t *testing.T) {
	for _, field := range []string{"max_completion_tokens", "max_tokens"} {
		t.Run(field, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   "/v1/chat/completions",
				Body:   []byte(`{"model":"glm-5.2","messages":[{"role":"user","content":"hi"}],"provider":{"order":["chutes"]},"` + field + `":70000}`),
			})
			if err != nil || resolution.Deployment.ID != "chutes-glm-5.2" || resolution.Deployment.MaxOutputTokens >= 70000 {
				t.Fatalf("resolution=%v err=%v, want Chutes' GLM-5.2, which writes less than 70,000 tokens", resolution, err)
			}
			assertChutesSendsNoOutputLimit(t, NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider)))
		})
	}
}

// assertChutesSendsNoOutputLimit checks that the request reaches Chutes without an output limit and
// holds the deployment's whole output limit.
func assertChutesSendsNoOutputLimit(t *testing.T, state *State) {
	t.Helper()
	if err := state.Adapter.ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("SanitizeRequest returned error: %v", err)
	}
	want := state.Resolution.Deployment.MaxOutputTokens
	if want <= 1024 || state.Resolution.OutputTokenLimit() != want {
		t.Fatalf("output token limit = %d, want the deployment's %d", state.Resolution.OutputTokenLimit(), want)
	}
	// The output limit bounds only the output, so the input hold stays the prompt's estimate.
	wantInput, known := state.Resolution.EstimatedInputTokens()
	if !known || state.Resolution.InputTokenLimit() != wantInput {
		t.Fatalf("input token limit = %d, want the prompt's estimate %d", state.Resolution.InputTokenLimit(), wantInput)
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatalf("EstimateHold returned error: %v", err)
	}
	output := findMeterEstimate(state.Hold.Meters, billing.MeterOutputTokens)
	if output == nil || output.Quantity != fmt.Sprintf("%d", want) || !output.HoldRequired {
		t.Fatalf("expected an output hold of %d tokens, got %#v in %#v", want, output, state.Hold.Meters)
	}
	request, err := state.Resolution.ToBifrost(&schemas.BifrostContext{})
	if err != nil {
		t.Fatalf("ToBifrost returned error: %v", err)
	}
	encoded, bifrostErr := prepareChutesChatBody(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), request.ChatRequest, false)
	if bifrostErr != nil {
		t.Fatalf("prepareChutesChatBody returned error: %v", bifrostErr)
	}
	var body map[string]json.RawMessage
	if err := sonic.Unmarshal(encoded, &body); err != nil {
		t.Fatalf("decode Chutes wire request: %v", err)
	}
	for _, limit := range []string{"max_completion_tokens", "max_tokens", "max_output_tokens"} {
		if _, sent := body[limit]; sent {
			t.Fatalf("Chutes wire sends %s: %s", limit, encoded)
		}
	}
	if settings := state.Resolution.RawBody(); settings["max_tokens"] != nil || settings["max_completion_tokens"] != nil {
		t.Fatalf("the body that the checks and the log read keeps a limit: %v", settings)
	}
}

// A limit that the client sends reaches Chutes as max_completion_tokens under either name.
func TestChutesOutputLimitGoesOutAsMaxCompletionTokens(t *testing.T) {
	for _, field := range []string{`"max_completion_tokens":40`, `"max_tokens":40`} {
		t.Run(field, func(t *testing.T) {
			state := resolveChutesState(t, chutesBody(field))
			if err := state.Adapter.ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			request, err := state.Resolution.ToBifrost(&schemas.BifrostContext{})
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			encoded, bifrostErr := prepareChutesChatBody(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), request.ChatRequest, false)
			if bifrostErr != nil {
				t.Fatalf("prepareChutesChatBody returned error: %v", bifrostErr)
			}
			var body map[string]json.RawMessage
			if err := sonic.Unmarshal(encoded, &body); err != nil {
				t.Fatalf("decode Chutes wire request: %v", err)
			}
			if string(body["max_completion_tokens"]) != "40" || body["max_tokens"] != nil || state.Resolution.OutputTokenLimit() != 40 {
				t.Fatalf("limit on the wire = %s, held %d: %s", body["max_completion_tokens"], state.Resolution.OutputTokenLimit(), encoded)
			}
		})
	}
}

func TestChutesSamplingRangesAreProviderOwned(t *testing.T) {
	providerOwned := []string{
		`"temperature":0`,
		`"temperature":3`,
		`"temperature":-0.001`,
		`"top_p":0.0001`,
		`"top_p":1`,
		`"top_p":0`,
		`"top_p":1.001`,
		`"top_k":-1`,
		`"top_k":1`,
		`"top_k":0`,
		`"top_k":-2`,
		`"repetition_penalty":0.0001`,
		`"repetition_penalty":2`,
		`"repetition_penalty":1000000`,
		`"repetition_penalty":0`,
		`"seed":-9223372036854775808`,
		`"seed":9223372036854775807`,
		`"frequency_penalty":-2`,
		`"frequency_penalty":2`,
		`"frequency_penalty":-2.001`,
		`"frequency_penalty":2.001`,
		`"presence_penalty":-2`,
		`"presence_penalty":2`,
		`"presence_penalty":-2.001`,
		`"presence_penalty":2.001`,
	}
	for _, field := range providerOwned {
		t.Run("accept "+field, func(t *testing.T) {
			state := resolveChutesState(t, chutesBody(field))
			if err := state.Adapter.ValidateRequest(state); err != nil {
				t.Fatalf("provider-owned Chutes parameter rejected: %v", err)
			}
		})
	}

	invalid := []string{
		`"max_completion_tokens":0`,
		`"max_tokens":0`,
		`"top_k":1.5`,
		`"seed":1.5`,
		`"seed":9223372036854775808`,
	}
	for _, field := range invalid {
		t.Run("reject "+field, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   "/v1/chat/completions",
				Body:   []byte(chutesBody(field)),
			})
			if err != nil {
				return
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := state.Adapter.ValidateRequest(state); err == nil {
				t.Fatal("invalid Chutes bound was accepted")
			}
		})
	}
}

func TestChutesRejectsUnaccountedAndNonTextFeatures(t *testing.T) {
	cases := []string{
		`"logprobs":true`,
		`"modalities":["text","audio"]`,
		`"n":2`,
		`"top_logprobs":1`,
		`"web_search_options":{}`,
	}
	// The request passes without the field, so each refusal is the field's.
	if err := validateResolvedChat(t, chutesBody("")); err != nil {
		t.Fatalf("the Chutes request without a field was refused: %v", err)
	}
	for _, field := range cases {
		t.Run(field, func(t *testing.T) {
			if validateResolvedChat(t, chutesBody(field)) == nil {
				t.Fatal("unsupported Chutes feature was accepted")
			}
		})
	}

	for _, content := range []string{
		`[{"type":"image_url","image_url":{"url":"https://example.com/image.png"}}]`,
		`[{"type":"input_audio","input_audio":{"data":"AAAA","format":"wav"}}]`,
	} {
		// Kimi K3 reads images and video, but the Chutes route carries only text, so routing
		// refuses the request before it prepares a pair.
		body := fmt.Sprintf(`{"model":"provider:chutes kimi-k3","messages":[{"role":"user","content":%s}]}`, content)
		_, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: []byte(body)})
		if public := catalog.PublicError(err); public.Code != catalog.AttachmentUnsupported ||
			!strings.Contains(public.Message, "input is not supported by any deployment that this request can use") {
			t.Fatalf("non-text content was accepted or failed for another reason: %s: %v", content, err)
		}
	}
}

type chutesReasoningWireCase struct {
	model        string
	requested    string
	wantEffort   string
	wantThinking bool
}

func TestChutesReasoningEffortsUseVerifiedWireMapping(t *testing.T) {
	assertChutesReasoningWire(t, []chutesReasoningWireCase{
		{model: "qwen3.6-27b", requested: "none", wantThinking: false},
		{model: "qwen3.6-27b", requested: "low", wantThinking: true},
		{model: "qwen3.6-27b", requested: "high", wantThinking: true},
		{model: "qwen3.8-27b", requested: "none", wantThinking: false},
		{model: "qwen3.8-27b", requested: "low", wantEffort: "low", wantThinking: true},
		{model: "qwen3.8-27b", requested: "medium", wantEffort: "medium", wantThinking: true},
		{model: "qwen3.8-27b", requested: "xhigh", wantEffort: "xhigh", wantThinking: true},
		{model: "glm-5.2", requested: "none", wantEffort: "none", wantThinking: false},
		{model: "glm-5.2", requested: "high", wantEffort: "high", wantThinking: true},
		{model: "glm-5.2", requested: "max", wantEffort: "max", wantThinking: true},
		{model: "glm-5.2", requested: "xhigh", wantEffort: "max", wantThinking: true},
		{model: "kimi-k3", requested: "low", wantEffort: "low", wantThinking: true},
		{model: "kimi-k3", requested: "minimal", wantEffort: "low", wantThinking: true},
		{model: "kimi-k3", requested: "max", wantEffort: "max", wantThinking: true},
		{model: "gemma-4-31b", requested: "none", wantThinking: false},
		{model: "gemma-4-31b", requested: "high", wantThinking: true},
	})
}

// The chutes that Chutes added on its TEE route in November and December 2026 take the controls that
// recorded requests showed (captures chutes/tee-reasoning-controls and
// chutes/deepseek-1214-uncensored-reasoning).
func TestLaterChutesTEEModelsUseVerifiedWireMapping(t *testing.T) {
	catalogtest.UseFallbackOf(t, string(catalog.ProviderChutes))
	assertChutesReasoningWire(t, []chutesReasoningWireCase{
		{model: "gemma-4-31b-it-heretic-coder3101", requested: "none", wantThinking: false},
		{model: "gemma-4-31b-it-heretic-coder3101", requested: "high", wantThinking: true},
		{model: "qwen3.8-27b-uncensored-orcarouter", requested: "none", wantThinking: false},
		{model: "qwen3.8-27b-uncensored-orcarouter", requested: "high", wantEffort: "xhigh", wantThinking: true},
		{model: "deepseek-v4.1-flash-1017-uncensored-dealignai", requested: "medium", wantEffort: "high", wantThinking: true},
		{model: "deepseek-v4.1-flash-1017-uncensored-dealignai", requested: "max", wantEffort: "max", wantThinking: true},
		{model: "deepseek-v4.1-flash-1214", requested: "none", wantEffort: "none", wantThinking: false},
		{model: "deepseek-v4.1-flash-1214", requested: "low", wantEffort: "low", wantThinking: true},
		{model: "deepseek-v4.1-flash-1214", requested: "xhigh", wantEffort: "max", wantThinking: true},
		{model: "deepseek-v4.1-flash-1214-uncensored-dealignai", requested: "none", wantEffort: "none", wantThinking: false},
		{model: "deepseek-v4.1-flash-1214-uncensored-dealignai", requested: "medium", wantEffort: "high", wantThinking: true},
		{model: "deepseek-v4.1-flash-1214-uncensored-dealignai", requested: "max", wantEffort: "max", wantThinking: true},
		{model: "glm-5.3-flash-uncensored-dealignai", requested: "none", wantEffort: "low", wantThinking: true},
		{model: "glm-5.3-flash-uncensored-dealignai", requested: "xhigh", wantEffort: "max", wantThinking: true},
		{model: "gemma-4-26b-a4b", requested: "none", wantThinking: false},
		{model: "gemma-4-26b-a4b", requested: "high", wantThinking: true},
		{model: "qwen4-35b-a3b", requested: "none", wantThinking: false},
		{model: "qwen4-35b-a3b", requested: "medium", wantEffort: "high", wantThinking: true},
		{model: "qwen4-35b-a3b", requested: "max", wantEffort: "xhigh", wantThinking: true},
	})
	// Inkling 2 Mini always reasons and takes an effort without the template switch, so a request
	// to stop reasoning gets its lowest effort.
	for field, want := range map[string]string{
		`"reasoning":{"effort":"none"}`:   "minimal",
		`"reasoning":{"enabled":false}`:   "minimal",
		`"reasoning":{"effort":"xhigh"}`:  "max",
		`"reasoning":{"enabled":true}`:    "medium",
		`"reasoning":{"max_tokens":1024}`: "",
	} {
		body, _, _ := providerBody(t, "/v1/chat/completions", chutesBodyForModel("inkling-2-mini", field))
		encoded, _ := json.Marshal(body)
		if got := rawString(body["reasoning_effort"]); (want != "" && got != want) || got == "" || strings.Contains(string(encoded), "chat_template_kwargs") || strings.Contains(string(encoded), `"reasoning":`) {
			t.Errorf("inkling-2-mini with %s: reasoning_effort = %q, want %q without a template switch: %s", field, got, want, encoded)
		}
	}
	// Ergo always reasons and takes no control, so none reaches it.
	for _, field := range []string{`"reasoning":{"effort":"none"}`, `"reasoning":{"effort":"high"}`, `"reasoning":{"enabled":false}`} {
		body, _, _ := providerBody(t, "/v1/chat/completions", chutesBodyForModel("deployment:chutes-ergo", field))
		if encoded, _ := json.Marshal(body); strings.Contains(string(encoded), "reasoning") || strings.Contains(string(encoded), "chat_template_kwargs") {
			t.Errorf("ergo with %s: a reasoning control reached Chutes: %s", field, encoded)
		}
	}
}

func assertChutesReasoningWire(t *testing.T, tests []chutesReasoningWireCase) {
	t.Helper()
	for _, test := range tests {
		t.Run(test.model+"/"+test.requested, func(t *testing.T) {
			state := resolveChutesState(t, fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hi"}],"reasoning":{"effort":%q}}`, test.model, test.requested))
			if err := state.Adapter.ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatalf("SanitizeRequest returned error: %v", err)
			}
			request, err := state.Resolution.ToBifrost(&schemas.BifrostContext{})
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			encoded, bifrostErr := prepareChutesChatBody(
				schemas.NewBifrostContext(context.Background(), schemas.NoDeadline),
				request.ChatRequest,
				false,
			)
			if bifrostErr != nil {
				t.Fatalf("prepareChutesChatBody returned error: %v", bifrostErr)
			}
			var body map[string]json.RawMessage
			if err := sonic.Unmarshal(encoded, &body); err != nil {
				t.Fatalf("decode Chutes wire request: %v", err)
			}
			if got := rawString(body["reasoning_effort"]); got != test.wantEffort {
				t.Fatalf("wire reasoning_effort = %q, want %q\n%s", got, test.wantEffort, encoded)
			}
			var template map[string]bool
			if err := sonic.Unmarshal(body["chat_template_kwargs"], &template); err != nil {
				t.Fatalf("decode chat_template_kwargs: %v\n%s", err, encoded)
			}
			if template["thinking"] != test.wantThinking || template["enable_thinking"] != test.wantThinking {
				t.Fatalf("wire thinking controls = %#v, want %t\n%s", template, test.wantThinking, encoded)
			}
			if _, exists := body["reasoning"]; exists {
				t.Fatalf("neutral reasoning object reached Chutes wire: %s", encoded)
			}
		})
	}
}

func TestChutesReasoningPolicyRejectsUnreviewedControls(t *testing.T) {
	// Each request passes without the control, so each refusal is the control's.
	// The provider prefix keeps routing on Chutes, where other providers also
	// serve GLM 5.2.
	for _, model := range []string{"provider:chutes glm-5.2", "provider:chutes kimi-k3"} {
		if err := validateResolvedChat(t, chutesBodyForModel(model, "")); err != nil {
			t.Fatalf("the %s request without a reasoning control was refused: %v", model, err)
		}
	}
}

// A reasoning control that a Chutes model lacks reaches it as its nearest setting: a token budget
// as an effort, and none as the lowest effort of a model that always reasons.
func TestChutesReasoningControlsMapToTheNearestSetting(t *testing.T) {
	for _, test := range []struct{ model, field, want string }{
		{"provider:chutes glm-5.2", `"reasoning":{"max_tokens":100}`, `"reasoning_effort":"high"`},
		{"provider:chutes glm-5.2", `"reasoning_max_tokens":100`, `"reasoning_effort":"high"`},
		{"kimi-k3", `"reasoning_effort":"none"`, `"reasoning_effort":"low"`},
		{"qwen3.8-27b", `"reasoning":{"enabled":true}`, `"reasoning_effort":"medium"`},
	} {
		body, _, _ := providerBody(t, "/v1/chat/completions", chutesBodyForModel(test.model, test.field))
		if encoded, _ := json.Marshal(body); !strings.Contains(string(encoded), test.want) {
			t.Errorf("%s with %s: provider body %s, want %s", test.model, test.field, encoded, test.want)
		}
	}
}

func TestChutesBinaryReasoningEnabledControl(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		state := resolveChutesState(t, chutesBodyForModel("qwen3.6-27b", fmt.Sprintf(`"reasoning":{"enabled":%t}`, enabled)))
		if err := state.Adapter.ValidateRequest(state); err != nil {
			t.Fatalf("ValidateRequest enabled=%t: %v", enabled, err)
		}
		if err := state.Adapter.SanitizeRequest(state); err != nil {
			t.Fatalf("SanitizeRequest enabled=%t: %v", enabled, err)
		}
		request, err := state.Resolution.ToBifrost(&schemas.BifrostContext{})
		if err != nil {
			t.Fatal(err)
		}
		encoded, bifrostErr := prepareChutesChatBody(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), request.ChatRequest, false)
		if bifrostErr != nil {
			t.Fatal(bifrostErr)
		}
		var body struct {
			ChatTemplateKwargs map[string]bool `json:"chat_template_kwargs"`
		}
		if err := sonic.Unmarshal(encoded, &body); err != nil {
			t.Fatal(err)
		}
		if body.ChatTemplateKwargs["thinking"] != enabled || body.ChatTemplateKwargs["enable_thinking"] != enabled {
			t.Fatalf("binary reasoning enabled=%t produced %#v", enabled, body.ChatTemplateKwargs)
		}
	}
}

func TestQwen38TakesAnEffortAndASwitch(t *testing.T) {
	state := resolveChutesState(t, chutesBodyForModel("qwen3.8-27b", `"reasoning":{"enabled":true,"effort":"low"}`))
	if err := state.Adapter.ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error for explicit effort: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("explicit Qwen3.8 effort returned error: %v", err)
	}

	state = resolveChutesState(t, chutesBodyForModel("qwen3.8-27b", `"reasoning":{"enabled":false}`))
	if err := state.Adapter.ValidateRequest(state); err != nil {
		t.Fatalf("ValidateRequest returned error: %v", err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("explicit reasoning disablement returned error: %v", err)
	}
}

func TestChutesFieldPolicyIsClosedOverTheSharedChatSurface(t *testing.T) {
	unsupportedValues := map[string]string{
		"audio":                      `{"format":"wav","voice":"alloy"}`,
		"container":                  `"container_123"`,
		"context_management":         `{"edits":[{"type":"compact_20260112"}]}`,
		"fallbacks":                  `["provider:openai gpt-5-nano"]`,
		"function_call":              `"auto"`,
		"functions":                  `[{"name":"lookup","parameters":{"type":"object"}}]`,
		"inference_geo":              `"us"`,
		"logit_bias":                 `{"42":1}`,
		"logprobs":                   `true`,
		"instructions":               `"be brief"`,
		"max_output_tokens":          `16`,
		"modalities":                 `["text","audio"]`,
		"moderation":                 `{"model":"omni-moderation-latest"}`,
		"n":                          `2`,
		"prompt_cache_isolation_key": `"tenant-a"`,
		"prompt_cache_key":           `"tenant-a"`,
		"prompt_cache_options":       `{"type":"ephemeral"}`,
		"reasoning_display":          `"summarized"`,
		"speed":                      `"fast"`,
		"text":                       `{"verbosity":"low"}`,
		"top_logprobs":               `1`,
		"web_search_options":         `{}`,
	}
	// The request passes without the field, so each refusal is the field's.
	if err := validateResolvedChat(t, chutesBody("")); err != nil {
		t.Fatalf("the Chutes request without a field was refused: %v", err)
	}
	// Chutes has no control for these settings, which only tune a reply, so a request with one
	// reaches Chutes without it. Stop sequences reach it as stop.
	leftOut := map[string]string{
		"cache_control":          `{"type":"ephemeral"}`,
		"prediction":             `{"type":"content","content":"hello"}`,
		"prompt_cache_retention": `"24h"`,
		"stop_sequences":         `["DONE"]`,
		"task_budget":            `{"type":"tokens","total":20000}`,
		"verbosity":              `"high"`,
	}
	for field := range catalog.KnownFields(catalog.RouteChat) {
		// Gateway-only metadata is consumed before provider validation.
		if chutesAllowedChatFields[field] || field == "policy" || field == "encryption_keys" || field == "plugins" {
			continue
		}
		if value, tunes := leftOut[field]; tunes {
			body, _, _ := providerBody(t, "/v1/chat/completions", chutesBody(fmt.Sprintf("%q:%s", field, value)))
			if _, sent := body[field]; sent || field == "stop_sequences" && string(body["stop"]) != value {
				t.Fatalf("shared field %q reached Chutes: %v", field, body)
			}
			continue
		}
		value, covered := unsupportedValues[field]
		if !covered {
			t.Fatalf("shared field %q has no Chutes policy fixture", field)
		}
		t.Run(field, func(t *testing.T) {
			if validateResolvedChat(t, chutesBody(fmt.Sprintf("%q:%s", field, value))) == nil {
				t.Fatalf("shared field %q bypassed the closed Chutes policy", field)
			}
		})
	}
}

// Chutes serves only the Standard tier, which Fast and Ultrafast fall back to.
func TestChutesServesStandardServiceTierWithoutSendingIt(t *testing.T) {
	for _, tier := range []string{"auto", "default", "standard", "priority", "fast", "ultrafast"} {
		field := fmt.Sprintf(`"service_tier":%q`, tier)
		for path, body := range map[string]string{
			"/v1/chat/completions": chutesBodyForModel("chutes-glm-5.2", field),
			"/v1/responses":        `{"model":"chutes-glm-5.2","input":"hi",` + field + `}`,
		} {
			t.Run(tier+" "+path, func(t *testing.T) {
				sent, _, _ := providerBody(t, path, body)
				if value, ok := sent["service_tier"]; ok {
					t.Fatalf("service_tier %s reached Chutes", value)
				}
			})
		}
	}
	// Chutes has no Flex, and a Flex request runs only at Flex, so routing refuses it.
	var refusal catalog.APIError
	if err := validateResolvedChat(t, chutesBodyForModel("chutes-glm-5.2", `"service_tier":"flex"`)); !errors.As(err, &refusal) || refusal.Code != "service_tier_unavailable" {
		t.Fatalf("Flex on Chutes = %v, want service_tier_unavailable", err)
	}
}

func TestChutesRequestMetadataIsConsumedBeforeProviderValidation(t *testing.T) {
	source, err := policy.CompileSource([]byte(`{"delegation":{"requests":["routing.filter"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	empty, err := policy.CompileSource([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}, {Scope: policy.KeyScope, Value: empty}})
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(`{"model":"provider:chutes qwen3.6-27b","messages":[{"role":"user","content":"hi"}],"encryption_keys":{"providers":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},"policy":{"routing":{"filter": "provider.id == \"chutes\""}}}`),
		Policy: config,
	})
	if err != nil {
		t.Fatal(err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	for _, field := range []string{"policy", "encryption_keys"} {
		if _, exists := state.Resolution.RawBody()[field]; exists {
			t.Fatalf("request %s reached the provider body", field)
		}
	}
	if err := state.Adapter.ValidateRequest(state); err != nil {
		t.Fatalf("valid request policy blocked Chutes: %v", err)
	}
}

func TestChutesModelCapabilitiesGateStructuredOutput(t *testing.T) {
	state := resolveChutesState(t, chutesBody(`"response_format":{"type":"json_object"}`))
	if err := state.Adapter.ValidateRequest(state); err != nil {
		t.Fatalf("Chutes structured output was rejected: %v", err)
	}
	state.Resolution.Deployment.Capabilities.StructuredOutputs = false
	if err := state.Adapter.ValidateRequest(state); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("deployment without structured output was accepted: %v", err)
	}
}

func TestEveryChutesDeploymentHoldCoversMaximumReportedUsage(t *testing.T) {
	catalogtest.UseFallbackOf(t, string(catalog.ProviderChutes))
	for _, deployment := range currentChutesDeployments(t) {
		for _, limit := range []struct {
			name  string
			field string
		}{
			{name: "provider default"},
			{name: "explicit limit", field: `,"max_tokens":32`},
		} {
			t.Run(deployment.ID+"/"+limit.name, func(t *testing.T) {
				state := resolveChutesState(t, fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hold coverage"}]%s}`, "deployment:"+deployment.ID, limit.field))
				if state.Resolution.Deployment.ID != deployment.ID {
					t.Fatalf("resolved deployment = %q, want %q", state.Resolution.Deployment.ID, deployment.ID)
				}
				if err := state.Adapter.ValidateRequest(state); err != nil {
					t.Fatalf("ValidateRequest returned error: %v", err)
				}
				if err := state.Adapter.SanitizeRequest(state); err != nil {
					t.Fatalf("SanitizeRequest returned error: %v", err)
				}
				if err := state.Adapter.EstimateHold(state); err != nil {
					t.Fatalf("EstimateHold returned error: %v", err)
				}
				input := state.Resolution.InputTokenLimit()
				output := state.Resolution.OutputTokenLimit()
				state.Signals = &StandardSignals{
					Cached:     input / 2,
					Completion: output,
					Prompt:     input,
					Reasoning:  output,
				}
				if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
					t.Fatalf("CalculateUpstreamCost returned error: %v", err)
				}
				if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
					t.Fatalf("hold under-reserved Chutes usage: hold=%s final=%s holdMeters=%#v finalMeters=%#v", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD, state.Hold.Meters, state.FinalMeters)
				}
			})
		}
	}
}

func TestEveryChutesDeploymentPricesCompleteUsageExactly(t *testing.T) {
	catalogtest.UseFallbackOf(t, string(catalog.ProviderChutes))
	for _, deployment := range currentChutesDeployments(t) {
		t.Run(deployment.ID, func(t *testing.T) {
			state := resolveChutesState(t, fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"pricing"}]}`, "deployment:"+deployment.ID))
			if state.Resolution.Deployment.ID != deployment.ID {
				t.Fatalf("resolved deployment = %q, want %q", state.Resolution.Deployment.ID, deployment.ID)
			}
			state.Signals = &StandardSignals{
				Cached:     billing.MillionTokens,
				Completion: 2 * billing.MillionTokens,
				Prompt:     2 * billing.MillionTokens,
				Reasoning:  billing.MillionTokens,
			}
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatalf("CalculateUpstreamCost returned error: %v", err)
			}

			// A dated state can change a price, so the rates are those of the record in effect.
			pricing := billing.WithReasoningTokenFallback(state.Resolution.Deployment.Pricing)
			wantTotal := new(money.USD)
			for _, meterKey := range []string{
				billing.MeterInputTokens,
				billing.MeterCachedInputTokens,
				billing.MeterOutputTokens,
				billing.MeterReasoningTokens,
			} {
				rateKey, rate, ok := billing.PricingRate(pricing, meterKey, billing.TokenRateForPrompt(state.Signals.PromptTokens()))
				if !ok || rate.Sign() <= 0 {
					t.Fatalf("catalog omitted positive %s pricing: %#v", meterKey, deployment.Pricing)
				}
				meter := findMeterEstimate(state.FinalMeters, meterKey)
				if meter == nil {
					t.Fatalf("final pricing omitted %s meter: %#v", meterKey, state.FinalMeters)
				}
				if meter.Quantity != fmt.Sprint(billing.MillionTokens) || meter.RateKey != rateKey ||
					meter.RateUSD != rate.String() || meter.AmountUSD != rate.String() {
					t.Fatalf("%s meter = %#v, want one million tokens at %s/%s", meterKey, meter, rateKey, rate)
				}
				wantTotal.Add(wantTotal, rate)
			}
			if state.UpstreamCostUSD != wantTotal.String() {
				t.Fatalf("upstream cost = %s, want exact meter sum %s", state.UpstreamCostUSD, wantTotal)
			}
		})
	}
}

func TestChutesMissingUsageProducesNoCharge(t *testing.T) {
	catalogtest.UseFallbackOf(t, string(catalog.ProviderChutes))
	for _, deployment := range currentChutesDeployments(t) {
		t.Run(deployment.ID, func(t *testing.T) {
			state := resolveChutesState(t, fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"missing usage"}]}`, "deployment:"+deployment.ID))
			if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
				t.Fatalf("CalculateUpstreamCost returned error: %v", err)
			}
			if state.UpstreamCostUSD != billing.ZeroChargeUSD || len(state.FinalMeters) != 0 {
				t.Fatalf("missing usage was charged: cost=%s meters=%#v", state.UpstreamCostUSD, state.FinalMeters)
			}
		})
	}
}

func TestChutesTopLevelReasoningUsageIsAccounted(t *testing.T) {
	var usage schemas.BifrostLLMUsage
	if err := sonic.UnmarshalString(`{"prompt_tokens":5,"completion_tokens":10,"total_tokens":15,"reasoning_tokens":7}`, &usage); err != nil {
		t.Fatalf("decode Chutes usage: %v", err)
	}
	signals := signalsFromUsage(&usage)
	if signals == nil || signals.Prompt != 5 || signals.Completion != 10 || signals.Reasoning != 7 {
		t.Fatalf("top-level Chutes usage was not normalized: %#v", signals)
	}

	signals = signalsFromUsage(&schemas.BifrostLLMUsage{
		CompletionTokens: 10,
		ReasoningTokens:  7,
		CompletionTokensDetails: &schemas.ChatCompletionTokensDetails{
			ReasoningTokens: 3,
		},
	})
	if signals == nil || signals.Reasoning != 3 {
		t.Fatalf("standard nested reasoning usage must take precedence: %#v", signals)
	}
}

type chutesCatalogDeployment struct {
	ID             string
	Pricing        billing.Pricing            `json:"pricing"`
	RetirementDate *string                    `json:"retirementDate"`
	Routes         map[string]json.RawMessage `json:"routes"`
}

func currentChutesDeployments(t *testing.T) []chutesCatalogDeployment {
	t.Helper()
	var deployments map[string]json.RawMessage
	if err := sonic.Unmarshal(activeCatalogRecords(t, "deployments"), &deployments); err != nil {
		t.Fatalf("decode public deployments: %v", err)
	}
	result := make([]chutesCatalogDeployment, 0)
	for id, raw := range deployments {
		var deployment chutesCatalogDeployment
		if err := sonic.Unmarshal(raw, &deployment); err != nil {
			t.Fatalf("decode deployment %s: %v", id, err)
		}
		// A Chutes deployment serves on exactly one route: end to end encrypted or Standard.
		for _, routeID := range []string{"chutes-chat-completions-tee", "chutes-chat-completions"} {
			if _, ok := deployment.Routes[routeID]; !ok {
				continue
			}
			// A retired record stays in the catalog and serves no request.
			if _, serving := testDeploymentForRoute(catalog.ProviderChutes, id, catalog.RouteChat); !serving {
				if date := deployment.RetirementDate; date == nil || *date > time.Now().UTC().Format(time.DateOnly) {
					t.Fatalf("%s serves no request before its retirement date", id)
				}
				continue
			}
			deployment.ID = id
			result = append(result, deployment)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	if len(result) == 0 {
		t.Fatal("catalog contains no Chutes deployments")
	}
	return result
}

func resolveChutesState(t *testing.T, body string) *State {
	t.Helper()
	var request map[string]json.RawMessage
	if err := sonic.Unmarshal([]byte(body), &request); err != nil {
		t.Fatalf("decode Chutes test request: %v", err)
	}
	model := rawString(request["model"])
	if model != "" && !strings.ContainsAny(model, "/: ") {
		encodedModel, err := sonic.Marshal("provider:chutes " + model)
		if err != nil {
			t.Fatalf("encode Chutes-qualified model: %v", err)
		}
		request["model"] = encodedModel
		encodedRequest, err := sonic.Marshal(request)
		if err != nil {
			t.Fatalf("encode Chutes test request: %v", err)
		}
		body = string(encodedRequest)
	}
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: "POST",
		Path:   "/v1/chat/completions",
		Body:   []byte(body),
	})
	if err != nil {
		t.Fatalf("ResolveRequest returned error: %v", err)
	}
	if resolution.Provider != catalog.ProviderChutes {
		t.Fatalf("resolved provider = %q, want Chutes", resolution.Provider)
	}
	return NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
}

func chutesBody(field string) string {
	return chutesBodyForModel("qwen3.6-27b", field)
}

// chutesBodyForModel is a minimal chat request for a model, with a field when one is given.
func chutesBodyForModel(model string, field string) string {
	if field != "" {
		field = "," + field
	}
	return fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hi"}]%s}`, model, field)
}

func assertRawNumber(t *testing.T, body map[string]json.RawMessage, name string, want float64) {
	t.Helper()
	var got float64
	if err := sonic.Unmarshal(body[name], &got); err != nil || got != want {
		t.Fatalf("%s = %s, want %v", name, body[name], want)
	}
}

func TestChutesUnknownHostingAcceptsTheOperatorsModelName(t *testing.T) {
	unknown := &State{Resolution: &catalog.ResolvedRequest{Model: "glm-5.2-fast", Deployment: catalog.Deployment{
		Hosting:  catalog.HostingUnknown,
		Upstream: catalog.Upstream{Model: "zai-org/GLM-5.2-Fast"},
	}}}
	if err := validateActualResponseModel(unknown, "glm-5.2-fast-preview"); err != nil {
		t.Fatalf("operator's own model name was refused: %v", err)
	}
	observeActualResponseModel(unknown, "glm-5.2-fast-preview")
	if err := validateActualResponseModel(unknown, "qwen3.8-max"); err != ErrProviderExecutionMismatch {
		t.Fatalf("reply that changes model mid-reply = %v, want ErrProviderExecutionMismatch", err)
	}

	known := &State{Resolution: &catalog.ResolvedRequest{Model: "glm-5.2-fast", Deployment: catalog.Deployment{
		Upstream: catalog.Upstream{Model: "zai-org/GLM-5.2-Fast"},
	}}}
	if err := validateActualResponseModel(known, "glm-5.2-fast-preview"); err != ErrProviderExecutionMismatch {
		t.Fatalf("a known hosting accepted another model name: %v", err)
	}
}
