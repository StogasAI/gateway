package catalog

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// listedRequest is a request to an interface with some fields about its models and a short prompt.
func listedRequest(path, fields string) RequestInput {
	prompt := `"messages":[{"role":"user","content":"hi"}]`
	switch path {
	case "/v1/responses":
		prompt = `"input":"hi"`
	case "/v1/messages":
		prompt += `,"max_tokens":100`
	}
	if fields != "" {
		fields += ","
	}
	return RequestInput{Path: path, Body: []byte("{" + fields + prompt + "}"),
		AvailableCredentials: map[string][]int{"openai": {0, 1}, "anthropic": {0}, "azure": {0}}}
}

var everyInterface = []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"}

// TestARequestTriesItsModelsInOrder covers the models that a request lists after its first: how many of its deployments
// it calls and in which order after each cause of a failure, on every interface and in every form of the list.
func TestARequestTriesItsModelsInOrder(t *testing.T) {
	loadTestCatalog(t)
	const (
		sol, fable, luna, haiku = "openai-gpt-5.6-sol", "anthropic-claude-fable-5", "openai-gpt-6-luna", "anthropic-claude-haiku-5-5"
		pinned                  = `"model":"deployment:` + sol + `","models":["deployment:` + fable + `"]`
	)
	sorted := func(routing string) *policy.Config {
		return composedPolicy(t, `{"routing":{`+routing+`},"rules":{"defaults":{"mode":"default","routing":{"sort":[{"by":"deployment.id"}]}}}}`)
	}
	byID, none := sorted(`"missingEncryptionKeys":"skip"`), composedPolicy(t, `{"routing":{"fallbacks":0}}`)
	for _, test := range []struct {
		name, fields string
		config       *policy.Config
		// account and other are the calls while each one fails with that cause.
		account, other string
	}{
		{"a model with a second credential", pinned, nil, sol + "#0 " + sol + "#1 " + fable + "#0", sol + "#0 " + fable + "#0 " + sol + "#1"},
		{"four models", `"model":"deployment:` + sol + `","models":["deployment:` + fable + `","deployment:` + luna + `","deployment:` + haiku + `"]`, nil,
			sol + "#0 " + fable + "#0 " + luna + "#0", sol + "#0 " + fable + "#0 " + luna + "#0"},
		{"no model field", `"models":["deployment:` + sol + `","deployment:` + fable + `"]`, nil, sol + "#0 " + sol + "#1 " + fable + "#0", sol + "#0 " + fable + "#0 " + sol + "#1"},
		{"one model", `"models":["deployment:` + sol + `"]`, nil, sol + "#0", sol + "#0"},
		{"the same model twice", `"model":"` + "deployment:" + sol + `","models":["deployment:openai-gpt-5-6-SOL"]`, nil, sol + "#0", sol + "#0"},
		{"an empty list", `"model":"deployment:` + sol + `","models":[],"fallbacks":null`, nil, sol + "#0", sol + "#0"},
		{"another name of the list", `"model":"deployment:` + fable + `","fallbacks":["deployment:` + haiku + `"]`, nil, fable + "#0 " + haiku + "#0", fable + "#0 " + haiku + "#0"},
		{"a list of objects", `"model":"deployment:` + fable + `","fallbacks":[{"model":"deployment:` + haiku + `"},"deployment:` + luna + `"]`, nil,
			fable + "#0 " + haiku + "#0 " + luna + "#0", fable + "#0 " + haiku + "#0 " + luna + "#0"},
		{"both names of the list", pinned + `,"fallbacks":["deployment:` + fable + `"]`, nil, sol + "#0 " + sol + "#1 " + fable + "#0", sol + "#0 " + fable + "#0 " + sol + "#1"},

		{"a policy that allows none", pinned, none, sol + "#0", sol + "#0"},
		{"a default that allows none", pinned, composedPolicy(t, `{"rules":{"one":{"mode":"default","routing":{"fallbacks":0}}}}`), sol + "#0", sol + "#0"},
		{"a policy that allows one", pinned, composedPolicy(t, `{"routing":{"fallbacks":1}}`), sol + "#0 " + fable + "#0", sol + "#0 " + fable + "#0"},
		{"a policy that allows two", pinned, composedPolicy(t, `{"routing":{"fallbacks":2}}`), sol + "#0 " + sol + "#1 " + fable + "#0", sol + "#0 " + fable + "#0 " + sol + "#1"},
		{"a policy that moves to the next model", pinned, composedPolicy(t, `{"routing":{"fallbackOrder":"models"}}`), sol + "#0 " + fable + "#0 " + sol + "#1", sol + "#0 " + fable + "#0 " + sol + "#1"},
		{"a policy that stays at the model", pinned, composedPolicy(t, `{"routing":{"fallbackOrder":"credentials"}}`), sol + "#0 " + sol + "#1 " + fable + "#0", sol + "#0 " + sol + "#1 " + fable + "#0"},

		// The order of the names stands above the sort, which would put Anthropic first.
		{"names above the sort", `"model":"provider:openai gpt-5.6-sol","models":["provider:anthropic claude-fable-5"]`, byID,
			sol + "#0 " + sol + "#1 " + fable + "#0", sol + "#0 " + fable + "#0 " + fable + "-us#0"},
		// Two names can stand for the same deployment, whose credentials are called once each.
		{"a model and its deployment", `"model":"deployment:` + sol + `","models":["provider:openai gpt-5.6-sol","deployment:` + fable + `"]`, byID,
			sol + "#0 " + sol + "#1 " + fable + "#0", sol + "#0 " + fable + "#0 " + sol + "#1"},
		{"one deployment under two names", `"model":"deployment:anthropic-claude-opus-4-5","models":["provider:anthropic claude-opus-4-5"]`, byID,
			"anthropic-claude-opus-4-5#0", "anthropic-claude-opus-4-5#0"},
		{"flex, then standard", `"model":"deployment:openai-gpt-5.6-sol-flex","models":["provider:openai gpt-5.6-sol"]`, byID,
			"openai-gpt-5.6-sol-flex#0 openai-gpt-5.6-sol-flex#1 " + sol + "#0", "openai-gpt-5.6-sol-flex#0 " + sol + "#0 openai-gpt-5.6-sol-flex#1"},
		{"auto as the last resort", `"model":"deployment:` + sol + `","models":["auto"],"provider":{"only":["openai","anthropic"]}`, byID,
			sol + "#0 " + sol + "#1 " + fable + "#0", sol + "#0 " + fable + "#0 anthropic-claude-fable-5-1#0"},

		// A model that nothing can serve is passed over.
		{"a model that nobody serves", `"model":"deployment:` + unsupportedDeployment + `","models":["deployment:` + fable + `"]`, nil, fable + "#0", fable + "#0"},
		{"a model without a credential", `"model":"deployment:aws-gpt-6.1-sol","models":["deployment:` + fable + `"]`, nil, fable + "#0", fable + "#0"},
		{"a model that a policy leaves out", pinned, composedPolicy(t, `{"routing":{"nodes":{"deny":["gpt-5.6-sol"]}}}`), fable + "#0", fable + "#0"},
		{"a model that a filter leaves out", pinned, composedPolicy(t, `{"routing":{"filter":"provider.id == 'anthropic'"}}`), fable + "#0", fable + "#0"},
		{"a model that the request leaves out", pinned + `,"provider":{"only":["anthropic"]}`, nil, fable + "#0", fable + "#0"},
		{"the last model", `"model":"deployment:` + fable + `","models":["deployment:aws-gpt-6.1-sol"]`, nil, fable + "#0", fable + "#0"},
		{"a fourth model after one that nobody serves", `"model":"deployment:` + sol + `","models":["deployment:` + unsupportedDeployment + `","deployment:` + fable + `","deployment:` + luna + `"]`, nil,
			sol + "#0 " + fable + "#0 " + luna + "#0", sol + "#0 " + fable + "#0 " + luna + "#0"},

		// Each model stays at the provider that comes first for it.
		{"no other provider", `"model":"gpt-5.6-sol","models":["provider:anthropic claude-fable-5"],"provider":{"allow_fallbacks":false}`,
			sorted(`"nodes":{"allow":["deployment:azure-gpt-5.6-sol","deployment:` + sol + `","deployment:` + fable + `"]}`),
			"azure-gpt-5.6-sol#0 " + fable + "#0", "azure-gpt-5.6-sol#0 " + fable + "#0"},
	} {
		for _, path := range everyInterface {
			t.Run(test.name+path, func(t *testing.T) {
				input := listedRequest(path, test.fields)
				input.Policy = test.config
				for cause, want := range map[FailureCause]string{AccountFailure: test.account, DeploymentFailure: test.other} {
					if got := strings.Join(callsAfterFailures(t, input, cause), " "); got != want {
						t.Errorf("cause %d: calls %s, want %s", cause, got, want)
					}
				}
			})
		}
	}
}

// TestARefusalNamesThePlaceOfItsModel: a wrong or unknown name fails the request wherever it stands, and names that all
// fail for the state of the catalog, a policy or a credential give the refusal of the first, unless only a later one
// says more than that no credential reaches it.
func TestARefusalNamesThePlaceOfItsModel(t *testing.T) {
	loadTestCatalog(t)
	const sol, batch = `"model":"deployment:openai-gpt-5.6-sol"`, "deployment:" + unsupportedDeployment
	long := `["` + strings.Join(slices.Repeat([]string{"gpt-5.6-sol"}, maxRoutingItems+1), `","`) + `"]`
	denies := composedPolicy(t, `{"routing":{"nodes":{"deny":["gpt-5.6-sol"]}}}`)
	for _, test := range []struct {
		fields               string
		config               *policy.Config
		code, param, message string
		// messages is the message on the Messages interface, and messagesParam the place, where they differ.
		messagesParam, messages string
	}{
		{fields: sol + `,"models":["gpt-9"]`, code: "model_not_found", param: "models[0]", messagesParam: "models.0", message: "The model 'gpt-9' does not exist. GET /v1/models lists all IDs."},
		{fields: sol + `,"fallbacks":["gpt-5.6-sol",{"model":"group:gpt-9"}]`, code: "model_not_found", param: "fallbacks[1].model", messagesParam: "fallbacks.1.model",
			message: "The group 'gpt-9' does not exist. GET /v1/models lists all IDs."},
		{fields: `"model":"vendor:openai","models":["gpt-5.6-sol"]`, code: "invalid_request", param: "model", message: `Unknown kind "vendor" in "vendor:openai".`},
		{fields: sol + `,"models":["gpt-5.6-sol","gpt-5.6-sol gpt-5.6-luna"]`, code: "invalid_request", param: "models[1]", messagesParam: "models.1",
			message: `"gpt-5.6-sol gpt-5.6-luna" has more than one model, group or deployment.`},
		{fields: `"model":""`, code: "invalid_request", param: "model", message: "'model' is empty. Name a model."},
		{fields: `"model":" ","models":["gpt-5.6-sol"]`, code: "invalid_request", param: "model", message: "'model' is empty. Name a model."},
		{fields: `"model":null,"models":["gpt-5.6-sol"]`, code: "invalid_request", param: "model", message: "'model' is empty. Name a model."},
		{fields: sol + `,"models":["gpt-5.6-sol"," "]`, code: "invalid_request", param: "models[1]", messagesParam: "models.1",
			message: "'models[1]' is empty. Name a model.", messages: "'models.1' is empty. Name a model."},
		{fields: sol + `,"fallbacks":[{}]`, code: "invalid_request", param: "fallbacks[0].model", messagesParam: "fallbacks.0.model",
			message: "'fallbacks[0].model' is empty. Name a model.", messages: "'fallbacks.0.model' is empty. Name a model."},
		{fields: sol + `,"models":["gpt-5.6-sol"],"fallbacks":["gpt-5.6-luna"]`, code: "invalid_request", param: "fallbacks", message: "'models' and 'fallbacks' have different values. Send only one of them."},
		{fields: sol + `,"models":` + long, code: "invalid_request", param: "models", message: "'models' has too many models. Use at most 32."},

		{fields: `"model":"` + batch + `","models":["deployment:aws-gpt-6.1-sol"]`, code: "model_not_found", param: "model", message: "The requested model is not available. Choose another model."},
		{fields: `"models":["` + batch + `"]`, code: "model_not_found", param: "models[0]", messagesParam: "models.0", message: "The requested model is not available. Choose another model."},
		{fields: `"model":"deployment:aws-gpt-6.1-sol","models":["` + batch + `"]`, code: "model_not_found", param: "models[0]", messagesParam: "models.0",
			message: "The requested model is not available. Choose another model."},
		{fields: `"model":"deployment:aws-gpt-6.1-sol","models":["deployment:aws-gpt-6.1-sol-us"]`, code: "model_unavailable", message: ErrModelUnavailable.Message},
		{fields: `"model":"deployment:aws-gpt-6.1-sol","models":["gpt-5.6-sol"]`, config: denies, code: "model_unavailable",
			message: "The routing settings of the organization policy allow no deployment for this request. Change the request or the policy."},
		{fields: sol + `,"models":["claude-fable-5"],"provider":{"only":["aws"]}`, code: "provider_not_allowed", message: ErrProviderSelection.Message},
		// The input can reach a tie of the second model, whose order the policies leave open.
		{fields: sol + `,"models":["provider:azure gpt-5.6-sol"]`, code: "deployment_ambiguous", message: "The request matches several deployments: azure-gpt-5.6-sol, azure-gpt-5.6-sol-apac, "},
	} {
		for _, path := range everyInterface {
			input := listedRequest(path, test.fields)
			input.Policy = test.config
			_, err := ResolveRequest(input)
			param, message := test.param, test.message
			if path == "/v1/messages" {
				if test.messagesParam != "" {
					param = test.messagesParam
				}
				if test.messages != "" {
					message = test.messages
				}
			}
			status := 400
			if test.code == "model_not_found" {
				status = 404
			}
			if got := PublicError(err); err == nil || got.StatusCode != status || got.Code != test.code || got.Param != param || !strings.Contains(got.Message, message) {
				t.Errorf("%s with %s: %+v, want %d %s at %q: %s", path, test.fields, got, status, test.code, param, message)
			}
		}
	}
}

// TestAModelListTakesOnlyModels holds the lists to their form, in the words of each interface.
func TestAModelListTakesOnlyModels(t *testing.T) {
	loadTestCatalog(t)
	for fields, want := range map[string][2]string{
		`"models":"gpt-5.6-sol"`:    {"Invalid type for 'models': expected an array, but got a string instead.", "models: Input should be a valid array"},
		`"models":[{"model":"a"}]`:  {"Invalid type for 'models[0]': expected a string, but got an object instead.", "models.0: Input should be a valid string"},
		`"models":[null]`:           {"Invalid type for 'models[0]': expected a string, but got null instead.", "models.0: Input does not match the expected shape."},
		`"fallbacks":true`:          {"Invalid type for 'fallbacks': expected an array, but got a boolean instead.", "fallbacks: Input should be a valid array"},
		`"fallbacks":[7]`:           {"Invalid type for 'fallbacks[0]': expected a string or an object, but got an integer instead.", "fallbacks.0: Input does not match the expected shape."},
		`"fallbacks":[{"model":7}]`: {"Invalid type for 'fallbacks[0].model': expected a string, but got an integer instead.", "fallbacks.0.model: Input should be a valid string"},
		`"fallbacks":[{"model":"claude-fable-5","messages":[{"role":"user","content":"x"}]}]`: {
			"'messages' is not supported in 'fallbacks'. Every model gets the messages of the request.", "'messages' is not supported in 'fallbacks'. Every model gets the messages of the request."},
	} {
		for index, path := range []string{"/v1/chat/completions", "/v1/messages"} {
			if _, err := ResolveRequest(listedRequest(path, `"model":"deployment:openai-gpt-5.6-sol",`+fields)); err == nil || !strings.HasSuffix(err.Error(), want[index]) {
				t.Errorf("%s with %s: %v, want %s", path, fields, err, want[index])
			}
		}
	}
	// Anthropic's own word lets Anthropic choose the model, so the request goes on without it and says so.
	word := `"model":"deployment:anthropic-claude-fable-5","fallbacks":"default"`
	resolved, err := ResolveRequest(listedRequest("/v1/messages", word))
	if err != nil || !slices.Equal(resolved.DroppedParams(), []string{policy.UnknownFields}) || slices.Contains(resolved.params.names, "models") {
		t.Fatalf("%+v, %v", resolved, err)
	}
	strict := listedRequest("/v1/messages", word)
	strict.Policy = composedPolicy(t, `{"routing":{"dropParameters":false}}`)
	if _, err := ResolveRequest(strict); PublicError(err).Code != "unsupported_parameter" || !strings.Contains(err.Error(), "fallbacks") {
		t.Fatalf("a policy that lets no parameter go: %v", err)
	}
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		if _, err := ResolveRequest(listedRequest(path, word)); PublicError(err).Param != "fallbacks" {
			t.Errorf("%s: %v", path, err)
		}
	}
}

// TestPoliciesReadTheModelThatAPairServes: a condition reads the one name that a pair would serve, as if the request
// named it alone, so a list reaches nothing that one of its names would not reach. request.params says that a request
// lists models.
func TestPoliciesReadTheModelThatAPairServes(t *testing.T) {
	loadTestCatalog(t)
	const list = `"model":"claude-fable-5","models":["gpt-5.6-sol"],"provider":{"order":["anthropic","openai"]}`
	sorted := `"rules":{"defaults":{"mode":"default","routing":{"sort":[{"by":"deployment.id"}]}}}`
	const fable, sol = "anthropic-claude-fable-5#0 anthropic-claude-fable-5-us#0", "openai-gpt-5.6-sol#0"
	for document, want := range map[string]string{
		`{` + sorted + `}`: fable + " " + sol,
		// Only a request that names Claude alone passes for Claude.
		`{"routing":{"filter":"!('model:gpt-5.6-sol' in request.model)"},` + sorted + `}`:                                                            fable + " azure-claude-fable-5-v1-anthropic-hosted#0",
		`{"routing":{"filter":"request.model == ['model:gpt-5.6-sol']"},` + sorted + `}`:                                                             "openai-gpt-5.6-sol#0 openai-gpt-5.6-sol#1 azure-gpt-5.6-sol#0",
		`{"routing":{"filter":"!('models' in request.params)"},` + sorted + `}`:                                                                      "",
		`{"rules":{"lists":{"when":"'models' in request.params","routing":{"nodes":{"deny":["provider:azure"]}}},` + sorted[len(`"rules":{`):] + `}`: fable + " " + sol,
	} {
		for _, path := range everyInterface {
			input := listedRequest(path, list)
			input.Policy = composedPolicy(t, document)
			if want == "" {
				if _, err := ResolveRequest(input); PublicError(err).Code != "model_unavailable" {
					t.Errorf("%s with %s: %v", path, document, err)
				}
				continue
			}
			if got := strings.Join(callsAfterFailures(t, input, PairFailure), " "); got != want {
				t.Errorf("%s with %s calls %s, want %s", path, document, got, want)
			}
		}
	}
}

// TestEveryModelOfAListGetsTheWholeRequest: what one model cannot take is left out for that one alone, and a check that
// belongs to one model does not refuse the others.
func TestEveryModelOfAListGetsTheWholeRequest(t *testing.T) {
	loadTestCatalog(t)
	input := listedRequest("/v1/responses", `"model":"deployment:anthropic-claude-fable-5","models":["deployment:openai-gpt-5.6-sol"],"top_k":5,"text":{"verbosity":"low"},`+
		`"tools":[{"type":"web_search"},{"type":"code_interpreter","container":{"type":"auto"}},{"type":"function","name":"look","parameters":{"type":"object"}}]`)
	resolved, err := ResolveRequest(input)
	if err != nil {
		t.Fatal(err)
	}
	first := len(resolved.responses.Tools)
	next, err := resolved.NextPair(nil, DeploymentFailure)
	if err != nil || next.Deployment.ID != "openai-gpt-5.6-sol" {
		t.Fatalf("%+v, %v", next, err)
	}
	if second := len(next.responses.Tools); second != 3 || first > second || slices.Equal(resolved.DroppedParams(), next.DroppedParams()) {
		t.Errorf("the first model gets %d tools without %v, and the second %d without %v", first, resolved.DroppedParams(), second, next.DroppedParams())
	}
	// Only the first of the credentials that hold the file could serve OpenAI, so that name is ambiguous, while the
	// other model reads the text.
	held := listedRequest("/v1/responses", `"models":["deployment:anthropic-claude-fable-5","deployment:openai-gpt-5.6-sol"]`)
	held.Body = []byte(strings.Replace(string(held.Body), `"input":"hi"`, `"input":[{"role":"user","content":[{"type":"input_file","file_id":"file_1"}]}]`, 1))
	if _, err := ResolveRequest(held); PublicError(err).StatusCode != 400 {
		t.Errorf("a file that two accounts could hold: %v", err)
	}
}

// TestPlanBytesCountsASharedFieldOnce: the models of a request keep one copy of each field that none of them changed.
func TestPlanBytesCountsASharedFieldOnce(t *testing.T) {
	loadTestCatalog(t)
	prompt := strings.Repeat("a", 1<<20)
	sizes := map[string]int{}
	for name, fields := range map[string]string{
		"one": `"model":"deployment:openai-gpt-5.6-sol"`,
		"two": `"model":"deployment:openai-gpt-5.6-sol","models":["deployment:anthropic-claude-fable-5"]`,
	} {
		input := listedRequest("/v1/messages", fields)
		input.Body = []byte(strings.Replace(string(input.Body), `"hi"`, `"`+prompt+`"`, 1))
		resolved, err := ResolveRequest(input)
		if err != nil {
			t.Fatal(err)
		}
		sizes[name] = resolved.PlanBytes()
	}
	if sizes["one"] < 1<<20 || sizes["two"] > sizes["one"]+1<<10 {
		t.Errorf("one model keeps %d bytes, and two keep %d", sizes["one"], sizes["two"])
	}
}

// TestNoProviderGetsTheModelList: the list is the gateway's own on every interface.
func TestNoProviderGetsTheModelList(t *testing.T) {
	loadTestCatalog(t)
	for _, path := range everyInterface {
		for _, model := range []string{"openai-gpt-5.6-sol", "anthropic-claude-fable-5", "azure-glm-5.2-v1-fireworks-hosted-us"} {
			input := listedRequest(path, `"model":"deployment:`+model+`","models":["deployment:openai-gpt-6-luna"],"fallbacks":["deployment:openai-gpt-6-luna"]`)
			resolved, err := ResolveRequest(input)
			if err != nil {
				t.Fatalf("%s, %s: %v", path, model, err)
			}
			for _, body := range []any{resolved.responses, resolved.chat, resolved.pricing.RawBody} {
				encoded, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(encoded), "luna") {
					t.Errorf("%s, %s: %s", path, model, encoded)
				}
			}
			if names := resolved.params.names; !slices.Contains(names, "models") || slices.Contains(resolved.DroppedParams(), "models") {
				t.Errorf("%s, %s: %v, dropped %v", path, model, names, resolved.DroppedParams())
			}
		}
	}
}

// TestACredentialThatOneModelLacksServesAnother: the credentials of a policy or of the key decide for each model.
func TestACredentialThatOneModelLacksServesAnother(t *testing.T) {
	loadTestCatalog(t)
	input := listedRequest("/v1/responses", `"model":"deployment:openai-gpt-5.6-sol","models":["deployment:openai-gpt-6-luna"]`)
	input.CredentialTarget = func(_ schemas.ModelProvider, index int, deployment Deployment) (string, bool) {
		return "", fmt.Sprintf("%s#%d", deployment.ID, index) != "openai-gpt-5.6-sol#0"
	}
	if got := callsAfterFailures(t, input, AccountFailure); !slices.Equal(got, []string{"openai-gpt-5.6-sol#1", "openai-gpt-6-luna#0", "openai-gpt-6-luna#1"}) {
		t.Errorf("calls %v", got)
	}
}
