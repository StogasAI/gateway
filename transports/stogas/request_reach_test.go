package stogas

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// The deployments that get every request of testdata/request_fields.json: one for each form that providers read.
const (
	openAIFields = ownOpenAI + "|" + cloudOpenAI
	// OpenAI's models with OpenAI's own tools.
	ownOpenAI = "openai-gpt-6-luna|azure-gpt-5.6-sol"
	// OpenAI's models on other clouds, which serve them on Responses alone.
	cloudOpenAI = "aws-gpt-6-luna|google-cloud-gpt-6-luna"
	// Other authors' models on OpenAI's Responses.
	responsesFields = "aws-grok-4.7|google-cloud-muse-ember-1.1"
	// Other authors' models on Chat Completions.
	chatFields   = "azure-deepseek-v4.1-flash-1017|azure-mistral-large-4-v1|aws-kimi-k3|google-cloud-grok-4.7|chutes-glm-5.2"
	geminiFields = "google-cloud-gemini-3.8-flash"
	claudeFields = newClaude + "|aws-claude-sonnet-4-6"
	newClaude    = claudeWithMCP + "|google-cloud-claude-sonnet-5-5"
	// Hosts of Claude that call an MCP server for it.
	claudeWithMCP = "anthropic-claude-sonnet-5-5|azure-claude-sonnet-5-5-v2"
	noClaude      = openAIFields + "|" + responsesFields + "|" + chatFields + "|" + geminiFields
	everyone      = noClaude + "|" + claudeFields
)

// changedField is what some deployments get in another form or not at all: fields holds the paths of a request, as
// requestFields writes them, with a * for any part.
type changedField struct{ deployments, fields, reason string }

// TestEveryRequestFieldReachesEachProvider sends the requests of testdata/request_fields.json, which together hold
// every name that the gateway takes, to each deployment above, or to the one that a request names. A field is left out
// when the provider's body is the same without it, and arrives as written when the body holds its value. What a provider
// gets in another form, or not at all, stands in changedFields with its reason, and so does a value of another type that
// is neither refused nor sent. Any other change fails, and so does an entry that no request shows. A setting that a
// body lacks is one that policies and the record name as dropped. A deployment may refuse a request, because then the
// client knows, and TestEachToolRunsOrIsNamed covers one that goes without a tool. The same request always gives the same
// bytes, which prompt caches need.
func TestEveryRequestFieldReachesEachProvider(t *testing.T) {
	requests := everyField(t)
	type sentField struct{ became, deployment, request, field string }
	var mu sync.Mutex
	var sent []sentField
	taken := map[string]bool{}
	run := func(t *testing.T, deployment string) {
		tried := map[string]bool{}
		for api, named := range requests {
			for _, name := range slices.Sorted(maps.Keys(named)) {
				request := named[name]
				if own, _ := request["model"].(string); own != "" && own != deployment || own == "" && !strings.Contains(everyone, deployment) {
					continue
				}
				state, err := stateOf(t, api, deployment, request)
				if err != nil || slices.Contains(state.Resolution.DroppedParams(), "tools") {
					continue
				}
				dropped := state.Resolution.DroppedParams()
				whole, body, err := fieldsSent(t, api, deployment, request)
				if err != nil {
					continue
				}
				if _, again, _ := fieldsSent(t, api, deployment, request); again != body {
					t.Errorf("%s sends the same request in two forms:\n%s\n%s", name, body, again)
				}
				add := func(became, field string) {
					mu.Lock()
					defer mu.Unlock()
					sent = append(sent, sentField{became, deployment, name, field})
				}
				mu.Lock()
				taken[api+name] = true
				mu.Unlock()
				arrives := map[string]bool{}
				for _, field := range requestFields(request) {
					without, _, err := fieldsSent(t, api, deployment, field.with(nil))
					if err != nil && field.leaf { // The request is wrong without the field, so another value stands in its place.
						without, _, err = fieldsSent(t, api, deployment, field.with(another(field.value)))
					}
					leftOut := err == nil && reflect.DeepEqual(without, whole)
					if setting := settingAt(api, field.path); field.leaf && policy.RequestParams[setting] && setting != "tools" {
						arrives[setting] = arrives[setting] || !leftOut
					}
					switch {
					case !field.leaf:
					case leftOut:
						add("left out", field.path)
					case holds(whole, field.value):
						add("as written", field.path)
					default:
						add("in another form", field.path)
					}
					if leftOut || tried[api+field.path] {
						continue
					}
					tried[api+field.path] = true
					for _, other := range []any{"another text", json.Number("81193"), true, map[string]any{"other": "text"}, []any{"another text"}} {
						if reflect.TypeOf(other) == reflect.TypeOf(field.value) {
							continue
						}
						changed, _, err := fieldsSent(t, api, deployment, field.with(other))
						if err != nil || holds(changed, other) {
							continue
						}
						// An object that holds a name that nobody knows goes on without the name, and a request without a tool
						// whose limits the provider does not hold. The record says both.
						if state, err := stateOf(t, api, deployment, field.with(other)); err != nil || !slices.ContainsFunc(state.Resolution.DroppedParams(), func(param string) bool {
							return param == policy.UnknownFields || param == "tools"
						}) {
							add("lost as another type", field.path)
						}
					}
				}
				for setting, arrives := range arrives {
					if named := slices.Contains(dropped, setting); named == arrives {
						add(map[bool]string{false: "left out without a word", true: "sent although it is named as dropped"}[named], "settings."+setting)
					}
				}
				for _, setting := range dropped {
					// A model that calls functions reads the grammar of a custom tool in a description.
					if _, sent := arrives[setting]; !sent && setting != "tool_settings" {
						add("named as dropped although the request lacks it", "settings."+setting)
					}
				}
			}
		}
	}
	t.Run("Chutes", func(t *testing.T) { run(t, "chutes-glm-5.2") })
	t.Run("the other providers", func(t *testing.T) {
		catalogtest.UseFallback(t)
		deployments := strings.Split(everyone, "|")
		for _, named := range requests {
			for _, request := range named {
				if own, _ := request["model"].(string); own != "" {
					deployments = append(deployments, own)
				}
			}
		}
		slices.Sort(deployments)
		for _, deployment := range slices.Compact(deployments) {
			if deployment != "chutes-glm-5.2" {
				t.Run(deployment, func(t *testing.T) {
					t.Parallel()
					run(t, deployment)
				})
			}
		}
	})
	for api, named := range requests {
		for name := range named {
			if !taken[api+name] {
				t.Errorf("no deployment takes %s of %s", name, api)
			}
		}
	}
	arrived, seen := map[string]bool{}, map[*changedField]map[string]bool{}
	for _, field := range sent {
		arrived[field.field] = arrived[field.field] || field.became != "left out"
	}
	for _, field := range sent {
		if field.became == "as written" {
			continue
		}
		if !arrived[field.field] {
			field.deployment = "every provider"
		}
		known := false
		for i := range changedFields[field.became] {
			changed := &changedFields[field.became][i]
			if !slices.Contains(strings.Split(changed.deployments, "|"), field.deployment) {
				continue
			}
			for pattern := range strings.FieldsSeq(changed.fields) {
				if matches, _ := path.Match(pattern, field.field); matches {
					if known = true; seen[changed] == nil {
						seen[changed] = map[string]bool{}
					}
					seen[changed][pattern], seen[changed][field.deployment] = true, true
				}
			}
		}
		if !known {
			t.Errorf("%s: %s of %s %s", field.deployment, field.field, field.request, field.became)
		}
	}
	for became, list := range changedFields {
		for i := range list {
			changed := &list[i]
			for _, part := range append(strings.Fields(changed.fields), strings.Split(changed.deployments, "|")...) {
				if !seen[changed][part] {
					t.Errorf("no request shows %s %s of %s", part, became, changed.fields)
				}
			}
		}
	}
}

// changedFields are the fields that some deployments get in another form or not at all, by what becomes of them.
var changedFields = map[string][]changedField{
	"in another form": {
		{"azure-mistral-large-4-v1", "input.*.call_id messages.assistant.tool_calls.*.id messages.tool.tool_call_id messages.assistant.content.tool_use.id messages.user.content.tool_result.tool_use_id",
			"Mistral takes only IDs of nine letters and digits"},
		{responsesFields + "|" + claudeFields + "|" + geminiFields + "|azure-deepseek-v4.1-flash-1017|azure-mistral-large-4-v1|google-cloud-gpt-6-luna|google-cloud-grok-4.7|chutes-glm-5.2", "*.prompt_cache_breakpoint.mode",
			"Claude gets a cache mark in its own form, and a model that caches by itself gets none"},
		{responsesFields + "|" + cloudOpenAI, "logprobs",
			"Responses asks for log probabilities in include"},
		{chatFields + "|" + geminiFields, "include",
			"Chat Completions and Gemini have settings of their own for log probabilities"},
		{responsesFields + "|" + cloudOpenAI, "messages.assistant.annotations",
			"Responses writes a citation without an inner object"},
		{newClaude + "|" + ownOpenAI, "input.message.content.output_text.annotations",
			"Claude and OpenAI each write a web citation in a form of their own"},
		{claudeFields + "|" + geminiFields, "input.function_call_output.status",
			"Claude and Gemini have a field of their own for a tool that failed"},
		{geminiFields, "*.detail",
			"Gemini has a resolution for each part"},
		{"azure-gpt-5.6-sol", "tools.image_generation.model",
			"Azure reads the deployment of the image model in a header"},
		{geminiFields, "input.code_interpreter_call.container_id",
			"Gemini's own run has none, and stays in its turn"},
		{geminiFields + "|" + newClaude, "tools.web_search tools.google_maps tools.enterprise_web_search",
			"each provider has its own name for a hosted tool"},
		{claudeWithMCP, "tools.mcp.require_approval",
			"Claude calls the tools of a server without asking, which a request has to allow"},
		{noClaude + "|" + newClaude, "reasoning.max_tokens reasoning_max_tokens thinking.enabled.budget_tokens",
			"a model without token budgets reasons at the nearest effort"},
		{openAIFields + "|" + responsesFields + "|" + claudeFields + "|azure-deepseek-v4.1-flash-1017|azure-mistral-large-4-v1|aws-kimi-k3|google-cloud-grok-4.7", "reasoning.enabled",
			"a model reasons at its default effort when a request only turns reasoning on"},
		{everyone, "reasoning.effort reasoning_effort input.configuration_update.reasoning.effort output_config.effort messages.system.output_config.effort",
			"a model without this effort reasons at the nearest one"},
		{openAIFields + "|" + responsesFields, "reasoning.display reasoning_display thinking.adaptive.display thinking.enabled.display",
			"Responses calls it a summary"},
		{geminiFields + "|aws-claude-sonnet-4-6", "reasoning.display reasoning_display thinking.enabled.display",
			"Gemini and earlier versions of Claude either show their reasoning or not"},
		{geminiFields + "|aws-claude-sonnet-4-6", "tool_choice tool_choice.allowed_tools.mode tool_choice.allowed_tools.allowed_tools.mode",
			"each provider has its own words for a tool choice"},
		{claudeFields + "|aws-gpt-6-luna", "reasoning.summary reasoning.generate_summary",
			"Bedrock and Claude have one kind of summary"},
		{claudeFields, "thinking.disabled thinking.between_tools thinking.enabled.budget_tokens",
			"each version of Claude has its own ways to think"},
		{noClaude, "thinking.disabled thinking.between_tools tool_choice.none tool_choice.*.disable_parallel_tool_use",
			"each API has its own words for these"},
		{"azure-deepseek-v4.1-flash-1017|chutes-glm-5.2", "thinking.adaptive",
			"a model that does not reason by itself does so at the effort high"},
		{ownOpenAI, "tools.name messages.assistant.content.tool_use.name tools.code_execution_*.name tools.mcp_toolset.configs.*.enabled",
			"OpenAI has its own forms for a client's tool search, a run of code and the tools of a server that a model may call"},
		{ownOpenAI + "|" + geminiFields, "messages.assistant.content.server_tool_use.* messages.assistant.content.*_tool_result.tool_use_id",
			"another model reads Claude's run of code as a note"},
		{ownOpenAI + "|" + geminiFields, "messages.user.content.*document.source.text.data",
			"a text document goes as a file"},
		{ownOpenAI, "input.program.fingerprint",
			"the gateway takes the account off that ran the program"},
		{responsesFields + "|" + cloudOpenAI, "tools.function.allowed_callers",
			"a tool that the model may call too goes to every model, without the list"},
		{claudeFields, "tools.tool_search tools.tool_search.execution input.tool_search_call.execution input.tool_search_output.execution",
			"Claude runs a search of its own kinds, and gets one that the client runs as a function"},
		{ownOpenAI, "input.tool_search_call.id",
			"the ID says whose search it was"},
		{chatFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields, "input.shell_call_output.output",
			"a function's result is a text, which ends with the exit code"},
	},
	"left out": {
		{noClaude + "|every provider", "cache_control.ephemeral.ttl *.cache_control.ephemeral.ttl",
			"only Claude has lifetimes for these marks"},
		{noClaude, "cache_control.ephemeral",
			"only Claude has a mark for the whole prompt"},
		{noClaude, "context_management.edits.* task_budget.tokens.* output_config.task_budget.tokens.* tools.custom.input_examples.*",
			"only Claude has these, which the record says"},
		{noClaude, "diagnostics.previous_message_id thinking.*.block_binding.prefix_mismatch_behavior *.custom.eager_input_streaming",
			"they say how Claude caches, checks its earlier thinking and streams a call"},
		{noClaude, "tools.defer_loading messages.system.content.tool_addition.*.defer_loading",
			"another model gets the tools that a conversation offers at its end, each as any other tool"},
		{noClaude, "tools.input_schema",
			"another model does not get a tool that the conversation takes away"},
		{noClaude, "messages.assistant.content.compaction.encrypted_content input.user.content messages.user.content",
			"another model reads the text of Claude's summary, in place of what it sums up"},
		{chatFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields + "|aws-gpt-6-luna", "context_management.compaction.compact_threshold",
			"only OpenAI, Azure and Google Cloud compact a conversation for a model of OpenAI, which the record says"},
		{chatFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields, "tools.function.name tools.function.function.name",
			"a model that does not know allowed_tools gets only the tools that they allow"},
		{openAIFields + "|" + responsesFields + "|" + geminiFields + "|aws-kimi-k3|azure-mistral-large-4-v1|google-cloud-grok-4.7", "thinking.adaptive",
			"the model reasons by itself"},
		{"azure-deepseek-v4.1-flash-1017|chutes-glm-5.2", "output_config.effort thinking.enabled.budget_tokens",
			"thinking alone asks for the same effort"},
		{chatFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields + "|" + cloudOpenAI + "|every provider", "*.prompt_cache_breakpoint.ttl",
			"only OpenAI's and Azure's Responses take the lifetime of a mark"},
		{responsesFields + "|" + claudeFields + "|" + geminiFields + "|azure-deepseek-v4.1-flash-1017|azure-mistral-large-4-v1|google-cloud-gpt-6-luna|google-cloud-grok-4.7|chutes-glm-5.2", "prompt_cache_options.mode prompt_cache_options.ttl",
			"a request does not decide what the model caches"},
		{claudeFields + "|" + geminiFields + "|aws-grok-4.7|azure-mistral-large-4-v1|aws-kimi-k3|google-cloud-grok-4.7|chutes-glm-5.2", "prompt_cache_key",
			"the provider has no key for its cache"},
		{chatFields + "|" + claudeFields + "|" + geminiFields + "|aws-gpt-6-luna|aws-grok-4.7", "prompt_cache_retention",
			"only OpenAI's models on OpenAI and Azure, and Muse, have retentions to choose from"},
		{chatFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields + "|" + cloudOpenAI, "prediction.content.content.text.text",
			noControl},
		{chatFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields, "verbosity text.verbosity truncation reasoning.context",
			noControl},
		{chatFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields + "|azure-gpt-5.6-sol|" + cloudOpenAI, "image.context_compression prompt_cache_options.comparison_response_id",
			noControl},
		{responsesFields + "|" + claudeFields + "|" + geminiFields + "|aws-kimi-k3|google-cloud-grok-4.7", "frequency_penalty presence_penalty",
			noControl},
		{openAIFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields + "|azure-deepseek-v4.1-flash-1017|azure-mistral-large-4-v1|aws-kimi-k3|google-cloud-grok-4.7", "repetition_penalty",
			noControl},
		{responsesFields + "|" + claudeFields + "|" + cloudOpenAI + "|aws-kimi-k3|google-cloud-grok-4.7", "seed",
			noControl},
		{"anthropic-claude-sonnet-5-5", "input.code_interpreter_call.id input.code_interpreter_call.container_id tools.code_interpreter.container.auto",
			"Claude reads another model's run as a note, and makes a container for code by itself"},
		{geminiFields + "|" + newClaude, "temperature",
			noControl},
		{openAIFields + "|" + responsesFields + "|" + geminiFields + "|azure-deepseek-v4.1-flash-1017|azure-mistral-large-4-v1|google-cloud-grok-4.7|" + newClaude, "top_k",
			noControl},
		{openAIFields + "|" + claudeFields + "|" + geminiFields + "|aws-kimi-k3", "top_p",
			noControl},
		{"aws-claude-sonnet-4-6", "task_budget.tokens.* output_config.task_budget.tokens.*",
			noControl},
		{noClaude + "|aws-claude-sonnet-4-6", "messages.system.clear_at",
			"another model and an older Claude get the message only until a user message follows it"},
		{noClaude, "fallback_credit_token fallback_credit_token.*",
			"only Claude's provider knows the credit of its refusal"},
		{"aws-claude-sonnet-4-6|azure-claude-sonnet-5-5-v2|google-cloud-claude-sonnet-5-5", "diagnostics.previous_message_id",
			"only Anthropic's own API says why its cache missed"},
		{"google-cloud-claude-sonnet-5-5", "tools.web_search.allowed_callers tools.web_search_20250305.allowed_callers",
			"on Google Cloud only the model calls a web search"},
		{ownOpenAI, "tools.web_search*.allowed_callers tools.web_search*.response_inclusion",
			"only the model calls OpenAI's web search"},
		{ownOpenAI, "tools.mcp_toolset.*.defer_loading",
			"a search that the client runs cannot load the tools of a server"},
		{ownOpenAI + "|" + geminiFields, "messages.user.content.document.citations.enabled",
			"only Claude cites the passages of a document"},
		{noClaude, "messages.user.content.*search_result.citations.enabled",
			"only Claude cites a search result of the client's"},
		{claudeFields + "|aws-kimi-k3", "*.detail",
			noControl},
		{geminiFields, "parallel_tool_calls tool_choice.*.disable_parallel_tool_use",
			noControl},
		{geminiFields, "*.filename messages.user.content.*document.title",
			"Gemini has no field for the name of a file"},
		{geminiFields, "stream",
			"Gemini streams from another address"},
		{geminiFields, "logprobs",
			"top_logprobs asks for them too"},
		{geminiFields, "input.user.content.input_audio.format.audio/wav",
			"the data URL says it"},
		{"every provider", "*.media_type *.file_type",
			"the data says it"},
		{claudeFields + "|" + geminiFields, "*.json_schema.name *.json_schema.description *.json_schema.strict",
			"Gemini and Claude take only the schema, and always hold a reply to it"},
		{chatFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields, "tool_choice.allowed_tools.mode tool_choice.allowed_tools.allowed_tools.mode",
			"auto is the default"},
		{responsesFields + "|" + chatFields + "|" + geminiFields + "|" + cloudOpenAI, "tools.function.defer_loading tools.namespace.tools.function.defer_loading tools.defer_loading",
			"a model whose provider searches no tools gets every tool at once"},
		{chatFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields + "|" + cloudOpenAI, "tools.function.allowed_callers tools.function.output_schema",
			"only programs need them, and the model calls every tool that it gets"},
		{chatFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields + "|" + cloudOpenAI + "|azure-gpt-5.6-sol", "tools.function.async tools.custom.async input.function_call.async input.custom_tool_call.async",
			"a model without async tools waits for the output of each call, which the record says"},
		{claudeFields, "input.tool_search_output.tools.*.defer_loading",
			"Claude finds a tool that a search loaded only among the deferred ones"},
		{claudeFields, "input.tool_search_output.tools.*.output_schema input.tool_search_output.tools.custom.format.text",
			"Claude has no field for what a function returns, and text is the default"},
		{claudeFields, "input.tool_search_*.id input.tool_search_*.status input.tool_search_call.call_id",
			"one ID names the call and its result, and Claude has no status"},
		{"every provider", "messages.user.content.tool_result.toolset_name",
			"a result has the toolset of its call"},
		{"every provider", "tools.bash_20250124.name tools.text_editor_20250728.name tools.memory_20250818.name tools.wait_20261101.name tools.tool_search_tool_*.name tools.web_fetch*.name tools.web_search*.name",
			"Anthropic fixes the names of its own tools"},
		{"anthropic-claude-sonnet-5-5|" + ownOpenAI + "|" + geminiFields, "tools.code_execution_*.name",
			"Anthropic fixes the names of its own tools"},
		{"every provider", "tools.code_execution_*.container.auto",
			"Claude makes a container for code by itself"},
		{chatFields, "input.function_call_output.status messages.tool.is_error messages.user.content.tool_result.is_error",
			"Chat Completions has no field for a tool that failed"},
		{everyone, "input.message.status",
			"a provider writes the status of an item, and does not read it"},
		{"every provider", "input.*.status",
			"a provider writes the status of an item, and does not read it"},
		{"every provider", "input.function_call_output.id input.additional_tools.id input.configuration_update.id",
			"the ID of an item that a client wrote means nothing to a provider"},
		{chatFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields, "input.shell_call.id input.shell_call.environment.local input.shell_call_output.id input.shell_call_output.max_output_length input.apply_patch_call.id input.apply_patch_call.status input.apply_patch_call_output.id",
			"a model without OpenAI's own tools reads their calls as those of functions, which have no place for these"},
		{responsesFields + "|" + claudeFields + "|" + geminiFields + "|azure-deepseek-v4.1-flash-1017|azure-mistral-large-4-v1|aws-kimi-k3|google-cloud-grok-4.7", "input.computer_call.id input.computer_call.pending_safety_checks.* input.computer_call_output.id input.computer_call_output.acknowledged_safety_checks.*",
			"only OpenAI's models raise safety checks"},
		{chatFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields, "input.custom_tool_call.id input.custom_tool_call_output.id input.custom_tool_call_output.name",
			"a model without custom tools gets the call as that of a function, and one ID names the call and its result"},
		{chatFields + "|" + claudeFields + "|" + geminiFields, "input.message.id input.function_call.id input.message.phase *.logprobs.*",
			"only Responses takes back what it says about an earlier item"},
		{chatFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields, "input.message.content.output_text.annotations messages.assistant.annotations",
			"a citation of a file, and Claude's of any source, hold only at the provider that wrote them, and Chat Completions and Gemini read none"},
		{openAIFields, "input.message.content.output_text.annotations",
			"OpenAI takes a citation of a file only with its ID, which Gemini's have not"},
		{responsesFields + "|" + claudeFields + "|" + geminiFields + "|" + cloudOpenAI, "messages.system.name messages.developer.name messages.user.name messages.assistant.name messages.tool.name",
			"only OpenAI's Chat Completions takes a message's name"},
		{ownOpenAI, "messages.tool.name",
			"the call says which function it is"},
		{"every provider", "messages.assistant.tool_calls.function.index",
			"the order of the calls says it"},
		{openAIFields + "|" + responsesFields + "|" + claudeFields + "|" + geminiFields, "messages.assistant.reasoning messages.assistant.reasoning_content messages.assistant.reasoning_details.reasoning.text.text input.reasoning.content.reasoning_text.text",
			"the provider reads only the encrypted or signed reasoning that it wrote"},
		{noClaude, "messages.assistant.content.thinking.* messages.assistant.content.redacted_thinking.data",
			"only Claude reads what it thought"},
		{"every provider", "messages.assistant.reasoning_details.* input.reasoning.format input.reasoning.id input.reasoning.summary.summary_text.text",
			"a summary is for people, and the rest says which provider wrote the reasoning"},
		{chatFields + "|" + geminiFields, "reasoning.display reasoning_display reasoning.summary reasoning.generate_summary thinking.*.display",
			"the model shows its reasoning in one form"},
		{newClaude, "reasoning.display reasoning_display",
			"Chat Completions asks for a summary anyway"},
		{openAIFields + "|" + responsesFields, "reasoning.display reasoning_display thinking.enabled.display",
			"these models show no reasoning unless a request asks for a summary"},
		{chatFields + "|" + claudeFields + "|" + geminiFields, "include",
			"only Responses has more to include"},
		{geminiFields, "tools.web_search_preview*.search_context_size tools.web_search_preview*.user_location.approximate.*",
			"Google's search takes no settings, which the record says"},
		{newClaude, "tools.web_search*.search_context_size tools.web_search*.search_content_types tools.web_search*.image_settings.*",
			"Claude's search has no such settings, which the record says"},
		{newClaude, "tools.web_search*.external_web_access",
			"Claude searches the live web"},
		{ownOpenAI + "|" + geminiFields + "|" + newClaude, "input.web_search_call.*",
			"a model reads the calls of its own provider's tools only, and the answers that they led to"},
		{ownOpenAI + "|" + geminiFields, "input.code_interpreter_call.id input.code_interpreter_call.code_execution_* messages.assistant.content.server_tool_use.* messages.assistant.content.*_tool_result.* messages.assistant.content.text.citations.*",
			"another model reads Claude's run of code as a note, and of its searches only the answers"},
		{ownOpenAI, "input.tool_search_call.*",
			"a model reads the calls of its own provider's tools only, and the answers that they led to"},
		{geminiFields, "input.web_fetch_call.* tools.code_interpreter.container.auto",
			"a model reads the calls of its own provider's tools only, and the answers that they led to"},
		{claudeWithMCP, "input.mcp_list_tools.*",
			"a list that failed holds no tools"},
		{"every provider", "input.web_fetch_call.call_id input.web_search_call.call_id input.code_interpreter_call.call_id",
			"the same as the ID"},
		{"anthropic-claude-sonnet-5-5", "input.code_interpreter_call.code input.code_interpreter_call.outputs.logs.logs",
			"code_execution_input holds the code, and code_execution_stdout what it printed"},
		{"every provider", "input.code_interpreter_call.code_execution_container_expires_at",
			"the provider knows it"},
		{"every provider", "input.assistant.content.compaction.prompt_cache_breakpoint.mode",
			"Claude's summary becomes text for every other model"},
		{"every provider", "input.image_generation_call.result input.code_interpreter_call.outputs.image.url",
			"OpenAI reads an image that it made by the ID of the call"},
		{"every provider", "messages.assistant.content.*.caller.*",
			"a call without a caller is the model's own, and a result has the caller of its call"},
		{chatFields + "|" + geminiFields + "|aws-gpt-6-luna|aws-grok-4.7", "user safety_identifier metadata.user_id",
			"the provider has no field for the end user"},
		{claudeFields, "user",
			"safety_identifier is the newer name"},
		{everyone, "store",
			"without it, nothing is stored"},
		{"every provider", "stream_options.include_obfuscation",
			"the gateway hides the sizes of what it sends"},
		{"every provider", "stream_options.include_usage",
			"the gateway asks for the usage of every stream"},
		{"every provider", "metadata.run client_metadata.client request_country",
			"the gateway keeps them"},
		{"every provider", "service_tier speed reasoning.mode",
			"they choose the deployment"},
	},
	"left out without a word": {
		{everyone, "settings.service_tier",
			"it chose the deployment"},
		{geminiFields + "|" + newClaude, "settings.reasoning_summary",
			"the reply shows a summary anyway"},
		{openAIFields + "|" + responsesFields, "settings.reasoning_summary",
			"the reply shows no reasoning unless a request asks for a summary"},
		{noClaude, "settings.reasoning_enabled",
			"the model reasons by itself, or an effort turns it on"},
		{"azure-deepseek-v4.1-flash-1017|chutes-glm-5.2", "settings.reasoning_effort settings.reasoning_max_tokens",
			"thinking alone asks for the same effort"},
	},
	"sent although it is named as dropped": {
		{geminiFields, "settings.reasoning_summary",
			"Gemini shows no summary to a request for progress updates, which it has not"},
		{"chutes-glm-5.2", "settings.reasoning_effort",
			"a model that cannot reason so little does not reason"},
	},
	"lost as another type": {
		{claudeWithMCP, "input.mcp_call.error.mcp_tool_execution_error.content.text input.mcp_call.error.mcp_tool_execution_error.content.text.text input.mcp_list_tools.error.http_error",
			"the provider wrote the error, and its form is open"},
		{newClaude + "|" + ownOpenAI + "|" + geminiFields, "messages.assistant.content.server_tool_use.input.*",
			"the provider wrote the call"},
	},
}

const noControl = "a setting that the model has no control for is a preference"

// decodeExactly decodes JSON with its numbers as they are written.
func decodeExactly(t *testing.T, data []byte, value any) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(value); err != nil {
		t.Fatalf("%v: %s", err, data)
	}
}

// settingAt names the setting that the value at a path of a request writes (policy.RequestParams), or "".
func settingAt(api, at string) string {
	for _, field := range []struct{ path, setting string }{
		{"metadata.user_id", "safety_identifier"}, {"output_config.effort", "reasoning_effort"}, {"output_config.task_budget.*", "task_budget"},
		{"messages.system.output_config.effort", "reasoning_effort"}, {"speed", "service_tier"}, {"thinking.*.budget_tokens", "reasoning_max_tokens"},
		{"thinking.*.display", "reasoning_summary"}, {"thinking.*", "reasoning_enabled"}, {"tool_choice.*.disable_parallel_tool_use", "parallel_tool_calls"},
	} {
		if matches, _ := path.Match(field.path, at); matches && api == "/v1/messages" {
			return field.setting
		}
	}
	name, rest, _ := strings.Cut(at, ".")
	member, _, _ := strings.Cut(rest, ".")
	if setting := policy.ParamOf(name + "." + member); setting != name+"."+member {
		return setting
	}
	return policy.ParamOf(name)
}

// TestAnUnknownFieldReachesNoProvider puts a field that no API has into each object of the requests of
// testdata/request_fields.json, for one deployment of each form that providers read. Where the gateway names the field
// as unknown, the provider gets the bytes that it gets without the field, and the record says that one went.
func TestAnUnknownFieldReachesNoProvider(t *testing.T) {
	requests := everyField(t)
	catalogtest.UseFallback(t)
	for _, deployment := range []string{"openai-gpt-6-luna", "azure-deepseek-v4.1-flash-1017", "aws-grok-4.7", "google-cloud-gemini-3.8-flash", "anthropic-claude-sonnet-5-5"} {
		t.Run(deployment, func(t *testing.T) {
			t.Parallel()
			compared := 0
			for api, named := range requests {
				for name, request := range named {
					_, body, err := fieldsSent(t, api, deployment, request)
					if err != nil {
						continue
					}
					with := func(where string, changed map[string]any) {
						state, err := stateOf(t, api, deployment, changed)
						if err != nil {
							return
						}
						dropped, fields := state.Resolution.DroppedParams(), state.Resolution.DroppedFields()
						if slices.ContainsFunc([]string{"tools", policy.ToolSettings, policy.UnknownFields}, func(param string) bool { return slices.Contains(dropped, param) }) != (len(fields) > 0) {
							t.Errorf("%s of %s: the record holds %v, and the gateway names %v", name, api, dropped, fields)
						}
						// The client names the members of configs, so the field is a tool's name there.
						if !slices.ContainsFunc(fields, func(field string) bool { return strings.HasSuffix(field, "future_field") }) {
							return
						}
						if _, sent, err := fieldsSent(t, api, deployment, changed); err != nil || sent != body {
							t.Errorf("%s of %s names %v at %s, and sends %s\ninstead of %s (%v)", name, api, fields, where, sent, body, err)
						}
						compared++
					}
					whole := maps.Clone(request)
					whole["future_field"] = true
					with("the top", whole)
					for _, field := range requestFields(request) {
						if object, ok := field.value.(map[string]any); ok {
							changed := maps.Clone(object)
							changed["future_field"] = map[string]any{"text": "What only this field says."}
							with(field.path, field.with(changed))
						}
					}
				}
			}
			if compared < 100 {
				t.Errorf("%d requests with an unknown field reached a provider's body, want at least 100", compared)
			}
			sent, _, state := providerBody(t, "/v1/chat/completions", `{"model":"deployment:`+deployment+`","future_field":"text","messages":[{"role":"user","content":"hi","rank":1}]}`)
			if want := []string{"future_field", "messages.rank"}; len(sent) == 0 || !slices.Equal(state.Resolution.DroppedFields(), want) ||
				!slices.Equal(state.Resolution.DroppedParams(), []string{policy.UnknownFields}) {
				t.Errorf("the gateway names %v, want %v, and the record holds %v", state.Resolution.DroppedFields(), want, state.Resolution.DroppedParams())
			}
		})
	}
}

// TestARefusalNamesTheWrongValue puts values of other types in the place of each value of the requests of
// testdata/request_fields.json. Most go on, because the provider judges them. Where the gateway refuses one, it says
// which field is wrong: in param on OpenAI's interfaces, and in its first word on Messages, whose errors have no param.
func TestARefusalNamesTheWrongValue(t *testing.T) {
	requests := everyField(t)
	catalogtest.UseFallback(t)
	// Anthropic's sentences about a server and its toolset name both.
	place := regexp.MustCompile("^[a-z_]+(\\.|: |\\[| cannot be )|`mcp_toolset`")
	var refused atomic.Int64
	t.Run("requests", func(t *testing.T) {
		for api, deployment := range map[string]string{"/v1/chat/completions": "openai-gpt-6-luna", "/v1/responses": "openai-gpt-6-luna", "/v1/messages": "anthropic-claude-sonnet-5-5"} {
			for name, request := range requests[api] {
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					deployment := deployment
					if own, named := request["model"].(string); named {
						deployment = own
					}
					if _, _, err := fieldsSent(t, api, deployment, request); err != nil {
						return
					}
					for _, field := range requestFields(request) {
						for _, wrong := range []any{"text", json.Number("7"), true, map[string]any{"other": "text"}, []any{"text"}} {
							if reflect.TypeOf(wrong) == reflect.TypeOf(field.value) {
								continue
							}
							_, _, err := fieldsSent(t, api, deployment, field.with(wrong))
							if err == nil {
								continue
							}
							refused.Add(1)
							refusal := catalog.PublicError(err)
							if refusal.StatusCode != http.StatusBadRequest || refusal.Param == "" && (api != "/v1/messages" || !place.MatchString(refusal.Message)) {
								t.Errorf("%v as %s of %s: %d %q, param %q", wrong, field.path, api, refusal.StatusCode, refusal.Message, refusal.Param)
							}
						}
					}
				})
			}
		}
	})
	if refused.Load() < 1000 {
		t.Errorf("the gateway refused %d wrong values, want at least 1,000", refused.Load())
	}
}

// everyField reads the requests of testdata/request_fields.json by their path and name.
func everyField(t *testing.T) (requests map[string]map[string]map[string]any) {
	t.Helper()
	data, err := os.ReadFile("testdata/request_fields.json")
	if err != nil {
		t.Fatal(err)
	}
	decodeExactly(t, data, &requests)
	return requests
}

// stateOf is the state of a request to a deployment, or the gateway's refusal.
func stateOf(t *testing.T, api, deployment string, request map[string]any) (*State, error) {
	t.Helper()
	raw := map[string]json.RawMessage{}
	for name, value := range request {
		raw[name] = json.RawMessage(encodeJSON(t, value))
	}
	raw["model"] = json.RawMessage(encodeJSON(t, "deployment:"+deployment))
	return recordedState(t, api, raw)
}

// fieldsSent is the body that a deployment's provider gets for a request, also as text, or the gateway's refusal.
func fieldsSent(t *testing.T, api, deployment string, request map[string]any) (fields any, body string, err error) {
	t.Helper()
	state, err := stateOf(t, api, deployment, request)
	if err != nil {
		return nil, "", err
	}
	return sentFields(t, state)
}

// sentFields is the body that the provider of a state gets, also as text, or the gateway's refusal.
func sentFields(t *testing.T, state *State) (fields any, body string, err error) {
	t.Helper()
	ctx := testCallContext(t, state)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.WireRequestType())
	prepared, err := state.Resolution.ToBifrost(ctx)
	if err == nil {
		err = PrepareProviderRequest(ctx, state, prepared)
	}
	if err != nil {
		return nil, "", err
	}
	sent := preparedProviderBody(t, ctx)
	decodeExactly(t, sent, &fields)
	return fields, string(sent), nil
}

// requestField is a value of a request.
type requestField struct {
	path  string
	value any
	// leaf marks a value without names of the gateway's: a scalar, a schema, a tool's arguments or its output as a
	// whole, and an object that says no more than its type.
	leaf bool
	// with returns the request with another value in its place, or without it for nil.
	with func(any) map[string]any
}

// requestFields lists the values of a request but its model. A path names the type or the role of each object on its
// way, as in input.message.content.input_text.text, and no lists.
func requestFields(request map[string]any) (found []requestField) {
	var visit func(path string, value any, with func(any) map[string]any)
	visit = func(path string, value any, with func(any) map[string]any) {
		if value == nil {
			return
		}
		at := len(found)
		found = append(found, requestField{path, value, true, with})
		switch value := value.(type) {
		case map[string]any:
			kind, typed := value["type"].(string)
			name := path[strings.LastIndexByte(path, '.')+1:]
			if slices.Contains([]string{"parameters", "schema", "input_schema", "output_schema", "annotations", "attributes", "arguments"}, name) || name == "output" && !typed {
				return
			}
			if !typed {
				kind, _ = value["role"].(string)
			}
			if kind != "" {
				path += "." + kind
			}
			found[at].path = path
			if typed && len(value) == 1 {
				return
			}
			found[at].leaf = false
			for _, name := range slices.Sorted(maps.Keys(value)) {
				if name == "type" || name == "role" || path == "" && name == "model" {
					continue
				}
				visit(strings.TrimPrefix(path+"."+name, "."), value[name], func(inner any) map[string]any {
					changed := maps.Clone(value)
					if changed[name] = inner; inner == nil {
						if delete(changed, name); len(changed) == 0 && path != "" {
							return with(nil)
						}
					}
					return with(changed)
				})
			}
		case []any:
			found[at].leaf = false
			for index, member := range value {
				visit(path, member, func(inner any) map[string]any {
					changed := slices.Clone(value)
					if changed[index] = inner; inner == nil {
						if changed = slices.Delete(changed, index, index+1); len(changed) == 0 {
							return with(nil)
						}
					}
					return with(changed)
				})
			}
		}
	}
	visit("", request, func(changed any) map[string]any { return changed.(map[string]any) })
	return found[1:]
}

// another is a value of the same type as a leaf's, and the leaf itself where it has none.
func another(value any) any {
	switch value := value.(type) {
	case string:
		return value + "x"
	case json.Number:
		number, _ := value.Int64()
		return json.Number(strconv.FormatInt(4*number+1, 10))
	case bool:
		return !value
	}
	return value
}

// holds reports whether a body holds a value somewhere: a text also inside another one, the data of a data URL
// also alone, the JSON of a text also as JSON, and JSON also as its text, alone or on a line of a longer one.
func holds(body, value any) bool {
	text, isText := value.(string)
	if isText {
		if _, data, inline := strings.Cut(text, ";base64,"); inline {
			text = data
		}
		if object, ok := exactJSON(text).(map[string]any); ok && holds(body, object) {
			return true
		}
	}
	switch body := body.(type) {
	case string:
		if isText {
			return strings.Contains(body, text)
		}
		if object, ok := exactJSON(body).(map[string]any); ok { // The arguments of a call.
			return holds(object, value)
		}
		return reflect.DeepEqual(exactJSON(body), value) ||
			slices.ContainsFunc(strings.Split(body, "\n"), func(line string) bool { return reflect.DeepEqual(exactJSON(line), value) })
	case map[string]any:
		if !isText && reflect.DeepEqual(body, value) {
			return true
		}
		for _, member := range body {
			if holds(member, value) {
				return true
			}
		}
	case []any:
		for _, member := range body {
			if holds(member, value) {
				return true
			}
		}
	}
	return !isText && reflect.DeepEqual(body, value)
}

// exactJSON is the value of a text that is JSON.
func exactJSON(text string) (value any) {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	_ = decoder.Decode(&value)
	return value
}
