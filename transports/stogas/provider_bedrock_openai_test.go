package stogas

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/tidwall/gjson"
)

// OpenAI's GPT models on Bedrock. No account of ours has access to them, so these tests hold what
// others met there. pydantic-ai recorded GPT-5.5 and GPT-5.6 at bedrock-mantle
// (tests/models/cassettes/test_bedrock_mantle in github.com/pydantic/pydantic-ai) and LiteLLM GPT-5.4 to
// GPT-6.1 Sol (tests/integration/translation in github.com/BerriAI/litellm). What Bedrock refuses is what
// Bifrost and LiteLLM met live, and what AWS and OpenAI document.

const (
	bedrockSol          = "aws-gpt-6.1-sol"
	bedrockSolUS        = "aws-gpt-6.1-sol-us"
	bedrockSolUltrafast = "aws-gpt-6.1-sol-ultrafast"
	bedrockSolMantle    = "aws-gpt-6.1-sol-us-east-1"
	bedrockGPT55        = "aws-gpt-5.5-2026-04-23-us-east-1"

	bedrockCustomTool = `{"type":"custom","name":"run","description":"Runs a script."}`
)

// bedrockSolReply is a reply as LiteLLM recorded one of GPT-6.1 Sol: encrypted reasoning without a
// summary, a message before the call, and a call with an ID that no other reply has.
func bedrockSolReply(upstream string) string {
	return bedrockReplyBody("resp_1", upstream,
		`{"content":[],"encrypted_content":"rsn_opaque","id":"rs_edbdb8fa5c17554bb8c81cf0a739b84f","summary":[],"type":"reasoning"}`,
		`{"content":[{"annotations":[],"logprobs":[],"text":"I look it up.","type":"output_text"}],"id":"msg_456a8eb8173957c694b6ef36746be4cf","phase":"commentary","role":"assistant","status":"completed","type":"message"}`,
		`{"arguments":"{\"city\":\"Paris\"}","call_id":"call_5f196ff4cb915362abef090168884770","id":"fc_39bb6f400cd35d1fbad36e6cc2fdfaa0","name":"get_weather","status":"completed","type":"function_call"}`)
}

// TestBedrockSendsOpenAIModelsAResponsesRequest prepares clients' requests on both interfaces for both of
// Bedrock's endpoints. A request reaches them as it reaches OpenAI, with instructions of the developer,
// custom tools, cache marks and the prompt cache key. What Bedrock refuses is changed to what it takes: a
// summary is auto, and a cache mark names no lifetime. What it does not have stays out: a cache lifetime of
// 12 hours or more, labels, the customer's user, and a service tier other than Ultrafast.
func TestBedrockSendsOpenAIModelsAResponsesRequest(t *testing.T) {
	const (
		responses, chat = "/v1/responses", "/v1/chat/completions"
		base            = `"include":["reasoning.encrypted_content"],"store":false`
		sol             = `"model":"global.openai.gpt-6.1-sol",` + base + `,`
		mantle          = `"model":"openai.gpt-6.1-sol",` + base + `,`
		early           = `"model":"openai.gpt-5.5",` + base + `,`
		ask             = `"input":"hi"`
		chatAsk         = `"messages":[{"role":"user","content":"hi"}]`
		sentAsk         = `"input":[{"role":"user","content":"hi"}]`
		sentChat        = `"input":[{"type":"message","role":"user","content":"hi"}]`
		pixel           = `"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="`
		pdf             = `"data:application/pdf;base64,JVBERi0xLjQK"`
	)
	everything := `"instructions":"Be brief.","input":[{"role":"developer","content":"Answer in one word."},{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"}}]}],` +
		`"reasoning":{"effort":"max","summary":"detailed","context":"all_turns"},"text":{"verbosity":"low"},"max_output_tokens":2048,"temperature":0.5,"top_p":0.9,"metadata":{"run":"1"},"user":"user-1","safety_identifier":"hash",` +
		`"prompt_cache_key":"thread-1","prompt_cache_options":{"mode":"explicit","ttl":"30m"},"prompt_cache_retention":"24h","service_tier":"auto","truncation":"auto","store":false,"tool_choice":"auto","parallel_tool_calls":false,` +
		`"tools":[` + bedrockWeatherTool + `,{"type":"custom","name":"run","description":"Runs a script.","format":{"type":"grammar","syntax":"regex","definition":"a+"}}]`
	sentEverything := `"instructions":"Be brief.","input":[{"role":"developer","content":"Answer in one word."},{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"}}]}],` +
		`"reasoning":{"effort":"max","summary":"auto","context":"all_turns"},"text":{"verbosity":"low"},"max_output_tokens":2048,` +
		`"prompt_cache_key":"thread-1","prompt_cache_options":{"mode":"explicit","ttl":"30m"},"truncation":"auto","tool_choice":"auto","parallel_tool_calls":false,` +
		`"tools":[` + bedrockWeatherTool + `,{"type":"custom","name":"run","description":"Runs a script.","format":{"type":"grammar","syntax":"regex","definition":"a+"}}]`
	for _, test := range []struct{ name, deployment, path, client, want string }{
		{"every field on bedrock-runtime", bedrockSol, responses, everything, sol + sentEverything},
		{"every field on bedrock-mantle", bedrockSolMantle, responses, everything, mantle + sentEverything},
		{"every field of a Chat Completions client", bedrockSol, chat,
			`"messages":[{"role":"system","content":"Be brief."},{"role":"developer","content":"Answer in one word."},{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral","ttl":"1h"}}]}],` +
				`"reasoning_effort":"high","verbosity":"low","max_completion_tokens":2048,"temperature":0.5,"top_p":0.9,"frequency_penalty":0.5,"presence_penalty":0.5,"seed":7,"metadata":{"run":"1"},"user":"user-1","safety_identifier":"hash",` +
				`"prompt_cache_key":"thread-1","store":false,"logprobs":false,"n":1,"tools":[` + bedrockChatTool + `,{"type":"custom","custom":{"name":"run","description":"Runs a script."}}],"tool_choice":{"type":"function","function":{"name":"get_weather"}}`,
			sol + `"input":[{"type":"message","role":"system","content":"Be brief."},{"type":"message","role":"developer","content":"Answer in one word."},{"type":"message","role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"}}]}],` +
				`"reasoning":{"effort":"high"},"text":{"verbosity":"low"},"max_output_tokens":2048,"frequency_penalty":0.5,"presence_penalty":0.5,"prompt_cache_key":"thread-1","tool_choice":{"type":"function","name":"get_weather"},` +
				`"tools":[{"type":"function","name":"get_weather","strict":false,"parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}},` + bedrockCustomTool + `]`},

		{"Ultrafast", bedrockSolUltrafast, responses, ask + `,"service_tier":"ultrafast"`, sol + `"service_tier":"ultrafast",` + sentAsk},
		{"Ultrafast by its deployment alone", bedrockSolUltrafast, chat, chatAsk, sol + `"service_tier":"ultrafast",` + sentChat},
		{"Fast, which Bedrock lacks", bedrockSol, responses, ask + `,"service_tier":"priority"`, sol + sentAsk},

		{"a cache lifetime of 12 hours", bedrockSol, responses, ask + `,"prompt_cache_options":{"mode":"explicit","ttl":"12h"}`, sol + `"prompt_cache_options":{"mode":"explicit"},` + sentAsk},
		{"a cache mark with a lifetime", bedrockSol, responses, `"input":[{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit","ttl":"30m"}}]}]`,
			sol + `"input":[{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"}}]}]`},
		{"cache marks on a model without them", bedrockGPT55, responses, `"input":[{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"}}]}],"prompt_cache_options":{"mode":"explicit"}`,
			early + `"input":[{"role":"user","content":[{"type":"input_text","text":"hi"}]}]`},

		{"sampling without reasoning", bedrockGPT55, responses, ask + `,"reasoning":{"effort":"none"},"temperature":0.2,"top_p":0.5`, early + sentAsk + `,"reasoning":{"effort":"none"},"temperature":0.2,"top_p":0.5`},
		{"no reasoning on a model that always reasons", bedrockSol, responses, ask + `,"reasoning":{"effort":"none"}`, sol + sentAsk + `,"reasoning":{"effort":"low"}`},

		{"an answer held to a schema", bedrockSolMantle, responses, ask + `,"text":{"format":{"type":"json_schema","name":"answer","strict":true,"schema":{"type":"object","properties":{},"additionalProperties":false}}}`,
			mantle + sentAsk + `,"text":{"format":{"type":"json_schema","name":"answer","strict":true,"schema":{"type":"object","properties":{},"additionalProperties":false}}}`},
		{"an image and a PDF", bedrockSol, responses, `"input":[{"role":"user","content":[{"type":"input_image","image_url":` + pixel + `,"detail":"original"},{"type":"input_file","filename":"a.pdf","file_data":` + pdf + `}]}]`,
			sol + `"input":[{"role":"user","content":[{"type":"input_image","image_url":` + pixel + `,"detail":"original"},{"type":"input_file","filename":"a.pdf","file_data":` + pdf + `}]}]`},
		{"an image in a tool's result", bedrockSolMantle, responses, `"input":[{"type":"function_call","call_id":"call_1","name":"look","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_image","image_url":` + pixel + `,"detail":"low"}]}]`,
			mantle + `"input":[{"type":"function_call","call_id":"call_1","name":"look","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_image","image_url":` + pixel + `,"detail":"low"}]}]`},
	} {
		t.Run(test.name, func(t *testing.T) {
			sent := awsCustomerBody(t, test.path, `{"model":"`+test.deployment+`",`+test.client+`}`)
			if !sameJSON(t, sent, json.RawMessage(`{`+test.want+`}`)) {
				t.Fatalf("sent %s, want {%s}", sent, test.want)
			}
		})
	}
}

// TestBedrockRefusesWhatItLacksForOpenAIModels refuses, before it holds funds, what a request needs and
// neither endpoint has. The message names what lacks and, where there is one, the way out.
func TestBedrockRefusesWhatItLacksForOpenAIModels(t *testing.T) {
	const (
		ask     = `"input":"hi",`
		chatAsk = `"messages":[{"role":"user","content":"hi"}],`
	)
	for _, test := range []struct{ name, fields, want string }{
		{"apply_patch by its type", ask + `"tools":[{"type":"apply_patch"}]`, "The tool apply_patch is supported only for OpenAI's models on OpenAI"},
		{"a shell by its type", ask + `"tools":[{"type":"shell"}]`, "The tool shell is supported only for OpenAI's models on OpenAI and Google Cloud"},
		{"a tool search that Bedrock would run", ask + `"tools":[{"type":"tool_search"}]`, "The tool tool_search with execution server is supported only for OpenAI's models on OpenAI and Azure"},
		{"web search", ask + `"tools":[{"type":"web_search"}]`, "No deployment for this request runs web_search. Remove the tool or choose another model."},
		{"file search", ask + `"tools":[{"type":"file_search","vector_store_ids":["vs_1"]}]`, "No deployment for this request runs file_search. Remove the tool or choose another model."},
		{"code interpreter", ask + `"tools":[{"type":"code_interpreter","container":{"type":"auto"}}]`, "No deployment for this request runs code_interpreter. Remove the tool or choose another model."},
		{"image generation", ask + `"tools":[{"type":"image_generation"}]`, "No deployment for this request runs image_generation. Remove the tool or choose another model."},
		{"a remote MCP server", ask + `"tools":[{"type":"mcp","server_label":"docs","server_url":"https://mcp.example.com"}]`, "No deployment for this request runs mcp. Remove the tool or choose another model."},
		{"compaction at a threshold", ask + `"context_management":[{"type":"compaction"}]`, "OpenAI's compaction in context_management is supported only for OpenAI's models on OpenAI, Azure and Google Cloud"},
		{"pro mode", ask + `"reasoning":{"mode":"pro"}`, "Model is not available for the requested reasoning.mode"},
		{"Flex", ask + `"service_tier":"flex"`, "Model is not available for the requested service_tier"},
		{"background work", ask + `"background":true`, "background is not supported"},
		{"a stored reply", ask + `"store":true`, "store needs one of OpenAI's models on OpenAI or Azure"},
		{"an earlier reply", ask + `"previous_response_id":"resp_1"`, "previous_response_id needs one of OpenAI's models on OpenAI or Azure"},
		{"log probabilities", ask + `"top_logprobs":2`, "top_logprobs is not supported"},
		{"an image by URL", `"input":[{"role":"user","content":[{"type":"input_image","image_url":"https://example.com/a.png"}]}]`, "URLs are not supported by any deployment that this request can use; send the content inline"},
		{"a file by its ID", `"input":[{"role":"user","content":[{"type":"input_file","file_id":"file_1"}]}]`, "file IDs are not supported by any deployment that this request can use"},
		{"stop sequences", chatAsk + `"stop":["END"]`, "do not support stop sequences"},
		{"several choices", chatAsk + `"n":2`, "do not support several choices"},
	} {
		path := "/v1/responses"
		if strings.HasPrefix(test.fields, `"messages"`) {
			path = "/v1/chat/completions"
		}
		for _, deployment := range []string{bedrockSol, bedrockSolMantle} {
			t.Run(test.name+" on "+deployment, func(t *testing.T) {
				if _, err := resolveAWSState(t, path, `{"model":"`+deployment+`",`+test.fields+`}`); err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("error %v, want %q", err, test.want)
				}
			})
		}
	}
}

// TestBedrockRunsAnOpenAIModelsTurn takes a recorded kind of reply to a client and the client's next
// request back, on each interface. The client gets the text, the call and the usage, and its reasoning
// under a seal that names the account. The next request returns the reasoning with its ID, as Bedrock
// requires, to the account and upstream model that wrote it, at either service tier. Another account,
// inference profile, endpoint or model gets the conversation without it, because Bedrock refuses
// reasoning of bedrock-runtime at bedrock-mantle and that of another account.
func TestBedrockRunsAnOpenAIModelsTurn(t *testing.T) {
	for _, client := range bedrockClients {
		first := runBedrockTurn(t, "acct-1", bedrockRequest(bedrockSol, client.chat, client.stream, nil, ""), bedrockSolReply("global.openai.gpt-6.1-sol"))
		end := "completed"
		if client.chat {
			end = "tool_calls"
		}
		if len(first.calls) != 1 || first.calls[0].city(t) != "Paris" || first.text != "I look it up." || first.end != end {
			t.Fatalf("%s: the client gets %q, %+v and %s", client.name, first.text, first.calls, first.end)
		}
		shown := string(marshalled(t, first.history))
		if strings.Contains(shown, `"rsn_opaque"`) || !strings.Contains(shown, "rsn_opaque") {
			t.Fatalf("%s: the client gets %s", client.name, shown)
		}
		if err := first.state.Adapter.CalculateUpstreamCost(first.state); err != nil {
			t.Fatal(err)
		}
		// 24 input, 64 cached and 34 output tokens at $2, $0.10 and $10 for a million.
		if compareMoneyStrings(first.state.UpstreamCostUSD, "0.0003944") != 0 {
			t.Errorf("%s: the reply costs %s", client.name, first.state.UpstreamCostUSD)
		}
		history := first.answered(t, client.chat, nil)
		for _, next := range []struct {
			account, deployment, upstream string
			takes                         bool
		}{
			{"acct-1", bedrockSol, "global.openai.gpt-6.1-sol", true},
			{"acct-1", bedrockSolUltrafast, "global.openai.gpt-6.1-sol", true},
			{"acct-2", bedrockSol, "global.openai.gpt-6.1-sol", false},
			{"acct-1", bedrockSolUS, "us.openai.gpt-6.1-sol", false},
			{"acct-1", bedrockSolMantle, "openai.gpt-6.1-sol", false},
			{"acct-1", bedrockGPT55, "openai.gpt-5.5", false},
		} {
			t.Run(client.name+" to "+next.deployment+" at "+next.account, func(t *testing.T) {
				request := bedrockRequest(next.deployment, client.chat, client.stream, history, "")
				sent := runBedrockTurn(t, next.account, request, bedrockReplyBody("resp_2", next.upstream, bedrockText("msg_1", "Sunny."))).sent
				reasoning := gjson.Get(sent, `input.#(type=="reasoning")`)
				if reasoning.Exists() != next.takes || strings.Contains(sent, "acct-1") || strings.Contains(sent, "opaque") != next.takes {
					t.Fatalf("Bedrock gets %s", sent)
				}
				if next.takes && (reasoning.Get("encrypted_content").String() != "rsn_opaque" || reasoning.Get("id").String() == "") {
					t.Fatalf("Bedrock gets the reasoning %s", reasoning.Raw)
				}
				call, output := gjson.Get(sent, `input.#(type=="function_call")`), gjson.Get(sent, `input.#(type=="function_call_output")`)
				if call.Get("call_id").String() == "" || call.Get("call_id").String() != output.Get("call_id").String() || output.Get("output").String() != "Sunny in Paris" {
					t.Fatalf("Bedrock gets the call %s and the output %s", call.Raw, output.Raw)
				}
			})
		}
	}
}

// TestBedrockNamesTheCallsOfEveryKind runs two replies of a model that numbers its calls from call_0, as
// GPT-5.5 does at bedrock-mantle: calls of functions, of custom tools and of a tool search that the client
// runs. Each gets an ID of its own, the same in a whole reply and a stream, and goes back under it with its
// output. The client that asked for one call at most gets the first, whatever its kind.
func TestBedrockNamesTheCallsOfEveryKind(t *testing.T) {
	const (
		tools = `"tools":[` + bedrockWeatherTool + `,` + bedrockCustomTool + `,{"type":"tool_search","execution":"client","description":"Finds tools.","parameters":{"type":"object","properties":{"goal":{"type":"string"}}}}]`
		// The recorded calls have item IDs of their kind.
		custom = `{"call_id":"call_1","id":"ctc_1","input":"ls","name":"run","status":"completed","type":"custom_tool_call"}`
		search = `{"arguments":{"goal":"crm"},"call_id":"call_2","execution":"client","id":"tsc_1","status":"completed","type":"tool_search_call"}`
	)
	request := func(stream bool, history []json.RawMessage, fields string) string {
		items := `{"role":"user","content":"Look around."}`
		for _, item := range history {
			items += `,` + string(item)
		}
		return fmt.Sprintf(`{"model":%q,"stream":%t,"input":[%s],%s%s}`, bedrockGPT55, stream, items, tools, fields)
	}
	kinds := []struct{ kind, output string }{
		{"function_call", `"type":"function_call_output","output":"Sunny"`},
		{"custom_tool_call", `"type":"custom_tool_call_output","output":"a.txt"`},
		{"tool_search_call", `"type":"tool_search_output","execution":"client","tools":[{"type":"function","name":"find","parameters":{"type":"object","properties":{}},"defer_loading":true}]`},
	}
	var named []string
	for _, stream := range []bool{false, true} {
		seen := map[string]bool{}
		var history []json.RawMessage
		var ids []string
		for number := range 2 {
			reply := bedrockReplyBody(fmt.Sprintf("resp_%d", number), "openai.gpt-5.5", bedrockCall(0, "fc_1", "Paris"), custom, setJSON(t, search, "id", `null`))
			turn := runBedrockTurn(t, "acct-1", request(stream, history, ""), reply)
			for _, kind := range kinds[:min(len(history), len(kinds))] {
				if calls := gjson.Get(turn.sent, `input.#(type=="`+kind.kind+`")#.call_id`).Array(); len(calls) != number || !seen[calls[0].String()] {
					t.Fatalf("stream %t: Bedrock gets %d calls of the kind %s back in %s", stream, len(calls), kind.kind, turn.sent)
				}
			}
			if len(turn.history) != len(kinds) {
				t.Fatalf("stream %t: the client gets %s", stream, marshalled(t, turn.history))
			}
			history = append(history, turn.history...)
			for index, item := range turn.history {
				call := gjson.ParseBytes(item)
				id := call.Get("call_id").String()
				if call.Get("type").String() != kinds[index].kind || !strings.HasPrefix(id, "call_") || len(id) < 20 || seen[id] ||
					call.Get("id").String() == "" || call.Get("status").String() != "completed" {
					t.Fatalf("stream %t: the client gets the call %s", stream, item)
				}
				seen[id] = true
				ids = append(ids, id, call.Get("id").String())
				history = append(history, json.RawMessage(`{"call_id":"`+id+`",`+kinds[index].output+`}`))
			}
			if search := gjson.ParseBytes(turn.history[2]); search.Get("arguments").Raw != `{"goal":"crm"}` || search.Get("execution").String() != "client" {
				t.Fatalf("stream %t: the client gets the search %s", stream, search.Raw)
			}
		}
		if named == nil {
			named = ids
		}
		if fmt.Sprint(ids) != fmt.Sprint(named) {
			t.Errorf("a whole reply names its calls %q and a stream %q", named, ids)
		}

		one := runBedrockTurn(t, "acct-1", request(stream, nil, `,"parallel_tool_calls":false`), bedrockReplyBody("resp_1", "openai.gpt-5.5", setJSON(t, custom, "call_id", `"call_0"`), bedrockCall(1, "fc_1", "Paris")))
		if len(one.history) != 1 || gjson.GetBytes(one.history[0], "type").String() != "custom_tool_call" || gjson.GetBytes(one.history[0], "input").String() != "ls" {
			t.Errorf("stream %t: a client that takes one call gets %s", stream, marshalled(t, one.history))
		}
	}
}

// TestBedrockRunsAComputer takes a computer call to the client as Bedrock returned it, under its own ID,
// and the call and a screenshot back, which pydantic-ai recorded. Bedrock wants the list of actions there.
func TestBedrockRunsAComputer(t *testing.T) {
	const (
		tools      = `"tools":[{"type":"computer"}]`
		call       = `{"actions":[{"type":"click","button":"left","x":10,"y":20},{"type":"wait"}],"call_id":"call_c1c04d3f3e0a5d4a9b9ab5e6de0b9f11","id":"cu_1","status":"completed","type":"computer_call"}`
		screenshot = `{"type":"computer_call_output","call_id":"call_c1c04d3f3e0a5d4a9b9ab5e6de0b9f11","output":{"type":"computer_screenshot","image_url":"data:image/png;base64,iVBORw0KGgo=","detail":"original"}}`
	)
	for _, deployment := range []struct{ id, upstream string }{{bedrockSol, "openai.gpt-6.1-sol"}, {bedrockSolMantle, "openai.gpt-6.1-sol"}} {
		for _, stream := range []bool{false, true} {
			request := func(history string) string {
				return fmt.Sprintf(`{"model":%q,"stream":%t,"reasoning":{"context":"all_turns"},"input":[{"role":"user","content":"Click it."}%s],%s}`, deployment.id, stream, history, tools)
			}
			first := runBedrockTurn(t, "acct-1", request(""), bedrockReplyBody("resp_1", deployment.upstream, call))
			if gjson.Get(first.sent, "tools").Raw != `[{"type":"computer"}]` || gjson.Get(first.sent, "reasoning.context").String() != "all_turns" {
				t.Fatalf("Bedrock gets %s", first.sent)
			}
			if len(first.history) != 1 || !sameJSON(t, first.history[0], json.RawMessage(call)) {
				t.Fatalf("stream %t: the client gets %s", stream, marshalled(t, first.history))
			}
			next := runBedrockTurn(t, "acct-1", request(`,`+string(first.history[0])+`,`+screenshot), bedrockReplyBody("resp_2", deployment.upstream, bedrockText("msg_1", "Done.")))
			sent := gjson.Get(next.sent, "input.1")
			if sent.Get("call_id").String() != "call_c1c04d3f3e0a5d4a9b9ab5e6de0b9f11" || len(sent.Get("actions").Array()) != 2 || sent.Get("action").Exists() ||
				!sameJSON(t, json.RawMessage(gjson.Get(next.sent, "input.2").Raw), json.RawMessage(screenshot)) {
				t.Fatalf("stream %t: Bedrock gets %s", stream, next.sent)
			}
		}
	}
}

// TestBedrockGetsReservedNamespacesUnderOtherNames sends the namespaces that Bedrock keeps for its own
// tools under other names: those that a request declares, those of its earlier calls and those that its
// tool search loaded. The client gets each call under the name that it chose. No other namespace changes,
// and custom tools stay in theirs.
func TestBedrockGetsReservedNamespacesUnderOtherNames(t *testing.T) {
	namespace := func(name, tool string) string {
		return `{"type":"namespace","name":"` + name + `","description":"Tools.","tools":[` + tool + `]}`
	}
	call := func(number int, name, tool string) string {
		return fmt.Sprintf(`{"arguments":"{}","call_id":"call_%d","id":"fc_%d","name":%q,"namespace":%q,"status":"completed","type":"function_call"}`, number, number, tool, name)
	}
	const (
		find   = `{"type":"function","name":"find","parameters":{"type":"object","properties":{}}}`
		search = `{"type":"tool_search","execution":"client","description":"Finds tools.","parameters":{"type":"object","properties":{}}}`
		loaded = `{"type":"tool_search_call","call_id":"call_9","execution":"client","arguments":{}},{"type":"tool_search_output","call_id":"call_9","execution":"client","tools":[{"type":"namespace","name":"browser","description":"Pages.","tools":[` + find + `]},{"type":"namespace","name":"crm_2","description":"More.","tools":[` + find + `]}]}`
	)
	tools := strings.Join([]string{
		namespace("web", find), namespace("image_gen", bedrockCustomTool), namespace("crm", find+`,`+bedrockCustomTool),
		// The client already uses the first name that the gateway would take.
		namespace("client_web", find), search,
	}, ",")
	for _, deployment := range []string{bedrockSol, bedrockSolMantle} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s stream %t", deployment, stream), func(t *testing.T) {
				request := func(history string) string {
					return fmt.Sprintf(`{"model":%q,"stream":%t,"input":[{"role":"user","content":"Find it."},%s%s],"tools":[%s]}`, deployment, stream, loaded, history, tools)
				}
				first := runBedrockTurn(t, "acct-1", request(""), bedrockReplyBody("resp_1", "openai.gpt-6.1-sol",
					call(0, "client_client_web", "find"), call(1, "client_web", "find"), call(2, "client_browser", "find"), call(3, "crm", "find")))
				if names := gjson.Get(first.sent, `tools.#(type=="namespace")#.name`).Raw; names != `["client_client_web","client_image_gen","crm","client_web"]` {
					t.Fatalf("Bedrock gets the namespaces %s", names)
				}
				if kinds := gjson.Get(first.sent, `tools.#(name=="crm").tools.#.type`).Raw; kinds != `["function","custom"]` {
					t.Fatalf("Bedrock gets the tools %s in a namespace", kinds)
				}
				if names := gjson.Get(first.sent, `input.#(type=="tool_search_output").tools.#.name`).Raw; names != `["client_browser","crm_2"]` {
					t.Fatalf("Bedrock gets the loaded namespaces %s", names)
				}
				var names []string
				history := ""
				for _, item := range first.history {
					returned := gjson.ParseBytes(item)
					names = append(names, returned.Get("namespace").String()+"."+returned.Get("name").String())
					history += `,` + returned.Raw + `,{"type":"function_call_output","call_id":"` + returned.Get("call_id").String() + `","output":"none"}`
				}
				if fmt.Sprint(names) != "[web.find client_web.find browser.find crm.find]" {
					t.Fatalf("the client gets the calls %v", names)
				}
				next := runBedrockTurn(t, "acct-1", request(history), bedrockReplyBody("resp_2", "openai.gpt-6.1-sol", bedrockText("msg_1", "None.")))
				if names := gjson.Get(next.sent, `input.#(type=="function_call")#.namespace`).Raw; names != `["client_client_web","client_web","client_browser","crm"]` {
					t.Fatalf("Bedrock gets the calls back in %s", names)
				}
			})
		}
	}
}

// TestBedrockCompactsWithATrigger asks for a compaction at the end of the input, as Codex does. Its item
// reaches the client under a seal that names the account, and goes back to that account and upstream model
// alone: no other could read it, and the request needs it.
func TestBedrockCompactsWithATrigger(t *testing.T) {
	const ask = `{"role":"user","content":"hi"},{"role":"assistant","content":"hello"},{"type":"compaction_trigger"}`
	for _, stream := range []bool{false, true} {
		request := func(deployment, input string) string {
			return fmt.Sprintf(`{"model":%q,"stream":%t,"input":[%s]}`, deployment, stream, input)
		}
		first := runBedrockTurn(t, "acct-1", request(bedrockSol, ask), bedrockReplyBody("resp_1", "global.openai.gpt-6.1-sol", `{"encrypted_content":"smry_opaque","id":"cmp_1","type":"compaction"}`))
		if gjson.Get(first.sent, "input.2.type").String() != "compaction_trigger" || len(first.history) != 1 {
			t.Fatalf("stream %t: Bedrock gets %s and the client %s", stream, first.sent, marshalled(t, first.history))
		}
		next := string(first.history[0]) + `,{"role":"user","content":"Go on."}`
		sent := runBedrockTurn(t, "acct-1", request(bedrockSol, next), bedrockReplyBody("resp_2", "global.openai.gpt-6.1-sol", bedrockText("msg_1", "Sure."))).sent
		if item := gjson.Get(sent, "input.0"); item.Get("type").String() != "compaction" || item.Get("encrypted_content").String() != "smry_opaque" {
			t.Fatalf("stream %t: Bedrock gets %s", stream, sent)
		}
		for _, other := range []struct{ account, deployment string }{{"acct-2", bedrockSol}, {"acct-1", bedrockSolMantle}, {"acct-1", bedrockSolUS}} {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(request(other.deployment, next))})
			if err != nil {
				t.Fatal(err)
			}
			resolution.SetAccountTag(other.account)
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			_, state.PreparedCredential = customerOpenAICredential(t)
			err = state.Adapter.ValidateRequest(state)
			if err == nil {
				err = state.Adapter.SanitizeRequest(state)
			}
			var refusal catalog.OtherAccountError
			if !errors.As(err, &refusal) {
				t.Errorf("stream %t: %s of %s takes the compaction of another: %v", stream, other.deployment, other.account, err)
			}
		}
	}
}

// TestBedrockRunsUltrafastOrStandard settles a request at Ultrafast by the tier that the reply reports. As
// on OpenAI's own API it may run at Standard, which costs a sixth. No other tier may answer.
func TestBedrockRunsUltrafastOrStandard(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for tier, want := range map[string]struct{ deployment, cost string }{
			"ultrafast": {bedrockSolUltrafast, "0.0023664"},
			"default":   {bedrockSol, "0.0003944"},
		} {
			turn := runBedrockTurn(t, "acct-1", fmt.Sprintf(`{"model":"provider:aws gpt-6.1-sol","service_tier":"ultrafast","stream":%t,"input":"hi"}`, stream),
				setJSON(t, bedrockReplyBody("resp_1", "openai.gpt-6.1-sol", bedrockText("msg_1", "Hello.")), "service_tier", `"`+tier+`"`))
			if gjson.Get(turn.sent, "service_tier").String() != "ultrafast" {
				t.Fatalf("Bedrock gets %s", turn.sent)
			}
			if err := turn.state.Adapter.CalculateUpstreamCost(turn.state); err != nil {
				t.Fatal(err)
			}
			if executed := ExecutionDeployment(turn.state).ID; executed != want.deployment || compareMoneyStrings(turn.state.UpstreamCostUSD, want.cost) != 0 {
				t.Errorf("stream %t: a reply at %s settles as %s for %s", stream, tier, executed, turn.state.UpstreamCostUSD)
			}
		}
	}
	for deployment, tiers := range map[string][]string{bedrockSolUltrafast: {"priority", "flex"}, bedrockSol: {"ultrafast", "priority", "flex"}} {
		state, err := resolveAWSState(t, "/v1/responses", `{"model":"`+deployment+`","input":"hi"}`)
		if err != nil {
			t.Fatal(err)
		}
		for _, tier := range tiers {
			reported := schemas.BifrostServiceTier(tier)
			if err := validateActualExecutionReport(state, &reported, nil, nil); !errors.Is(err, ErrProviderExecutionMismatch) {
				t.Errorf("%s took a reply at %s: %v", deployment, tier, err)
			}
		}
	}
}

// TestBedrockRepliesNameOpenAIsModel checks the model that a reply reports: with the geography of its
// inference profile, as Bedrock answered for GPT-6 Astra, or without it, as at bedrock-mantle.
func TestBedrockRepliesNameOpenAIsModel(t *testing.T) {
	for deployment, reported := range map[string]struct{ takes, refuses []string }{
		bedrockSol: {
			[]string{"global.openai.gpt-6.1-sol", "openai.gpt-6.1-sol", "gpt-6.1-sol", "openai.gpt-6.1-sol-2026-09-29"},
			[]string{"us.openai.gpt-6.1-sol", "openai.gpt-6-sol", "global.openai.gpt-6.1-luna", "xai.gpt-6.1-sol"},
		},
		bedrockSolMantle: {
			[]string{"openai.gpt-6.1-sol", "gpt-6.1-sol"},
			[]string{"global.openai.gpt-6.1-sol", "openai.gpt-6.1", "gpt-6-sol"},
		},
		bedrockGPT55: {
			[]string{"openai.gpt-5.5", "gpt-5.5-2026-04-23"},
			[]string{"openai.gpt-5.4", "openai.gpt-5.5-pro"},
		},
	} {
		state, err := resolveAWSState(t, "/v1/responses", `{"model":"`+deployment+`","input":"hi"}`)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range reported.takes {
			if err := validateActualResponseModel(state, name); err != nil {
				t.Errorf("%s refused a reply of %s: %v", deployment, name, err)
			}
		}
		for _, name := range reported.refuses {
			if err := validateActualResponseModel(state, name); err != ErrProviderExecutionMismatch {
				t.Errorf("%s took a reply of %s: %v", deployment, name, err)
			}
		}
	}
}
