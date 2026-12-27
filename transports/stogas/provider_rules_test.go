package stogas

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// TestProvidersAnswerForTheirOwnRules sends what a provider refuses today and may take one day. The gateway
// checks a request's names, the JSON types of its values and its own business rules. Everything else arrives as
// the client wrote it, so the provider's own error tells the client what is wrong.
func TestProvidersAnswerForTheirOwnRules(t *testing.T) {
	const (
		chat, responses = "/v1/chat/completions", "/v1/responses"
		message, input  = `"messages":[{"role":"user","content":"hi"}],`, `"input":[{"role":"user","content":"hi"}],`
		call, callItem  = `{"id":"call_1","type":"function","function":{"name":"look","arguments":"{}"}}`, `{"type":"function_call","call_id":"call_1","name":"look","arguments":"{}"}`
		output          = `{"type":"function_call_output","call_id":"call_1","output":"done"}`
		look            = `"tools":[{"type":"function","name":"look"}],`
		image           = `"data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="`
		screenshot      = `{"type":"computer_screenshot","image_url":` + image + `}`
	)
	long := strings.Repeat("a", 65)
	for name, test := range map[string]struct{ path, fields string }{
		"results without their calls and calls without results": {chat, `"messages":[{"role":"user","content":"hi"},{"role":"tool","tool_call_id":"call_0","content":"done"},{"role":"assistant","tool_calls":[` + call + `]},{"role":"user","content":"skip it"},{"role":"tool","tool_call_id":"call_1","content":"done"},{"role":"tool","tool_call_id":"call_1","content":"again"}]`},
		"a long call ID":                           {chat, `"messages":[{"role":"assistant","tool_calls":[{"id":"` + long + `","type":"function","function":{"name":"look","arguments":"{}"}}]},{"role":"tool","tool_call_id":"` + long + `","content":"done"}]`},
		"a call of another kind":                   {chat, `"messages":[{"role":"assistant","tool_calls":[{"id":"call_1","type":"shell","function":{"name":"look","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":"done"}]`},
		"a custom call without its input":          {chat, `"messages":[{"role":"assistant","tool_calls":[{"id":"call_1","type":"custom","custom":{"name":"dial"}}]},{"role":"tool","tool_call_id":"call_1","content":"done"}]`},
		"a call of two kinds":                      {chat, `"messages":[{"role":"assistant","tool_calls":[{"id":"call_1","type":"custom","function":{"name":"dial","arguments":"{}"},"custom":{"name":"dial","input":"555"}}]},{"role":"tool","tool_call_id":"call_1","content":"done"}]`},
		"a citation that ends before it starts":    {chat, `"messages":[{"role":"assistant","content":"answer","annotations":[{"type":"url_citation","url_citation":{"start_index":5,"end_index":2,"title":"source","url":"https://example.com"}}]},{"role":"user","content":"continue"}]`},
		"a tool choice without tools on Chat":      {chat, message + `"tool_choice":{"type":"function","function":{"name":"look"}}`},
		"a required tool without tools on Chat":    {chat, message + `"tool_choice":"required"`},
		"odd stop sequences":                       {chat, message + `"stop":["","END","END","a\u0000","5","6"]`},
		"a predicted image":                        {chat, message + `"prediction":{"type":"content","content":[{"type":"image_url","text":"answer"}]}`},
		"a schema with an odd name":                {chat, message + `"response_format":{"type":"json_schema","json_schema":{"name":"bad name","schema":{"type":"object"}}}`},
		"a schema without a name":                  {chat, message + `"response_format":{"type":"json_schema","json_schema":{"schema":{"type":"object"}}}`},
		"stream options without a stream on Chat":  {chat, message + `"stream_options":{"include_usage":false}`},
		"stream options without a stream":          {responses, input + `"stream_options":{"include_obfuscation":true}`},
		"parts of the other side":                  {responses, `"input":[{"type":"message","role":"assistant","content":[{"type":"input_text","text":"answer"}]},{"role":"user","content":[{"type":"output_text","text":"hi"},{"type":"refusal","refusal":"no"}]}]`},
		"odd phases":                               {responses, `"input":[{"type":"message","role":"assistant","phase":"draft","content":[{"type":"output_text","text":"answer"}]},{"role":"user","phase":"final_answer","content":"hi"}]`},
		"an odd citation and an odd byte":          {responses, `"input":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"answer","annotations":[{"type":"url_citation","start_index":6,"end_index":0,"title":"source","url":"https://example.com"}],"logprobs":[{"token":"a","logprob":-0.1,"bytes":[256],"top_logprobs":[]}]}]},{"role":"user","content":"continue"}]`},
		"outputs without their calls":              {responses, `"input":[` + output + `,` + callItem + `,` + callItem + `,` + output + `,` + output + `]`},
		"a call without its output":                {responses, `"input":[` + callItem + `]`},
		"a long call ID on Responses":              {responses, `"input":[{"type":"function_call","call_id":"` + long + `","name":"look","arguments":"{}"},{"type":"function_call_output","call_id":"` + long + `","output":"done"}]`},
		"a named output":                           {responses, `"input":[{"type":"custom_tool_call","call_id":"call_1","name":"note","input":"x"},{"type":"custom_tool_call_output","call_id":"call_1","name":"note","output":"x"}]`},
		"a format without its schema":              {responses, input + `"text":{"format":{"type":"json_schema","name":"answer"}}`},
		"a cap without tools":                      {responses, input + `"max_tool_calls":2`},
		"a cap beside functions":                   {responses, input + look + `"max_tool_calls":1`},
		"a high cap":                               {responses, input + `"tools":[{"type":"web_search_preview"}],"max_tool_calls":129`},
		"a required tool without tools":            {responses, input + `"tool_choice":"required"`},
		"a shell's skill without a path":           {responses, input + `"tools":[{"type":"shell","environment":{"type":"local","skills":[{"name":"lint","description":"Lint"}]}}]`},
		"a choice of a tool that is not there":     {responses, input + `"tools":[{"type":"apply_patch"}],"tool_choice":{"type":"shell"}`},
		"a choice of a function that is not there": {responses, input + look + `"tool_choice":{"type":"function","name":"other"}`},
		"a choice of code interpreter alone":       {responses, input + look + `"tool_choice":{"type":"code_interpreter"}`},
		"a choice of web search alone":             {responses, input + look + `"tool_choice":{"type":"web_search_preview"}`},
		"a choice of another version":              {responses, input + `"tools":[{"type":"web_search_preview_2025_03_11"}],"tool_choice":{"type":"web_search_preview"}`},
		"a shell choice with a name":               {responses, input + `"tools":[{"type":"shell"}],"tool_choice":{"type":"shell","name":"shell"}`},
		"allowed tools without a mode":             {responses, input + look + `"tool_choice":{"type":"allowed_tools","tools":[{"type":"function","name":"look"}]}`},
		"allowed tools that are not there":         {responses, input + `"tools":[{"type":"shell"}],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"apply_patch"},{"type":"web_fetch_20250910"}]}`},
		"a shell call without its output":          {responses, `"input":[{"type":"shell_call","call_id":"call_1","action":{"commands":["ls"]},"environment":{"type":"container_reference"}},{"role":"user","content":"hi"}]`},
		"a shell's output as text":                 {responses, `"input":[{"type":"shell_call_output","call_id":"call_1","output":"a.txt"}]`},
		"patch calls without their fields":         {responses, `"input":[{"type":"apply_patch_call","call_id":"call_1","status":"completed"},{"type":"apply_patch_call","call_id":"call_1","status":"completed","operation":{"type":"delete_file"}},{"type":"apply_patch_call_output","call_id":"call_1","status":"completed"}]`},
		"a deferred tool that nothing finds":       {responses, input + `"tools":[{"type":"namespace","name":"crm","description":"CRM","tools":[{"type":"function","name":"find","defer_loading":true}]}]`},
		"odd and repeated names":                   {responses, input + `"tools":[{"type":"namespace","name":"crm","description":"CRM","tools":[{"type":"function","name":"find it"},{"type":"custom","name":"find it"}]},{"type":"namespace","name":"crm","description":"CRM","tools":[{"type":"function","name":"get"}]},{"type":"function","name":"look"},{"type":"custom","name":"look"}]`},
		"a choice of a namespace's tool":           {responses, input + `"tools":[{"type":"namespace","name":"crm","description":"CRM","tools":[{"type":"function","name":"find"}]}],"tool_choice":{"type":"function","name":"find"}`},
		"a hosted tool twice, once by its version": {responses, input + `"tools":[{"type":"web_search"},{"type":"web_search_2025_08_26"}]`},
		"computer calls that lack parts":           {responses, `"input":[{"type":"computer_call","actions":[{"x":1}],"pending_safety_checks":[{}]},{"type":"computer_call","call_id":"` + long + `","action":"click"},{"type":"computer_call_output","call_id":"call_1","output":` + screenshot + `,"acknowledged_safety_checks":[{"code":"malicious_instructions"}]},{"type":"computer_call_output","call_id":"call_1","output":` + screenshot + `}]`},
		"a function's output for a computer call":  {responses, `"input":[{"type":"computer_call","call_id":"call_1","actions":[]},{"type":"function_call_output","call_id":"call_1","output":"x"}]`},
		"a choice of a computer tool with a name":  {responses, input + look + `"tool_choice":{"type":"computer","name":"computer"}`},
		"another compaction":                       {responses, input + `"context_management":[{"type":"clear"},{"type":"compaction","compact_threshold":-1}]`},
		"a compaction threshold as text":           {responses, input + `"context_management":[{"type":"compaction","compact_threshold":"1000"}]`},
		"no compactions":                           {responses, input + `"context_management":[]`},
		"odd containers for code":                  {responses, input + `"tools":[{"type":"code_interpreter"},{"type":"code_interpreter","container":{}},{"type":"code_interpreter","container":" "},{"type":"code_interpreter","container":{"type":"auto","network_policy":{"type":"open"}},"allowed_callers":["code_execution"]}]`},
		"odd containers for a shell":               {responses, input + `"tools":[{"type":"shell","environment":{"type":"container_auto","network_policy":{"type":"disabled","allowed_domains":["example.com"]},"skills":[{"type":"skill_reference"},{"type":"inline","name":"greet","description":"Greets","source":{"type":"base64","media_type":"application/zip"}}]},"allowed_callers":[]}]`},
		"a container without its ID":               {responses, input + `"tools":[{"type":"shell","environment":{"type":"container_reference"}}],"max_tool_calls":1`},
		"file IDs as text":                         {responses, input + `"tools":[{"type":"code_interpreter","container":{"type":"auto","file_ids":"file-1"}}]`},
		"domains as text":                          {responses, input + `"tools":[{"type":"code_interpreter","container":{"type":"auto","network_policy":{"type":"allowlist","allowed_domains":"example.com"}}}]`},
		"odd citations of files":                   {responses, `"input":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"answer","annotations":[{"type":"file_citation","filename":"zorbia.txt","index":-1},{"type":"container_file_citation","file_id":"cfile_1","filename":"chart.png","start_index":5,"end_index":4}]}]},{"role":"user","content":"continue"}]`},
		"two file searches":                        {responses, input + `"tools":[{"type":"file_search","vector_store_ids":["vs_1"]},{"type":"file_search","vector_store_ids":["vs_2"]}]`},
		"a choice of file search without the tool": {responses, input + look + `"tool_choice":{"type":"file_search"}`},
		"two image tools":                          {responses, input + `"tools":[{"type":"image_generation"},{"type":"image_generation","quality":"low"}]`},
		"another image compression":                {responses, input + `"image":{"context_compression":"lossy"}`},
		"odd searches in the conversation":         {responses, `"input":[{"type":"web_search_call","id":"ws_a1","status":"completed","action":{"query":"q"}},{"type":"web_search_call","id":"ws_a2","status":"completed","action":{"type":"explore","query":"q","url":"https://example.com"}},{"role":"user","content":"hi"}]`},
		"a search action as text":                  {responses, `"input":[{"type":"web_search_call","id":"ws_a1","status":"completed","action":"search"},{"role":"user","content":"hi"}]`},
		"a search result of an odd width":          {responses, `"input":[{"type":"web_search_call","id":"ws_a1","status":"completed","results":[{"type":"image_result","image_width":"wide"}]},{"role":"user","content":"hi"}]`},
		"an image call without its ID":             {responses, `"input":[{"type":"image_generation_call"},{"role":"user","content":"hi"}]`},
		"odd grammars":                             {responses, input + `"tools":[{"type":"custom","name":"a","format":{"type":"grammar","definition":"start: WORD"}},{"type":"custom","name":"b","format":{"type":"grammar","definition":"start: WORD","syntax":"peg"}},{"type":"custom","name":"c","format":{"type":"json"}}]`},
		"searches on an unknown side and twice":    {responses, input + `"tools":[{"type":"tool_search","execution":"browser"},{"type":"tool_search","execution":"client","description":"Finds tools.","parameters":{"type":"object"}}]`},
		"tool searches that do not match": {responses, `"input":[{"type":"tool_search_call","execution":"client","arguments":{}},{"type":"tool_search_call","call_id":"call_1","execution":"server","arguments":{}},{"type":"tool_search_call","call_id":"call_2","execution":"client","arguments":"crm"},` +
			`{"type":"function_call_output","call_id":"call_2","output":"x"},{"type":"tool_search_output","call_id":"call_3","execution":"client","tools":[]},{"type":"tool_search_output","call_id":"call_3","execution":"client","tools":[]}]`},
		"found tools with odd schemas":    {responses, `"input":[{"type":"tool_search_output","call_id":"call_1","execution":"client","tools":[{"type":"function","name":"find","parameters":[]},{"type":"function","name":"get","output_schema":"text"}]}]`},
		"odd cache settings":              {responses, input + `"prompt_cache_key":"tenant\nother","prompt_cache_retention":"30m"`},
		"an empty cache key":              {chat, message + `"prompt_cache_key":"","prompt_cache_retention":"in-memory"`},
		"an odd search size":              {responses, input + `"tools":[{"type":"web_search","search_context_size":"future"}]`},
		"an unknown access program":       {responses, input + `"access_programs":{"cyber":"daybreak_green"}`},
		"odd settings of an image search": {responses, input + `"tools":[{"type":"web_search","search_content_types":["video"],"image_settings":{"max_results":0}}]`},
		"odd domains and an odd country":  {responses, input + `"tools":[{"type":"web_search","filters":{"allowed_domains":["https://example.com/path","127.0.0.1"],"blocked_domains":["HTTPS://example.com/path"]},"user_location":{"type":"approximate","country":"USA"}}]`},
	} {
		t.Run(name, func(t *testing.T) {
			sent := sentTo(t, "provider:openai gpt-5.5", test.path, test.fields)
			if missing := lost("", parsedJSON(t, `{`+test.fields+`}`), sent); len(missing) > 0 {
				t.Errorf("OpenAI gets %v\nwhich lacks %v", sent, missing)
			}
		})
	}
	for name, test := range map[string]struct{ path, fields, sent string }{
		"many searches":                       {responses, input + `"tools":[{"type":"web_search_20250305","name":"web_search","max_uses":129}]`, `"tools":[{"type":"web_search_20250305","name":"web_search","max_uses":129}]`},
		"a negative page limit":               {responses, input + `"tools":[{"type":"web_fetch_20250910","name":"web_fetch","max_content_tokens":-1}]`, `"tools":[{"type":"web_fetch_20250910","name":"web_fetch","max_content_tokens":-1}]`},
		"odd domains":                         {responses, input + `"tools":[{"type":"web_search_20250305","name":"web_search","filters":{"allowed_domains":["example.com/blog"],"blocked_domains":["intranet.0x7f"]}}]`, `"tools":[{"type":"web_search_20250305","name":"web_search","allowed_domains":["example.com/blog"],"blocked_domains":["intranet.0x7f"]}]`},
		"a choice of a tool that isn't there": {responses, input + look + `"tool_choice":{"type":"function","name":"other"}`, `"tools":[{"name":"look"}],"tool_choice":{"type":"tool","name":"other"}`},
		"a deferred tool that nothing finds":  {responses, input + `"tools":[{"type":"function","name":"look","defer_loading":true}]`, `"tools":[{"name":"look","defer_loading":true}]`},
		"settings before their version":       {responses, input + `"tools":[{"type":"web_fetch_20260209","use_cache":false,"response_inclusion":"some"}]`, `"tools":[{"type":"web_fetch_20260209","name":"web_fetch","use_cache":false,"response_inclusion":"some"}]`},
		"an unknown caller":                   {responses, input + `"tools":[{"type":"web_fetch_20260318","allowed_callers":["code_execution_20250825"]}]`, `"tools":[{"type":"web_fetch_20260318","name":"web_fetch","allowed_callers":["code_execution_20250825"]}]`},
		"a budget as high as the limit":       {chat, message + `"max_completion_tokens":1024,"reasoning":{"max_tokens":2048}`, `"max_tokens":1024,"thinking":{"type":"enabled","budget_tokens":2048}`},
		"no answer and no cache mark":         {chat, message + `"max_completion_tokens":0`, `"max_tokens":0`},
		"the model's own turn at the end":     {chat, `"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"answer:"}]`, `"messages":[{"role":"user"},{"role":"assistant","content":[{"type":"text","text":"answer:"}]}]`},
	} {
		t.Run("Claude/"+name, func(t *testing.T) {
			sent := sentTo(t, "deployment:anthropic-claude-sonnet-4-6", test.path, test.fields)
			if missing := lost("", parsedJSON(t, `{`+test.sent+`}`), sent); len(missing) > 0 {
				t.Errorf("Claude gets %v\nwhich lacks %v", sent, missing)
			}
		})
	}
}

// sentTo is what a model's provider gets for a request with the given fields, which a customer's own account
// serves on OpenAI, because ours keep nothing there.
func sentTo(t *testing.T, model, path, fields string) any {
	t.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: path, Body: []byte(`{"model":"` + model + `",` + fields + `}`)})
	if err != nil {
		t.Fatal(err)
	}
	state := testPair(resolution)
	if resolution.Provider == schemas.OpenAI {
		_, state.PreparedCredential = customerOpenAICredential(t)
	}
	body, _, _ := stateBody(t, state)
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return parsedJSON(t, string(encoded))
}
