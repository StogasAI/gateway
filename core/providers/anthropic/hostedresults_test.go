package anthropic

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// TestResultsOfHostedToolsInClaudesForm converts what the searches and the code of another provider's model return, whole
// and in the events that OpenAI's Responses API sends. Each block has every field that Anthropic's API always states.
func TestResultsOfHostedToolsInClaudesForm(t *testing.T) {
	t.Parallel()
	const answer = `{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Sunny","annotations":[]}]}`
	const text = `{"type":"text","text":"Sunny"}`
	const search, run = `{"id":"ws_1a","type":"web_search_call",`, `{"id":"ci_1","type":"code_interpreter_call","container_id":"cntr_1","code":"print(6*7)",`
	searched := func(input, content string) string {
		return `{"type":"server_tool_use","id":"ws_1a","name":"web_search","input":` + input + `},{"type":"web_search_tool_result","tool_use_id":"ws_1a","content":` + content + `},` + text
	}
	page := func(url, title string) string {
		return `{"type":"web_search_result","url":"` + url + `","title":"` + title + `","encrypted_content":""}`
	}
	ran := func(stdout, stderr, code string) string {
		return `{"type":"server_tool_use","id":"ci_1","name":"code_execution","input":{"code":"print(6*7)"}},{"type":"code_execution_tool_result","tool_use_id":"ci_1","content":` +
			`{"type":"code_execution_result","stdout":"` + stdout + `","stderr":"` + stderr + `","return_code":` + code + `,"content":[]}},` + text
	}
	const late = `{"type":"server_tool_use","id":"ws_1a","name":"web_search","input":`
	for name, test := range map[string]struct {
		// item is the call as it ends in the stream, and finished as the finished reply holds it, where it differs.
		item, finished string
		// want is the content of the whole reply, and streamed that of the stream, where a result follows later.
		want, streamed string
	}{
		"a search": {
			item: search + `"status":"completed","action":{"type":"search","query":"weather Paris","queries":["weather Paris","rain"],"sources":[` +
				`{"type":"url","url":"https://a.example/"},{"type":"api","name":"oai-weather"},{"type":"url","url":"https://b.example/","title":"B"}]}}`,
			want: searched(`{"query":"weather Paris"}`, `[`+page("https://a.example/", "https://a.example/")+`,`+page("https://b.example/", "B")+`]`),
		},
		"a search with queries alone": {
			item: search + `"status":"completed","action":{"type":"search","queries":["weather Paris","rain"],"sources":[]}}`,
			want: searched(`{"query":"weather Paris"}`, `[]`),
		},
		"a page that the model opens": {
			item: search + `"status":"completed","action":{"type":"open_page","url":"https://a.example/"}}`,
			want: searched(`{"query":"https://a.example/"}`, `[`+page("https://a.example/", "https://a.example/")+`]`),
		},
		"a text that the model looks for in a page": {
			item: search + `"status":"completed","action":{"type":"find_in_page","url":"https://a.example/","pattern":"rain"}}`,
			want: searched(`{"query":"https://a.example/"}`, `[`+page("https://a.example/", "https://a.example/")+`]`),
		},
		"a search that failed": {
			item: search + `"status":"failed","action":{"type":"search","query":"weather Paris"}}`,
			want: searched(`{"query":"weather Paris"}`, `{"type":"web_search_tool_result_error","error_code":"unavailable"}`),
		},
		// Gemini names the pages of a search at the end of a stream.
		"a search whose pages follow": {
			item:     search + `"status":"completed","action":{"type":"search","query":"weather Paris"}}`,
			finished: search + `"status":"completed","action":{"type":"search","query":"weather Paris","sources":[{"type":"url","url":"https://a.example/","title":"A"}]}}`,
			want:     searched(`{"query":"weather Paris"}`, `[`+page("https://a.example/", "A")+`]`),
			streamed: late + `{"query":"weather Paris"}},` + text + `,{"type":"web_search_tool_result","tool_use_id":"ws_1a","content":[` + page("https://a.example/", "A") + `]}`,
		},
		"a search whose pages nobody names": {
			item:     search + `"status":"completed","action":{"type":"search","query":"weather Paris"}}`,
			want:     searched(`{"query":"weather Paris"}`, `[]`),
			streamed: late + `{"query":"weather Paris"}},` + text + `,{"type":"web_search_tool_result","tool_use_id":"ws_1a","content":[]}`,
		},
		"a page without an address": {
			item:     search + `"status":"completed","action":{"type":"open_page","url":null}}`,
			want:     searched(`{}`, `[]`),
			streamed: late + `{}},` + text + `,{"type":"web_search_tool_result","tool_use_id":"ws_1a","content":[]}`,
		},
		"a run of code": {
			item: run + `"status":"completed","outputs":[{"type":"logs","logs":"42"},{"type":"image","url":"data:image/png;base64,AA=="},{"type":"logs","logs":"43"}]}`,
			want: ran(`42\n43`, ``, `0`),
		},
		"a run of code that writes nothing": {item: run + `"status":"completed","outputs":[]}`, want: ran(``, ``, `0`)},
		"a run of code without its outputs": {item: run + `"status":"completed","outputs":null}`, want: ran(``, ``, `0`)},
		"a run of code that failed":         {item: run + `"status":"failed","outputs":[{"type":"logs","logs":"NameError"}]}`, want: ran(``, `NameError`, `1`)},
		"a run of code that was cut off":    {item: run + `"status":"incomplete","outputs":[]}`, want: ran(``, ``, `1`)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if test.finished == "" {
				test.finished = test.item
			}
			if test.streamed == "" {
				test.streamed = test.want
			}
			started := `{"id":"ws_1a","type":"web_search_call","status":"in_progress"}`
			steps := []string{`{"type":"response.web_search_call.searching","output_index":0,"item_id":"ws_1a"}`, `{"type":"response.web_search_call.completed","output_index":0,"item_id":"ws_1a"}`}
			if test.item[:len(run)] == run {
				started = `{"id":"ci_1","type":"code_interpreter_call","status":"in_progress","container_id":"cntr_1","code":"","outputs":null}`
				steps = []string{
					`{"type":"response.code_interpreter_call_code.delta","output_index":0,"item_id":"ci_1","delta":"print("}`,
					`{"type":"response.code_interpreter_call_code.delta","output_index":0,"item_id":"ci_1","delta":"6*7)"}`,
					`{"type":"response.code_interpreter_call_code.done","output_index":0,"item_id":"ci_1","code":"print(6*7)"}`,
					`{"type":"response.code_interpreter_call.interpreting","output_index":0,"item_id":"ci_1"}`,
				}
			}
			events := append([]string{`{"type":"response.output_item.added","output_index":0,"item":` + started + `}`}, steps...)
			events = append(events,
				`{"type":"response.output_item.done","output_index":0,"item":`+test.item+`}`,
				`{"type":"response.output_item.added","output_index":1,"item":{"id":"msg_1","type":"message","role":"assistant","status":"in_progress","content":[]}}`,
				`{"type":"response.output_text.delta","output_index":1,"item_id":"msg_1","content_index":0,"delta":"Sunny"}`,
				`{"type":"response.output_item.done","output_index":1,"item":`+answer+`}`)
			whole, streamed := inClaudesForm(t, events, `[`+test.finished+`,`+answer+`]`)
			if want := normalJSON(t, `[`+test.want+`]`); whole != want {
				t.Errorf("the whole reply holds\n%s\nnot\n%s", whole, want)
			}
			if want := normalJSON(t, `[`+test.streamed+`]`); streamed != want {
				t.Errorf("the stream holds\n%s\nnot\n%s", streamed, want)
			}
		})
	}
}

// TestCitationsOfAnotherModelInClaudesForm converts the sources that a text of OpenAI's names. Claude cites pages, and a
// file that OpenAI's search found or its code wrote has no place in its form. No other provider quotes the page.
func TestCitationsOfAnotherModelInClaudesForm(t *testing.T) {
	t.Parallel()
	const page = `{"type":"url_citation","start_index":0,"end_index":5,"title":"A","url":"https://a.example/"}`
	const file = `{"type":"container_file_citation","container_id":"cntr_1","file_id":"cfile_1","filename":"a.txt","start_index":0,"end_index":5}`
	const found = `{"type":"file_citation","file_id":"file-1","filename":"b.pdf","index":5}`
	const cited = `{"type":"text","text":"Sunny","citations":[{"type":"web_search_result_location","cited_text":"","title":"A","url":"https://a.example/","encrypted_index":""}]}`
	for name, test := range map[string]struct {
		annotations []string
		want        string
	}{
		"a page":               {[]string{page}, cited},
		"a page and files":     {[]string{file, page, found}, cited},
		"a file that it wrote": {[]string{file}, `{"type":"text","text":"Sunny"}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			events := []string{
				`{"type":"response.output_item.added","output_index":0,"item":{"id":"msg_1","type":"message","role":"assistant","status":"in_progress","content":[]}}`,
				`{"type":"response.content_part.added","output_index":0,"item_id":"msg_1","content_index":0,"part":{"type":"output_text","text":"","annotations":[]}}`,
				`{"type":"response.output_text.delta","output_index":0,"item_id":"msg_1","content_index":0,"delta":"Sunny"}`,
			}
			list := ""
			for index, annotation := range test.annotations {
				if index > 0 {
					list += ","
				}
				list += annotation
				events = append(events, `{"type":"response.output_text.annotation.added","output_index":0,"item_id":"msg_1","content_index":0,"annotation_index":0,"annotation":`+annotation+`}`)
			}
			answer := `{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Sunny","annotations":[` + list + `]}]}`
			whole, streamed := inClaudesForm(t, append(events, `{"type":"response.output_item.done","output_index":0,"item":`+answer+`}`), `[`+answer+`]`)
			if want := normalJSON(t, `[`+test.want+`]`); whole != want || streamed != want {
				t.Errorf("the whole reply holds\n%s\nand the stream\n%s\nnot\n%s", whole, streamed, want)
			}
		})
	}
}

// TestALateResultFinishesItsSearch reads a conversation in which the pages of a search follow the text. Another
// provider's search becomes one item again, while Claude's result keeps the place that Claude gave it.
func TestALateResultFinishesItsSearch(t *testing.T) {
	t.Parallel()
	for id, want := range map[string][]string{
		"ws_1a":        {"completed with 1 page"},
		"srvtoolu_01J": {"in_progress with 0 pages", "completed with 1 page"},
	} {
		var request AnthropicMessageRequest
		if err := json.Unmarshal([]byte(`{"model":"claude-sonnet-4-6","max_tokens":10,"messages":[{"role":"user","content":"Weather?"},{"role":"assistant","content":[`+
			`{"type":"server_tool_use","id":"`+id+`","name":"web_search","input":{"query":"weather Paris"}},{"type":"text","text":"Sunny"},`+
			`{"type":"web_search_tool_result","tool_use_id":"`+id+`","content":[{"type":"web_search_result","url":"https://a.example/","title":"A","encrypted_content":""}]}]},`+
			`{"role":"user","content":"Thanks"}]}`), &request); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, item := range request.ToBifrostResponsesRequest(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)).Input {
			if *item.Type == schemas.ResponsesMessageTypeWebSearchCall {
				pages := len(item.Action.ResponsesWebSearchToolCallAction.Sources)
				got = append(got, fmt.Sprintf("%s with %d %s", *item.Status, pages, map[bool]string{true: "page", false: "pages"}[pages == 1]))
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: the searches are %v, not %v", id, got, want)
		}
	}
}

// TestHostedCallsThatStartTogetherOpenOneAfterAnother reads page fetches that Gemini starts before it ends the first.
// Each block of the stream closes before the next one opens, which inClaudesForm checks.
func TestHostedCallsThatStartTogetherOpenOneAfterAnother(t *testing.T) {
	t.Parallel()
	fetch := func(id, status, result string) string {
		return `{"id":"wf_` + id + `","type":"web_fetch_call","status":"` + status + `","action":{"type":"fetch","url":"https://` + id + `.example/"}` + result + `}`
	}
	const failed = `,"web_fetch_result_type":"web_fetch_tool_result_error","web_fetch_error_code":"URL_RETRIEVAL_STATUS_PAYWALL"`
	const answer = `{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Sunny","annotations":[]}]}`
	events := []string{
		`{"type":"response.output_item.added","output_index":0,"item":` + fetch("a", "in_progress", "") + `}`,
		`{"type":"response.output_item.added","output_index":1,"item":` + fetch("b", "in_progress", "") + `}`,
		`{"type":"response.output_item.added","output_index":2,"item":` + fetch("c", "in_progress", "") + `}`,
		`{"type":"response.output_item.done","output_index":0,"item":` + fetch("a", "failed", failed) + `}`,
		`{"type":"response.output_item.done","output_index":2,"item":` + fetch("c", "completed", "") + `}`,
		`{"type":"response.output_item.done","output_index":1,"item":` + fetch("b", "failed", failed) + `}`,
		`{"type":"response.output_item.added","output_index":3,"item":{"id":"msg_1","type":"message","role":"assistant","status":"in_progress","content":[]}}`,
		`{"type":"response.output_text.delta","output_index":3,"item_id":"msg_1","content_index":0,"delta":"Sunny"}`,
		`{"type":"response.output_item.done","output_index":3,"item":` + answer + `}`,
	}
	whole, streamed := inClaudesForm(t, events, `[`+fetch("a", "failed", failed)+`,`+fetch("b", "failed", failed)+`,`+fetch("c", "completed", "")+`,`+answer+`]`)
	call := func(id string) string {
		return `{"type":"server_tool_use","id":"wf_` + id + `","name":"web_fetch","input":{"url":"https://` + id + `.example/"}},`
	}
	unread := func(id string) string {
		return `{"type":"web_fetch_tool_result","tool_use_id":"wf_` + id + `","content":{"type":"web_fetch_tool_result_error","error_code":"url_not_accessible"}},`
	}
	const text = `{"type":"text","text":"Sunny"}]`
	if want := normalJSON(t, `[`+call("a")+unread("a")+call("b")+unread("b")+call("c")+text); whole != want {
		t.Errorf("the whole reply holds\n%s\nnot\n%s", whole, want)
	}
	if want := normalJSON(t, `[`+call("a")+call("b")+call("c")+unread("a")+unread("b")+text); streamed != want {
		t.Errorf("the stream holds\n%s\nnot\n%s", streamed, want)
	}
}
