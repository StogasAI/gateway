package stogas

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// A conversation with async tools runs on every model that calls functions. One that takes async tools on OpenAI's
// interface, as the catalog says, gets the marks of the tools and of their earlier calls. Any other gets the request as
// a client without async tools writes it, with each output right where its interface wants it, and the record names the
// loss.
func TestAsyncToolsRunOnEveryModelThatCallsFunctions(t *testing.T) {
	catalogtest.UseFallback(t)
	_, files, err := catalog.Fallback()
	if err != nil {
		t.Fatal(err)
	}
	records, err := catalogtest.Records(files)
	if err != nil {
		t.Fatal(err)
	}
	const (
		mark = `,"async":true`
		// The second output comes after the model went on, and a schema's property of the name is no mark.
		conversation = `"input":[{"role":"user","content":"Run both reports."},` +
			`{"type":"function_call","call_id":"call_1","name":"run_report","arguments":"{}","async":true},` +
			`{"type":"custom_tool_call","call_id":"call_2","name":"run_script","input":"make","async":true},` +
			`{"type":"function_call_output","call_id":"call_1","output":"48213"},{"type":"custom_tool_call_output","call_id":"call_2","output":"The script runs."},` +
			`{"role":"user","content":"What came of it?"}],` +
			`"tools":[{"type":"function","name":"run_report","parameters":{"type":"object","properties":{"async":{"type":"boolean"}}},"async":true},{"type":"custom","name":"run_script","async":true},` +
			`{"type":"namespace","name":"crm","description":"Customers.","tools":[{"type":"function","name":"find","async":true}]}]`
	)
	marked, served := 0, 0
	for _, deployment := range slices.Sorted(maps.Keys(records["deployments"])) {
		model := `{"model":"deployment:` + deployment + `",`
		sent, lost, err := servedRequest(t, "/v1/responses", model+conversation+`}`)
		without, _, plain := servedRequest(t, "/v1/responses", model+strings.ReplaceAll(conversation, mark, "")+`}`)
		if (err == nil) != (plain == nil) {
			t.Fatalf("%s: %v with the marks, %v without them", deployment, err, plain)
		}
		if err != nil {
			continue // Batch deployments, and models that call no functions.
		}
		served++
		marks := false
		gjson.GetBytes(records["deployments"][deployment], "routes").ForEach(func(route, serves gjson.Result) bool {
			marks = serves.Get("capabilities.asyncTools").Bool() && gjson.GetBytes(records["routes"][route.Str], "interface").Str == "responses"
			return !marks
		})
		if marks {
			marked++
			if got := strings.Count(sent, `"async":true`); got != 5 || len(lost) > 0 {
				t.Errorf("%s gets %d marks without %v:\n%s", deployment, got, lost, sent)
			}
		} else if sent != without || !slices.Equal(lost, []string{"tools.async"}) {
			t.Errorf("%s gets\n%s\nwithout %v, not\n%s", deployment, sent, lost, without)
		}
	}
	if marked < 40 || served-marked < 200 {
		t.Errorf("%d of %d deployments take async tools", marked, served)
	}
}

// A tool that says that it is not async goes as any other, and one that a search loaded keeps its mark only for a model
// that takes it.
func TestAnAsyncMarkOutsideTheRequestsTools(t *testing.T) {
	catalogtest.UseFallback(t)
	const loaded = `"input":[{"role":"user","content":"Run the report."},{"type":"tool_search_call","call_id":"call_1","execution":"client","arguments":{"query":"report"}},` +
		`{"type":"tool_search_output","call_id":"call_1","execution":"client","tools":[{"type":"function","name":"run_report","parameters":{"type":"object"},"defer_loading":true,"async":true}]}],` +
		`"tools":[{"type":"tool_search","execution":"client","description":"Finds tools.","parameters":{"type":"object"}}]`
	for deployment, want := range map[string]struct {
		marks bool
		lost  []string
	}{
		"openai-gpt-6-luna": {marks: true}, "openai-gpt-5.6-luna": {}, "anthropic-claude-haiku-5-5": {},
		"google-ai-studio-gemini-3.8-flash": {lost: []string{"tools.tool_search"}},
	} {
		sent, lost, err := servedRequest(t, "/v1/responses", `{"model":"deployment:`+deployment+`",`+loaded+`}`)
		if err != nil || !slices.Equal(lost, want.lost) || strings.Contains(sent, `"async"`) != want.marks || !strings.Contains(sent, "run_report") {
			t.Errorf("%s without %v: %v, gets %s", deployment, lost, err, sent)
		}
		sent, lost, err = servedRequest(t, "/v1/responses", `{"model":"deployment:`+deployment+`","input":"hi","tools":[{"type":"function","name":"run_report","async":false}]}`)
		if err != nil || len(lost) > 0 || !strings.Contains(sent, "run_report") {
			t.Errorf("%s without %v: %v, gets %s", deployment, lost, err, sent)
		}
	}
}
