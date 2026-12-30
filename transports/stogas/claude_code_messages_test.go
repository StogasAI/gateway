package stogas

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files that tests compare against")

// claudeCodeRequest is a request that Claude Code 2.1.330, or 2.1.358 for per-turn-effort and auto-mode,
// sent to a local endpoint in a conversation that ran to its end. auto-mode comes from a session in a
// terminal, where it is the default, and the others from runs with --print. Claude Code's own texts,
// the machine's paths and the account are replaced.
type claudeCodeRequest struct {
	Name          string          `json:"name"`
	AnthropicBeta string          `json:"anthropic_beta"`
	Body          json.RawMessage `json:"body"`
}

// claudeCodeDeployments are the test catalog's deployments of each recorded model, on each Claude
// hosting that the catalog holds the model on.
var claudeCodeDeployments = map[string][]string{
	"claude-opus-4-5":   {"anthropic-claude-opus-4-5", "aws-claude-opus-4-5-anthropic-hosted"},
	"claude-haiku-4-5":  {"anthropic-claude-haiku-4-5", "google-cloud-claude-haiku-4-5-anthropic-hosted"},
	"claude-opus-4-6":   {"anthropic-claude-opus-4-6"},
	"claude-sonnet-4-6": {"anthropic-claude-sonnet-4-6"},
	"claude-opus-5-5":   {"anthropic-claude-opus-5-5", "azure-claude-opus-5-5-v2", "azure-claude-opus-5-5-v1-anthropic-hosted"},
}

// Each request that Claude Code sends reaches every Claude hosting with its fields as sent, apart
// from the changes that testdata/claude-code/hostings.golden lists: what the deployment sets, what
// the hosting's API writes another way, and what the gateway leaves out. go test -update rewrites
// the file after a change that the review of its diff accepts.
func TestClaudeCodeRequestsReachEveryClaudeHosting(t *testing.T) {
	file, err := os.Open(filepath.Join("testdata", "claude-code", "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var report strings.Builder
	lines := bufio.NewScanner(file)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		var record claudeCodeRequest
		if err := json.Unmarshal(lines.Bytes(), &record); err != nil {
			t.Fatal(err)
		}
		var client map[string]any
		if err := json.Unmarshal(record.Body, &client); err != nil {
			t.Fatal(err)
		}
		deployments := claudeCodeDeployments[client["model"].(string)]
		if record.Name == "agent" {
			// The other hostings of AWS and Google Cloud, which the test catalog holds Claude Fable
			// 5.1 on.
			deployments = append(slices.Clone(deployments), "aws-claude-fable-5-1", "aws-claude-fable-5-1-anthropic-hosted",
				"google-cloud-claude-fable-5-1", "google-cloud-claude-fable-5-1-anthropic-hosted")
		}
		delete(client, "model")
		for _, deploymentID := range deployments {
			fmt.Fprintf(&report, "== %s on %s\n", record.Name, deploymentID)
			hosting, notes := claudeCodeHostingBody(t, record, deploymentID)
			for _, note := range notes {
				report.WriteString(note + "\n")
			}
			var differences []string
			jsonDifferences("", client, hosting, &differences)
			for _, difference := range collapseDifferences(differences) {
				report.WriteString(difference + "\n")
			}
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "claude-code", "hostings.golden")
	if *updateGolden {
		if err := os.WriteFile(golden, []byte(report.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got := report.String(); got != string(want) {
		gotLines, wantLines := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for index := range max(len(gotLines), len(wantLines)) {
			var gotLine, wantLine string
			if index < len(gotLines) {
				gotLine = gotLines[index]
			}
			if index < len(wantLines) {
				wantLine = wantLines[index]
			}
			if gotLine != wantLine {
				t.Fatalf("hostings differ from %s at line %d:\n got %s\nwant %s", golden, index+1, gotLine, wantLine)
			}
		}
	}
}

// The checks read the Responses form of a Messages request. An error that names an image, a document or a
// tool names its place in the request that the client sent.
func TestMessagesErrorsNameTheClientsPlaces(t *testing.T) {
	catalogtest.UseFallback(t)
	const image = `{"type":"image","source":{"type":"url","url":"https://example.com/a.png"}}`
	for name, test := range map[string]struct{ fields, want string }{
		"an image after a thought": {`"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[{"type":"text","text":"Yes?"}]},` +
			`{"role":"user","content":[{"type":"text","text":"This:"},` + image + `]}]`, "messages.2.content.1 URLs are not supported"},
		"an image after a document with a context": {`"messages":[{"role":"user","content":[{"type":"document","context":"From 2024.","source":{"type":"text","media_type":"text/plain","data":"hi"}},` +
			image + `]}]`, "messages.0.content.1 URLs are not supported"},
		"an image in a tool's result": {`"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}},{"type":"text","text":"hi"}]},` +
			`{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"look","input":{}},{"type":"tool_use","id":"toolu_2","name":"look","input":{}}]},` +
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"nothing"},{"type":"tool_result","tool_use_id":"toolu_2","content":[{"type":"text","text":"a"},` + image + `]}]}],` +
			`"tools":[{"name":"look","input_schema":{"type":"object"}}]`, "messages.2.content.1.content.1 URLs are not supported"},
		"a server that no policy can name": {`"messages":[{"role":"user","content":"hi"}],"mcp_servers":[{"type":"url","url":"https://user@example.com/mcp","name":"docs"}],` +
			`"tools":[{"name":"look","input_schema":{"type":"object"}},{"type":"mcp_toolset","mcp_server_name":"docs"}]`,
			"mcp_servers.0.url: Input should be an https URL with a plain host and path"},
	} {
		deployment := "aws-claude-sonnet-4-6"
		if strings.HasPrefix(test.want, "tools") {
			deployment = "anthropic-claude-sonnet-4-6"
		}
		err := requestCheckError(t, "/v1/messages", `{"model":"deployment:`+deployment+`","max_tokens":1000,`+test.fields+`}`)
		if err == nil || !strings.HasPrefix(err.Error(), test.want) {
			t.Errorf("%s: %v, want %q", name, err, test.want)
		}
	}
}

// Claude Code's auto mode asks for a review of the reply's calls with a context that only it and Anthropic know. Every
// hosting gets it as Claude Code wrote it, with its numbers and the order of its names, and a redaction reads its texts.
func TestAReviewOfToolCallsReachesClaudeAsWritten(t *testing.T) {
	catalogtest.UseFallback(t)
	emails, err := redaction.CompilePolicy(redaction.Options{Patterns: []redaction.Pattern{redaction.PatternEmailAddress}})
	if err != nil {
		t.Fatal(err)
	}
	const review = `[{"type":"dangerous_tool_use","classifier_context":{"mode":"auto","allow":["ls *"],"about":"The repository of owner@corp.io","limits":{"z":9007199254740993,"a":1.0,"none":null}}}]`
	for _, deployment := range []string{"anthropic-claude-haiku-4-5", "azure-claude-haiku-5-5-v1-anthropic-hosted", "aws-claude-sonnet-4-6", "google-cloud-claude-haiku-4-5"} {
		for want, policy := range map[string]*redaction.Policy{review: nil, strings.Replace(review, "owner@corp.io", "<EMAIL_ADDRESS>", 1): emails} {
			body, _, _ := providerBodyOf(t, catalog.RequestInput{Method: "POST", Path: "/v1/messages", RedactionPolicy: policy,
				Body: []byte(`{"model":"deployment:` + deployment + `","max_tokens":512,"messages":[{"role":"user","content":"List the files."}],"tools":[{"type":"bash_20250124","name":"bash"}],"safeguards":` + review + `}`)})
			if got := string(body["safeguards"]); got != want {
				t.Errorf("%s got %s, want %s", deployment, got, want)
			}
		}
	}
}

// claudeCodeHostingBody runs a recorded request through the Messages route on the deployment and
// returns the body that the hosting gets, with a note of the anthropic-beta values that it gets.
func claudeCodeHostingBody(t *testing.T, record claudeCodeRequest, deploymentID string) (map[string]any, []string) {
	t.Helper()
	hosting, notes, _, _ := claudeMessagesProviderCall(t, record, deploymentID)
	return hosting, notes
}

// claudeMessagesProviderCall is claudeCodeHostingBody with the context of the provider call and the
// request's state, which check the reply.
func claudeMessagesProviderCall(t *testing.T, record claudeCodeRequest, deploymentID string) (map[string]any, []string, *schemas.BifrostContext, *State) {
	t.Helper()
	var notes []string
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(record.Body, &fields); err != nil {
		t.Fatal(err)
	}
	fields["model"] = json.RawMessage(strconv.Quote("deployment:" + deploymentID))
	body, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/messages", Body: body, AnthropicBeta: catalog.Betas([]string{record.AnthropicBeta})})
	if err != nil {
		t.Fatalf("%s on %s: %v", record.Name, deploymentID, err)
	}
	if resolution.Deployment.ID != deploymentID {
		t.Fatalf("%s resolved %s, want %s", record.Name, resolution.Deployment.ID, deploymentID)
	}
	state := NewState(resolution, "sk-test")
	// Every Claude hosting takes only the customer's own credential, which also receives the
	// client's metadata.user_id. Preparation reads only that the credential is the customer's.
	_, state.PreparedCredential = customerOpenAICredential(t)
	if err := ValidateRequest(state); err != nil {
		t.Fatalf("%s on %s: %v", record.Name, deploymentID, err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatalf("%s on %s: %v", record.Name, deploymentID, err)
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	SetState(ctx, state)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.RequestType)
	request, err := resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatalf("%s on %s: %v", record.Name, deploymentID, err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatalf("%s on %s: %v", record.Name, deploymentID, err)
	}
	if headers, ok := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string); ok {
		if carried := headers[anthropicprovider.AnthropicBetaHeader]; len(carried) > 0 {
			notes = append(notes, "anthropic-beta "+strings.Join(carried, ","))
		}
	}
	var hosting map[string]any
	decoder := json.NewDecoder(bytes.NewReader(preparedProviderBody(t, ctx)))
	decoder.UseNumber()
	if err := decoder.Decode(&hosting); err != nil {
		t.Fatal(err)
	}
	return hosting, notes, ctx, state
}

// jsonDifferences lists where got differs from want, each at its path: a key that got leaves out
// or adds, a list of another length and a value that changed.
func jsonDifferences(path string, want, got any, out *[]string) {
	at := func(key string) string {
		if path == "" {
			return key
		}
		return path + "." + key
	}
	switch want := want.(type) {
	case map[string]any:
		got, ok := got.(map[string]any)
		if !ok {
			break
		}
		keys := slices.Sorted(maps.Keys(want))
		for key := range got {
			if _, ok := want[key]; !ok {
				keys = append(keys, key)
			}
		}
		slices.Sort(keys)
		for _, key := range slices.Compact(keys) {
			wantValue, inWant := want[key]
			gotValue, inGot := got[key]
			switch {
			case !inGot:
				*out = append(*out, at(key)+": left out "+shortJSON(wantValue))
			case !inWant:
				*out = append(*out, at(key)+": added "+shortJSON(gotValue))
			default:
				jsonDifferences(at(key), wantValue, gotValue, out)
			}
		}
		return
	case []any:
		got, ok := got.([]any)
		if !ok || len(got) != len(want) {
			break
		}
		for index := range want {
			jsonDifferences(at(strconv.Itoa(index)), want[index], got[index], out)
		}
		return
	}
	if !reflect.DeepEqual(normalJSON(want), normalJSON(got)) {
		*out = append(*out, path+": "+shortJSON(want)+" became "+shortJSON(got))
	}
}

// normalJSON reads numbers as the same value whichever way they were decoded.
func normalJSON(value any) any {
	if number, ok := value.(json.Number); ok {
		if parsed, err := number.Float64(); err == nil {
			return parsed
		}
	}
	return value
}

// collapseDifferences writes a difference that recurs at several indexes of lists once, with * for
// each index and the count, so that a field that every tool gets takes one line.
func collapseDifferences(differences []string) []string {
	index := regexp.MustCompile(`\.\d+(\.|$)`)
	general := func(difference string) string {
		path, rest, _ := strings.Cut(difference, ": ")
		return index.ReplaceAllString(path, ".*$1") + ": " + rest
	}
	counts := map[string]int{}
	for _, difference := range differences {
		counts[general(difference)]++
	}
	var collapsed []string
	for _, difference := range differences {
		switch key := general(difference); counts[key] {
		case 0:
		case 1:
			collapsed = append(collapsed, difference)
		default:
			collapsed = append(collapsed, fmt.Sprintf("%s (%d times)", key, counts[key]))
			counts[key] = 0
		}
	}
	return collapsed
}

func shortJSON(value any) string {
	encoded, _ := json.Marshal(value)
	if len(encoded) > 160 {
		return string(encoded[:157]) + "..."
	}
	return string(encoded)
}
