package policy

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

var updateMistakes = flag.Bool("update", false, "rewrite the answers of testdata/mistakes.json")

// testdata/mistakes.json shows by example what the policy language refuses, as testdata/language.json shows what it
// takes: a policy with one mistake each, the setting that the compiler names and what it says to write there. Whatever
// else checks a policy, such as an editor, gives the same answers to the mistakes that it finds.
func TestMistakesNameTheirSettingAndWhatToWrite(t *testing.T) {
	const file = "testdata/mistakes.json"
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var mistakes []struct {
		Policy json.RawMessage `json:"policy"`
		setting.Issue
	}
	if err := json.Unmarshal(raw, &mistakes); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, mistake := range mistakes {
		_, err := CompileSource(mistake.Policy)
		issue, found := errors.AsType[*setting.Issue](err)
		if !found {
			t.Errorf("%.200s: %v, want %+v", mistake.Policy, err, mistake.Issue)
			continue
		}
		if !*updateMistakes && *issue != mistake.Issue {
			t.Errorf("%.200s:\ngot  %+v\nwant %+v", mistake.Policy, *issue, mistake.Issue)
		}
		mistake.Issue = *issue
		line, err := jsonv2.Marshal(mistake, jsontext.PreserveRawStrings(true))
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(line))
	}
	if *updateMistakes && !t.Failed() {
		if err := os.WriteFile(file, []byte("[\n\t"+strings.Join(lines, ",\n\t")+"\n]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
