package exporter

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The bodies of a trace follow the JSON schemas that each version of the conventions publishes for them, whatever a
// recorded request and its reply hold. The schemas are those of model/gen-ai in open-telemetry/semantic-conventions-genai
// v0.1.0 and of docs/gen-ai in open-telemetry/semantic-conventions v1.41.0.
func TestTracesFollowTheSchemasOfTheirConventions(t *testing.T) {
	for version, v := range map[string]conventions{"0.1": conventions01, "1.41": conventions141} {
		t.Run(version, func(t *testing.T) {
			schemas, checked := map[string]*jsonschema.Schema{}, map[string]int{}
			for attribute, file := range map[string]string{
				"gen_ai.input.messages": "input-messages", "gen_ai.output.messages": "output-messages",
				"gen_ai.system_instructions": "system-instructions", "gen_ai.tool.definitions": "tool-definitions",
			} {
				schema, err := jsonschema.NewCompiler().Compile(filepath.Join("testdata", "genai-"+version, file+".json"))
				if err != nil {
					t.Fatal(err)
				}
				schemas[attribute] = schema
			}
			recordedReplies(t, func(name, requestInterface string, exchange recordedReply, response []byte) {
				event, bodies := traceEvent(), &traceBodies{response: response}
				event.Interface = requestInterface
				// The capture keeps a Messages request in the form of Responses, which a recorded one does not have.
				if requestInterface != "messages" {
					body, err := rawjson.Object(exchange.Request.Body)
					if err == nil {
						body, err = inputfiles.Describe(body, requestInterface == "responses")
					}
					if err == nil {
						bodies.request, err = json.Marshal(body)
					}
					if err != nil {
						t.Fatalf("%s: %v", name, err)
					}
				}
				trace := encodeTrace(t, v, event, `{}`, Trace{}, bodies)
				for attribute, schema := range schemas {
					value := messages(t, trace, attribute)
					// Some requests name a value twice in the schema of their own tool, which makes that schema invalid.
					if value == nil || attribute == "gen_ai.tool.definitions" && strings.Contains(name, "repeated value") {
						continue
					}
					checked[attribute]++
					if err := schema.Validate(value); err != nil {
						t.Errorf("%s: %s: %v", name, attribute, err)
					}
				}
			})
			for attribute := range schemas {
				if checked[attribute] == 0 {
					t.Errorf("no recorded exchange has %s", attribute)
				}
			}
		})
	}
}
