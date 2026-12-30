package schemas

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// An item of a type that core has no fields for comes back out as it came in, from a client and from a provider.
func TestAnItemOfAnUnknownTypeKeepsItsBytes(t *testing.T) {
	written := `{"type":"scan_call","id":"scan_1","status":"completed","call_id":"call_1","arguments":{"b":1,"a":2},"results":[{"page":1}],"tools":["x"]}`
	var item ResponsesMessage
	require.NoError(t, Unmarshal([]byte(written), &item))
	require.Equal(t, "scan_1", *item.ID)
	require.Equal(t, "call_1", *item.CallID)
	encoded, err := MarshalSorted(DeepCopyResponsesMessage(item))
	require.NoError(t, err)
	require.Equal(t, written, string(encoded))

	var event BifrostResponsesStreamResponse
	require.NoError(t, Unmarshal([]byte(`{"type":"response.output_item.done","sequence_number":3,"output_index":0,"item":`+written+`}`), &event))
	encoded, err = MarshalSorted(event.Item)
	require.NoError(t, err)
	require.Equal(t, written, string(encoded))
}

// A tool keeps what core has no field for: all of a tool of an unknown type, and the members of a known tool that hold
// something unknown, whatever their names.
func TestAToolKeepsWhatCoreHasNoFieldFor(t *testing.T) {
	for _, test := range []struct{ name, tool, want string }{
		{"an unknown type", `{"type":"as_written","name":"scan","as_written":{"type":"computer_20990101","name":"scan","z":1,"a":{"b":null}}}`,
			`{"type":"computer_20990101","name":"scan","z":1,"a":{"b":null}}`},
		{"an unknown field", `{"type":"function","name":"read","as_written":{"x.y":1,"*":[2],"when":"always"}}`,
			`{"type":"function","name":"read","x.y":1,"*":[2],"when":"always"}`},
		{"a known field with an unknown value", `{"type":"shell","as_written":{"environment":{"type":"satellite","orbit":3}}}`,
			`{"type":"shell","environment":{"type":"satellite","orbit":3}}`},
		{"a namespace", `{"type":"namespace","name":"crm","description":"d","tools":[{"type":"as_written","as_written":{"type":"scan"}},{"type":"function","name":"read","as_written":{"when":1}}]}`,
			`{"type":"namespace","name":"crm","description":"d","tools":[{"type":"scan"},{"type":"function","name":"read","when":1}]}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var tool ResponsesTool
			require.NoError(t, Unmarshal([]byte(test.tool), &tool))
			encoded, err := MarshalSorted(tool)
			require.NoError(t, err)
			require.JSONEq(t, test.want, string(encoded))
		})
	}
}
