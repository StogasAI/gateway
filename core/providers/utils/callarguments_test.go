package utils

import "testing"

func TestObjectArguments(t *testing.T) {
	for text, want := range map[string]string{
		``:                               `{}`,
		"  \n":                           `{}`,
		`null`:                           `{}`,
		`{}`:                             `{}`,
		` {"z": 1, "a": {"b": [1, 2]}} `: `{"z":1,"a":{"b":[1,2]}}`,
		`{"a":1,"a":2}`:                  `{"a":1,"a":2}`,
		`["Paris"]`:                      `{"INVALID_JSON":"[\"Paris\"]"}`,
		`"Paris"`:                        `{"INVALID_JSON":"\"Paris\""}`,
		`{"city":"Par`:                   `{"INVALID_JSON":"{\"city\":\"Par"}`,
		`{"a":1}{"b":2}`:                 `{"INVALID_JSON":"{\"a\":1}{\"b\":2}"}`,
		`city: Zürich`:                   `{"INVALID_JSON":"city: Zürich"}`,
	} {
		if got := string(ObjectArguments(text)); got != want {
			t.Errorf("ObjectArguments(%q) = %s, want %s", text, got, want)
		}
	}
}
