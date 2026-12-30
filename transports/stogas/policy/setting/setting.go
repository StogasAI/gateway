// Package setting reads the settings of a policy and names each mistake by its place, so that whoever wrote the policy
// finds the setting and reads what to write there.
package setting

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// ErrInvalid matches every Issue.
var ErrInvalid = errors.New("the policy is invalid")

// Issue is a mistake in a policy. Path leads to the setting, as in rules.strict.when and access.networks.allow.0, and
// is empty for a mistake that no single setting makes.
type Issue struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (i *Issue) Error() string {
	if i.Path == "" {
		return i.Message
	}
	return i.Path + ": " + i.Message
}

func (*Issue) Is(target error) bool { return target == ErrInvalid }

// At returns the issue of the setting at path.
func At(path, format string, arguments ...any) error {
	return &Issue{Path: path, Message: fmt.Sprintf(format, arguments...)}
}

// Within gives an issue of a part of a policy its place in the whole, which is where the part stands.
func Within(place string, err error) error {
	issue, ok := errors.AsType[*Issue](err)
	if !ok {
		return err
	}
	path := issue.Path
	if place != "" && path != "" {
		path = "." + path
	}
	return &Issue{Path: place + path, Message: issue.Message}
}

// Decode reads a JSON object into target, whose JSON names are the only settings that it takes.
func Decode(raw []byte, target any) error {
	err := jsonv2.Unmarshal(raw, target, jsonv2.RejectUnknownMembers(true))
	failure, ok := errors.AsType[*jsonv2.SemanticError](err)
	if !ok {
		return err
	}
	place := Path(failure.JSONPointer)
	if errors.Is(failure.Err, jsonv2.ErrUnknownName) {
		return Unknown(place, Names(failure.GoType))
	}
	if issue, ok := errors.AsType[*Issue](failure.Err); ok {
		return Within(place, issue)
	}
	return At(place, "Use %s", expected(failure.GoType))
}

// Unknown refuses a setting that is none of the known ones of its object.
func Unknown(path string, known []string) error {
	return At(path, "There is no such setting. Use %s", Values(known))
}

// AddOne refuses an object without any of its settings, which nothing else would show.
func AddOne(settings []string) error { return At("", "Add at least one of %s", Values(settings)) }

// Path writes a JSON Pointer as an issue does.
func Path(pointer jsontext.Pointer) string {
	return strings.Join(slices.Collect(pointer.Tokens()), ".")
}

// Names lists the JSON names that a type of settings takes.
func Names(settings reflect.Type) (names []string) {
	for _, field := range reflect.VisibleFields(settings) {
		if name, _, _ := strings.Cut(field.Tag.Get("json"), ","); name != "" && name != "-" {
			names = append(names, name)
		}
	}
	return names
}

func expected(target reflect.Type) string {
	switch target.Kind() {
	case reflect.Bool:
		return "true | false"
	case reflect.Int:
		return "a whole number"
	case reflect.Float64:
		return "a number"
	case reflect.String:
		return "a string"
	case reflect.Slice:
		return "a list"
	}
	return "an object"
}

// Values lists what a setting takes as someone writes it, as in "asc" | "desc". In a sentence without quotes, "asc or
// desc" does not read as the only values that work.
func Values[Value ~string](values []Value) string {
	quoted := make([]string, len(values))
	for index, value := range values {
		quoted[index] = `"` + string(value) + `"`
	}
	return strings.Join(quoted, " | ")
}

// Choice refuses a value that is none of those that the setting at path takes. An empty value is no setting.
func Choice(path, value string, values ...string) error {
	if value == "" || slices.Contains(values, value) {
		return nil
	}
	return At(path, "Use %s", Values(values))
}

// Range refuses a number outside of those that the setting at path takes.
func Range(path string, value *int, least, most int) error {
	if value == nil || *value >= least && *value <= most {
		return nil
	}
	return At(path, "Use a whole number from %s to %s", Number(least), Number(most))
}

// Bytes refuses a text that is longer than the setting at path takes.
func Bytes(path, text string, most int) error {
	if len(text) <= most {
		return nil
	}
	return At(path, "Use at most %s bytes", Number(most))
}

// Entry says what to write instead of a text that a list does not take, and nothing about one that it takes.
type Entry func(text string) (instead string)

// AnyText is the entry of a list that takes every text.
func AnyText(string) string { return "" }

// Matching is an entry that valid accepts.
func Matching(valid func(string) bool, instead string) Entry {
	return func(text string) string {
		if valid(text) {
			return ""
		}
		return instead
	}
}

// OneOf is an entry with one of these values.
func OneOf(values ...string) Entry {
	return Matching(func(text string) bool { return slices.Contains(values, text) }, "Use "+Values(values))
}

// What a list says that holds nothing, and at an entry that it already holds.
const (
	Empty = "Add at least one entry"
	Once  = "List each entry once"
)

// Check refuses the first text of a list that the entry does not take or that stands there twice.
func (e Entry) Check(list []string) error {
	seen := make(map[string]struct{}, len(list))
	for index, text := range list {
		if instead := e(text); instead != "" {
			return At(strconv.Itoa(index), "%s", instead)
		}
		if _, twice := seen[text]; twice {
			return At(strconv.Itoa(index), Once)
		}
		seen[text] = struct{}{}
	}
	return nil
}

// CheckSome refuses also a list that is there and holds nothing.
func (e Entry) CheckSome(list []string) error {
	if list != nil && len(list) == 0 {
		return At("", Empty)
	}
	return e.Check(list)
}

// Number writes a number with a comma between its thousands.
func Number(number int) string {
	text := strconv.Itoa(number)
	for at := len(text) - 3; at > 0; at -= 3 {
		text = text[:at] + "," + text[at:]
	}
	return text
}
