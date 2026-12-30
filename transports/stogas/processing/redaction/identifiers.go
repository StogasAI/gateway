package redaction

import (
	"encoding/json"
	"maps"
	"slices"
)

// identifierFields name the customer's end user to the provider, or the cache that it looks the
// request's prefix up in.
var identifierFields = [...]string{"user", "safety_identifier", "prompt_cache_key"}

// RedactIdentifiers leaves out what identifies a user or labels a request at the provider where a
// redaction replaces or restores a value in it: identifierFields, and each of Google Cloud's labels.
// No model reads them, so they are no input text, and the redactions of the user's text read them.
// A placeholder would give all of a customer's users one identifier, and a hash of a value from a
// list, such as an email address, can be guessed. Every provider takes a request without them. A
// failure leaves raw intact.
func (r *Redactor) RedactIdentifiers(raw map[string]json.RawMessage) error {
	var matched []string
	for _, field := range identifierFields {
		var value string
		if json.Unmarshal(raw[field], &value) != nil {
			continue
		}
		found, err := r.identifies(field, value)
		if err != nil {
			return err
		}
		if found {
			matched = append(matched, field)
		}
	}
	labels, changed, err := r.RedactLabels("labels", raw["labels"])
	if err != nil {
		return err
	}
	if changed {
		raw["labels"], _ = json.Marshal(labels)
	}
	for _, field := range matched {
		delete(raw, field)
	}
	return nil
}

// RedactLabels leaves out each entry of an object of strings as RedactIdentifiers does, and reports
// whether it left one out. field names the object in the request.
func (r *Redactor) RedactLabels(field string, raw json.RawMessage) (map[string]string, bool, error) {
	var labels map[string]*string
	if len(raw) == 0 || json.Unmarshal(raw, &labels) != nil {
		return nil, false, nil
	}
	kept, changed := make(map[string]string, len(labels)), false
	// In order, so that the same request always fails with the same match.
	for _, name := range slices.Sorted(maps.Keys(labels)) {
		// A label of null counts as absent.
		if labels[name] == nil {
			continue
		}
		found, err := r.identifies(field, name, *labels[name])
		if err != nil {
			return nil, false, err
		}
		if found {
			changed = true
			continue
		}
		kept[name] = *labels[name]
	}
	return kept, changed, nil
}

// identifies reports whether a redaction keeps one of the values of a field from the provider.
func (r *Redactor) identifies(field string, values ...string) (bool, error) {
	if r == nil {
		return false, nil
	}
	defer r.time(nil)()
	part := r.part
	r.part = PartUser
	defer func() { r.part = part }()
	found := false
	for _, value := range values {
		matches, err := r.find([]byte(value))
		if refused, ok := err.(*RefusedError); ok {
			refused.Field = field
		}
		if err != nil {
			return false, err
		}
		r.items += uint32(len(matches))
		found = found || len(matches) > 0
	}
	return found, nil
}
