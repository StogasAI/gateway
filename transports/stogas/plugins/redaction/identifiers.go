package redaction

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
)

// identifierFields name the customer's end user to the provider, or the cache that it looks the
// request's prefix up in.
var identifierFields = [...]string{"user", "safety_identifier", "prompt_cache_key"}

// RedactIdentifiers changes the request fields that identify a user or label a request at the
// provider: identifierFields, and Google Cloud's labels. No model reads them, so they are no input
// text, and a placeholder would give all of a customer's users one identifier. The redactions of the
// user's text read them, and a value that one of them changes becomes its Pseudonym under key. A
// failure leaves raw intact.
func (r *Redactor) RedactIdentifiers(raw map[string]json.RawMessage, key string) error {
	changed := map[string]json.RawMessage{}
	for _, field := range identifierFields {
		var value string
		if json.Unmarshal(raw[field], &value) != nil || value == "" {
			continue
		}
		name, err := r.identifier(field, value, key)
		if err != nil {
			return err
		}
		if name != value {
			changed[field], _ = json.Marshal(name)
		}
	}
	labels, err := r.RedactLabels("labels", raw["labels"], key)
	if err != nil {
		return err
	}
	if labels != nil {
		changed["labels"], _ = json.Marshal(labels)
	}
	maps.Copy(raw, changed)
	return nil
}

// RedactLabels changes the names and values of an object of strings as RedactIdentifiers does, and
// returns nil when none changes. field names the object in the request.
func (r *Redactor) RedactLabels(field string, raw json.RawMessage, key string) (map[string]string, error) {
	var labels map[string]*string
	if len(raw) == 0 || json.Unmarshal(raw, &labels) != nil {
		return nil, nil
	}
	out, changed := make(map[string]string, len(labels)), false
	// In order, so that the same request always fails with the same match.
	for _, name := range slices.Sorted(maps.Keys(labels)) {
		// A label of null counts as absent.
		if labels[name] == nil {
			continue
		}
		to, err := r.identifier(field, name, key)
		if err != nil {
			return nil, err
		}
		value, err := r.identifier(field, *labels[name], key)
		if err != nil {
			return nil, err
		}
		out[to] = value
		changed = changed || to != name || value != *labels[name]
	}
	if !changed {
		return nil, nil
	}
	return out, nil
}

func (r *Redactor) identifier(field, value, key string) (string, error) {
	if r == nil {
		return value, nil
	}
	defer r.time(nil)()
	part := r.part
	r.part = PartUser
	defer func() { r.part = part }()
	matches, err := r.find([]byte(value))
	if refused, ok := err.(*RefusedError); ok {
		refused.Field = field
	}
	if err != nil || len(matches) == 0 {
		return value, err
	}
	r.items++
	return Pseudonym(value, key), nil
}

// Pseudonym stands for an identifier that a redaction keeps from the provider: always the same for
// one value, so that the provider can still tell users apart, act on one of them and find the cache
// of a key. It is the start of the value's HMAC-SHA512 under key, the organization's ID, so the
// customer can find the user behind it, and a provider, which does not get the ID, cannot by hashing
// a list of email addresses.
// It fits every field that takes an identifier: OpenAI and Azure take 64 characters, and a label 63
// lowercase letters, digits, underscores and hyphens.
func Pseudonym(value, key string) string {
	mac := hmac.New(sha512.New, []byte(key))
	mac.Write([]byte(value))
	return "redacted_" + hex.EncodeToString(mac.Sum(nil)[:16])
}
