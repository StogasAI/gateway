package policy

import (
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

// Metadata are pairs for the record of each request that a policy applies to, as a client's own metadata
// are. They label what the client does not know or must not choose, such as a team or a cost center. Like
// the client's, they go to records, exports and screening services and never to a provider.
type Metadata map[string]string

const (
	// MaxMetadataPairs is the most pairs of a request's own metadata, which are OpenAI's, and of one policy's.
	MaxMetadataPairs = 16
	// MaxMetadataKeyBytes is the longest key of either.
	MaxMetadataKeyBytes = 64
	// maxPolicyMetadataValueBytes is the longest value of a policy's pair. Up to seven policies add pairs to
	// one record, and the largest record has a bound (billing's TestLargestRequestLogFitsTheLimit).
	maxPolicyMetadataValueBytes = 128
)

// MetadataText reports whether a key or a value of metadata can have a text. JSON writes a control character
// as six bytes, and PostgreSQL's jsonb refuses U+0000.
func MetadataText(text string) bool {
	return utf8.ValidString(text) && !strings.ContainsFunc(text, func(r rune) bool { return r < ' ' })
}

// errPrototype refuses the one name that a JavaScript object, in which the dashboard holds a policy, cannot hold.
var errPrototype = setting.At("", `Use another name than "__proto__"`)

func (m Metadata) validate() error {
	if m != nil && len(m) == 0 {
		return setting.At("", "Add at least one pair")
	}
	if len(m) > MaxMetadataPairs {
		return setting.At("", "Use at most %d pairs", MaxMetadataPairs)
	}
	for _, key := range slices.Sorted(maps.Keys(m)) {
		switch {
		case key == "":
			return setting.At("", "Give each pair a key")
		case key == "__proto__":
			return errPrototype
		case !MetadataText(key):
			return setting.At(key, "Remove line breaks and other control characters from the key")
		case len(key) > MaxMetadataKeyBytes:
			return setting.At(key, "Use a key of at most %d bytes", MaxMetadataKeyBytes)
		}
		if err := metadataValue(m[key]); err != nil {
			return setting.Within(key, err)
		}
	}
	return nil
}

// metadataValue checks a value that a policy gives a key, itself or through a model of its classification.
func metadataValue(value string) error {
	if !MetadataText(value) {
		return setting.At("", "Remove line breaks and other control characters")
	}
	return setting.Bytes("", value, maxPolicyMetadataValueBytes)
}

// metadataRule is a default rule's metadata, which composition places as it places a default ordering.
type metadataRule struct {
	pairs Metadata
	rule  string
}

// takeMetadata moves a default rule's metadata to its policy, as takeOrdering moves its ordering.
func (s *Source) takeMetadata(rule string) *metadataRule {
	taken := &metadataRule{pairs: s.Config.Metadata, rule: rule}
	s.Config.Metadata = nil
	s.settings &^= permissionMetadata
	return taken
}

func (s *Source) setsMetadata() bool {
	return s.settings&permissionMetadata != 0 || s.defaultMetadata != nil
}

// checkMetadata bounds what the policy, its rules and the models of their classification put into the metadata of one
// record together.
func (s *Source) checkMetadata() error {
	keys := make(map[string]bool, len(s.Config.Metadata))
	for key := range s.Config.Metadata {
		keys[key] = true
	}
	if rule := s.defaultMetadata; rule != nil {
		for key := range rule.pairs {
			keys[key] = true
		}
	}
	models := 0
	for place, model := range s.modelClassifiers() {
		for _, key := range slices.Sorted(maps.Keys(model.Metadata)) {
			if _, required := s.Config.Metadata[key]; required {
				return setting.At(place+".metadata."+key, `"metadata" already sets this key`)
			}
			keys[key] = true
		}
		models++
	}
	if models > MaxModelClassifiers {
		return configError("A policy can use at most %d models in its classification, counting its rules", MaxModelClassifiers)
	}
	if len(keys) > MaxMetadataPairs {
		return configError("A policy can set at most %d keys of metadata, counting its rules and its classification", MaxMetadataPairs)
	}
	return nil
}

// PolicyMetadata is what the policies of a chain say about the metadata of each request's record.
type PolicyMetadata struct {
	required, defaults map[string]placedPair
}

// placedPair is the value that one policy gives a key, with its origin.
type placedPair struct {
	value  string
	origin Origin
}

// add adds the pairs of the policy at index. Of a key that several policies require, the broadest one's value
// holds, so that nobody below can change it, and of several defaults the nearest one's.
func (m *PolicyMetadata) add(source *Source, index int) {
	if m.required == nil && source.setsMetadata() {
		m.required, m.defaults = map[string]placedPair{}, map[string]placedPair{}
	}
	for key, value := range source.Config.Metadata {
		if _, set := m.required[key]; !set {
			m.required[key] = placedPair{value, Origin{Source: index}}
		}
	}
	if rule := source.defaultMetadata; rule != nil {
		for key, value := range rule.pairs {
			m.defaults[key] = placedPair{value, Origin{Source: index, Rule: rule.rule}}
		}
	}
}

// pairs are what the policies give a request that sent none itself.
func (m PolicyMetadata) pairs() map[string]placedPair {
	pairs := maps.Clone(m.defaults)
	maps.Copy(pairs, m.required)
	return pairs
}

// Record is what the record of a request holds: the pairs that its policies require, those that it sent for
// other keys, and the defaults of its policies for keys that neither names.
func (m PolicyMetadata) Record(sent map[string]string) map[string]string {
	if len(m.required)+len(m.defaults) == 0 {
		return sent
	}
	recorded := make(map[string]string, len(m.required)+len(m.defaults)+len(sent))
	for key, pair := range m.defaults {
		recorded[key] = pair.value
	}
	maps.Copy(recorded, sent)
	for key, pair := range m.required {
		recorded[key] = pair.value
	}
	return recorded
}

// requires reports whether policies require a value for every key that a model sets, so that no record would keep its
// answer.
func (m PolicyMetadata) requires(model *ModelClassifier) bool {
	for key := range model.Metadata {
		if _, set := m.required[key]; !set {
			return false
		}
	}
	return true
}

// Classify adds to the metadata of a request's record what models answered about the request, in the order of
// ModelClassifiers. An answer replaces what the request sent and a default, but not what a policy requires, and the
// first answer for a key holds. The recorded pairs stay unchanged.
func (m PolicyMetadata) Classify(recorded map[string]string, answers []map[string]string) map[string]string {
	classified := maps.Clone(recorded)
	if classified == nil {
		classified = map[string]string{}
	}
	for _, answer := range slices.Backward(answers) {
		maps.Copy(classified, answer)
	}
	for key, pair := range m.required {
		classified[key] = pair.value
	}
	return classified
}

// bytes estimates what the pairs of a composition take beside their texts, which the policies own.
func (m PolicyMetadata) bytes() int64 { return int64(len(m.required)+len(m.defaults)) * 128 }

// PolicyMetadata returns what the composed policies say about the metadata of each request's record.
func (c *Config) PolicyMetadata() PolicyMetadata {
	if c == nil {
		return PolicyMetadata{}
	}
	return c.metadata
}
