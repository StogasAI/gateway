package policy

import (
	"cmp"
	"encoding/json"
	"encoding/json/jsontext"
	"iter"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

// Classifiers that a policy's classification runs on a request's text, each in constant memory
// and at a small cost for each byte, so that it suits a request and a reply of any size.
const (
	// ClassifierLanguage names the language of the newest user message and of the reply.
	ClassifierLanguage = "language"
	// ClassifierHiddenCharacters counts the input and output characters that a reader cannot see
	// and a model still reads.
	ClassifierHiddenCharacters = "hidden_characters"
)

var classifiers = []string{ClassifierHiddenCharacters, ClassifierLanguage}

// Classifier is an entry of a policy's classification: one of classifiers by its name, or a model.
type Classifier struct {
	Name  string
	Model *ModelClassifier
}

// ModelClassifier asks a model which of the listed values describe a request. The gateway sends the question as a
// request of its own with the same key, once the first request has a reply, and the answer becomes metadata of the
// first request's record. A label is one of a few listed values, so that requests can be filtered and grouped by it and
// so that no text of a conversation gets into a record.
type ModelClassifier struct {
	// Model is what the model field of a request takes.
	Model string `json:"model"`
	// Metadata lists the values that the model chooses from for each key.
	Metadata map[string][]string `json:"metadata"`
	// Instructions tell the model what the keys and values mean.
	Instructions string `json:"instructions,omitempty"`
	// Sample is the share of the requests that the model classifies, which is every one where it is nil.
	Sample *float64 `json:"sample,omitempty"`
}

const (
	// MaxModelClassifiers is how many models one policy can ask about a request, because each is a paid request.
	MaxModelClassifiers = 4
	// maxClassifierValues is how many values one key can have.
	maxClassifierValues = 32
)

// classifierKey is what every provider takes as the name of a property in a JSON schema, which tells the model its keys.
var classifierKey = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)

func (c *Classifier) UnmarshalJSON(raw []byte) error {
	switch jsontext.Value(raw).Kind() {
	case '"':
		return json.Unmarshal(raw, &c.Name)
	case '{':
		c.Model = &ModelClassifier{}
		return setting.Decode(raw, c.Model)
	}
	return errNoClassifier
}

var errNoClassifier = setting.At("", `Use %s, or an object with "model" and "metadata"`, setting.Values(classifiers))

func (c Classifier) MarshalJSON() ([]byte, error) {
	if c.Model != nil {
		return json.Marshal(c.Model)
	}
	return json.Marshal(c.Name)
}

func validateClassification(entries []Classifier) error {
	seen, models := map[string]bool{}, 0
	for index, entry := range entries {
		if entry.Model != nil {
			if err := entry.Model.validate(seen); err != nil {
				return setting.Within(strconv.Itoa(index), err)
			}
			if models++; models > MaxModelClassifiers {
				return setting.At("", "List at most %d models", MaxModelClassifiers)
			}
			continue
		}
		if !slices.Contains(classifiers, entry.Name) {
			return setting.Within(strconv.Itoa(index), errNoClassifier)
		}
		if slices.ContainsFunc(entries[:index], func(other Classifier) bool { return other.Name == entry.Name }) {
			return setting.At(strconv.Itoa(index), setting.Once)
		}
	}
	return nil
}

// validate checks a model of a classification, in which the models before it set the keys in seen.
func (m *ModelClassifier) validate(seen map[string]bool) error {
	switch {
	case m.Model == "":
		return setting.At("model", `Add "model" with the model to ask`)
	case m.Metadata == nil:
		return setting.At("metadata", `Add "metadata" with the keys to set and the values of each`)
	case len(m.Metadata) == 0:
		return setting.At("metadata", "Add at least one key with its values")
	case len(m.Metadata) > MaxMetadataPairs:
		return setting.At("metadata", "Use at most %d keys", MaxMetadataPairs)
	case m.Instructions != "" && strings.TrimSpace(m.Instructions) == "":
		return setting.At("instructions", "Write text, not only spaces")
	}
	if instead := selectorEntry(m.Model); instead != "" {
		return setting.At("model", "%s", instead)
	}
	if m.Sample != nil {
		if err := setting.Share(*m.Sample); err != nil {
			return setting.Within("sample", err)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(m.Metadata)) {
		if err := validateLabel(key, m.Metadata[key]); err != nil {
			return setting.Within("metadata", err)
		}
		if seen[key] {
			return setting.At("metadata."+key, "Another model in this list already sets this key")
		}
		seen[key] = true
	}
	return nil
}

// validateLabel checks one key of a model and its values.
func validateLabel(key string, values []string) error {
	switch {
	case key == "__proto__":
		return errPrototype
	case !classifierKey.MatchString(key):
		return setting.At(key, `Use up to 64 letters, digits, "_", "." and "-" in a key`)
	case len(values) < 2:
		return setting.At(key, "List at least 2 values")
	case len(values) > maxClassifierValues:
		return setting.At(key, "List at most %d values", maxClassifierValues)
	}
	for index, value := range values {
		if err := metadataValue(value); err != nil {
			return setting.Within(key+"."+strconv.Itoa(index), err)
		}
	}
	return setting.Within(key, setting.Entry(setting.AnyText).Check(values))
}

// Classification returns the classifiers of the gateway's own that run on a request, sorted. Every policy adds its own,
// so a requirement's empty list replaces only the defaults.
func (c *Config) Classification() []string {
	var names []string
	for _, entry := range combineClassification(c.processingParts()) {
		if entry.Model == nil {
			names = append(names, entry.Name)
		}
	}
	return names
}

// ModelClassifiers returns the models that classify a request, in the chain's order. One that only sets keys that the
// policies' own metadata requires is left out, because no record would keep its answer.
func (c *Config) ModelClassifiers() []*ModelClassifier {
	var models []*ModelClassifier
	for _, entry := range combineClassification(c.orderedParts()) {
		if entry.Model != nil && !c.metadata.requires(entry.Model) {
			models = append(models, entry.Model)
		}
	}
	return models
}

// combineClassification returns the classifiers that the parts run, each once: the gateway's own, sorted, and then the
// models in the order of the parts. It is an empty list when the parts that set the section run none, or nil when no
// part sets it.
func combineClassification(parts []*Processing) []Classifier {
	var own, models []Classifier
	set := false
	for _, part := range parts {
		if part == nil || part.Classification == nil {
			continue
		}
		set = true
		for _, entry := range part.Classification {
			if entry.Model == nil {
				own = append(own, entry)
			} else if !slices.ContainsFunc(models, func(other Classifier) bool { return reflect.DeepEqual(other, entry) }) {
				models = append(models, entry)
			}
		}
	}
	if !set {
		return nil
	}
	slices.SortFunc(own, func(a, b Classifier) int { return cmp.Compare(a.Name, b.Name) })
	return append(append([]Classifier{}, slices.Compact(own)...), models...)
}

// asksModel reports whether the policy or one of its rules has a model classify requests.
func (s *Source) asksModel() bool {
	for range s.modelClassifiers() {
		return true
	}
	return false
}

// modelClassifiers are the models that the policy and its rules ask, each with its place in the policy.
func (s *Source) modelClassifiers() iter.Seq2[string, *ModelClassifier] {
	return func(yield func(string, *ModelClassifier) bool) {
		places, parts := []string{"classification"}, []*Processing{s.Config.Processing}
		for _, rule := range s.Rules {
			places, parts = append(places, "rules."+rule.Name+".classification"), append(parts, rule.Value.Config.Processing)
		}
		for i, part := range parts {
			if part == nil {
				continue
			}
			for index, entry := range part.Classification {
				if entry.Model != nil && !yield(places[i]+"."+strconv.Itoa(index), entry.Model) {
					return
				}
			}
		}
	}
}

// classifierOmits are the sections that say nothing about a request that the gateway sends to classify another one. It
// is not classified itself. The instructions are for the customer's own models, the text passed the screening
// services with the first request, and nothing reads a cached prompt again, because each one holds another request.
const classifierOmits = permissionClassification | permissionInstructions | permissionScreening | permissionPromptCaching

const (
	// classifierEffort and classifierSeconds keep a question to a model small and short: the record of the first
	// request waits for its answer.
	classifierEffort  = "low"
	classifierSeconds = 30
)

// ForClassifier returns what of an activated configuration applies to a request that the gateway sends to classify
// another one. What limits access, models, data handling and cost stays as for every request of the key.
func (c *Config) ForClassifier() *Config {
	own := *c
	own.ProcessingSources, own.processingOrigins, own.ActiveEncryptedSections = nil, nil, nil
	for i, part := range c.ProcessingSources {
		if kept := part.only(processingUnits &^ classifierOmits); kept != nil {
			own.ProcessingSources = append(own.ProcessingSources, kept)
			own.processingOrigins = append(own.processingOrigins, c.processingOrigins[i])
		}
	}
	for _, section := range c.ActiveEncryptedSections {
		if section.Units &^= classifierOmits; section.Units != 0 {
			own.ActiveEncryptedSections = append(own.ActiveEncryptedSections, section)
		}
	}
	own.Output = c.Output.combine(&Output{MaxReasoningEffort: classifierEffort}, permissionMaxReasoningEffort)
	// The answer needs few tokens, so a cap on them never refuses the question.
	own.Output.OnExceed = OnExceedCap
	timeouts := Timeouts{}
	if c.Timeouts != nil {
		timeouts = *c.Timeouts
	}
	timeouts.TotalSeconds = least(timeouts.TotalSeconds, new(classifierSeconds), permissionTotalTimeout)
	own.Timeouts = &timeouts
	return &own
}
