// Package redactionconfig owns the portable redaction policy contract.
package redactionconfig

import (
	"crypto/sha512"
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"sync"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
)

var presets = []string{
	string(redaction.PatternEmailAddress),
	string(redaction.PatternPhoneNumber),
	string(redaction.PatternSocialSecurityNumber),
	string(redaction.PatternCreditCardNumber),
	string(redaction.PatternIPAddress),
	string(redaction.PatternAPIKeysAndSecrets),
	string(redaction.PatternBankIdentifiers),
	string(redaction.PatternNationalIdentifiers),
	string(redaction.PatternHealthIdentifiers),
	string(redaction.PatternHiddenCharacters),
}

// partNames names the parts that a redaction can read, in the order that a policy lists them. "request"
// is every part of a request, and a redaction that names no part reads those.
var partNames = []string{"request", "system", "user", "assistant", "tool_results", "tools", "response"}

var namedParts = map[string]redaction.Parts{
	"request": redaction.RequestParts, "system": redaction.PartsOf(redaction.PartSystem),
	"user": redaction.PartsOf(redaction.PartUser), "assistant": redaction.PartsOf(redaction.PartAssistant),
	"tool_results": redaction.PartsOf(redaction.PartToolResults), "tools": redaction.PartsOf(redaction.PartTools),
	"response": redaction.PartsOf(redaction.PartResponse),
}

// actions names what a redaction does with a match. "replace" writes a placeholder, "restore" writes a
// numbered placeholder and puts the value back in the response, "refuse" fails the request, and "record"
// counts the match and leaves the text as it is.
var actions = map[string]redaction.Action{
	"": redaction.ActionReplace, "restore": redaction.ActionRestore, "refuse": redaction.ActionRefuse, "record": redaction.ActionRecord,
}

// Source is a redaction as a policy writes it.
type Source struct {
	Detectors
	Parts  []string `json:"parts,omitempty"`
	Action string   `json:"action,omitempty"`
	// Exports says what exports get of the values that the redaction replaces.
	Exports string `json:"exports,omitempty"`
}

// exportsKeep is the value of Source.Exports with which exports get the original values.
const exportsKeep = "keep"

// Detectors are what a redaction finds, as a policy writes them. The records of an export destination have
// no parts or action: their detectors read all that a record holds, and replace what they find.
type Detectors struct {
	Presets       []string       `json:"presets,omitempty"`
	CustomPattern *string        `json:"customPattern,omitempty"`
	Literals      []LiteralGroup `json:"literals,omitempty"`
	Placeholder   *string        `json:"placeholder,omitempty"`
	Exceptions    *Exceptions    `json:"exceptions,omitempty"`

	once    sync.Once
	config  *Config
	err     error
	matcher func() (*redaction.Policy, error)
}

// Exceptions are the values that a redaction finds and leaves as they are, as a policy writes them.
type Exceptions struct {
	CustomPattern *string        `json:"customPattern,omitempty"`
	Literals      []LiteralGroup `json:"literals,omitempty"`
}

// LiteralGroup is a list of terms that match alike.
type LiteralGroup struct {
	Values     []string `json:"values"`
	IgnoreCase bool     `json:"ignoreCase,omitempty"`
	WholeWord  *bool    `json:"wholeWord,omitempty"`
	Fuzzy      bool     `json:"fuzzy,omitempty"`
}

// Config is a redaction in one spelling, so that equal ones share a matcher: its presets are sorted, its
// literals normal, and its parts, its action and its exports empty for the defaults, which are the whole
// request, replacing a match, and replacing it in exports too.
type Config struct {
	CustomPatterns []string            `json:"customPatterns,omitempty"`
	Presets        []string            `json:"presets"`
	Literals       []redaction.Literal `json:"literals,omitempty"`
	Parts          []string            `json:"parts,omitempty"`
	Action         string              `json:"action,omitempty"`
	Exports        string              `json:"exports,omitempty"`
	Placeholder    string              `json:"placeholder,omitempty"`
	Exceptions     *Excepted           `json:"exceptions,omitempty"`

	digestOnce sync.Once
	digest     [64]byte
}

// Excepted are the exceptions of a redaction in one spelling.
type Excepted struct {
	CustomPatterns []string            `json:"customPatterns,omitempty"`
	Literals       []redaction.Literal `json:"literals,omitempty"`
}

// Config checks the redaction and returns it in its one spelling.
func (s *Source) Config() (*Config, error) {
	config := &Config{Presets: append([]string{}, s.Presets...), Action: s.Action}
	slices.Sort(config.Presets)
	if err := setting.Within("presets", setting.OneOf(presets...).CheckSome(s.Presets)); err != nil {
		return nil, err
	}
	var err error
	if config.CustomPatterns, config.Literals, err = matchers(s.CustomPattern, s.Literals); err != nil {
		return nil, err
	}
	if s.Placeholder != nil {
		config.Placeholder = *s.Placeholder
		if err := redaction.ValidatePlaceholder(config.Placeholder); err != nil {
			return nil, setting.Within("placeholder", err)
		}
	}
	if s.Exceptions != nil {
		config.Exceptions = &Excepted{}
		if config.Exceptions.CustomPatterns, config.Exceptions.Literals, err = matchers(s.Exceptions.CustomPattern, s.Exceptions.Literals); err != nil {
			return nil, setting.Within("exceptions", err)
		}
		if s.Exceptions.CustomPattern == nil && s.Exceptions.Literals == nil {
			return nil, setting.Within("exceptions", setting.AddOne(setting.Names(reflect.TypeFor[Exceptions]())))
		}
	}
	parts, err := partsOf(s.Parts)
	if err != nil {
		return nil, setting.Within("parts", err)
	}
	config.Parts = canonicalParts(parts)
	switch config.Action {
	case "replace":
		config.Action = ""
	case "restore":
		if parts&redaction.PartsOf(redaction.PartResponse) != 0 {
			return nil, setting.At("parts", `Remove "response". "restore" works only on requests`)
		}
	default:
		if err := setting.Choice("action", config.Action, "replace", "restore", "refuse", "record"); err != nil {
			return nil, err
		}
	}
	if s.Exports != "" {
		if err := setting.Choice("exports", s.Exports, "replace", exportsKeep); err != nil {
			return nil, err
		}
		if config.Action == "refuse" || config.Action == "record" {
			return nil, setting.At("exports", `Remove this. It works only with the actions "replace" and "restore"`)
		}
		if s.Exports == exportsKeep {
			config.Exports = exportsKeep
		}
	}
	switch {
	case (s.Parts != nil || s.Action != "" || s.Exports != "" || s.Exceptions != nil) && config.empty():
		return nil, errNoDetector
	case s.Placeholder != nil && len(config.CustomPatterns)+len(config.Literals) == 0:
		return nil, setting.At("placeholder", `Add "customPattern" or "literals", whose matches get this placeholder`)
	}
	return config, nil
}

// errNoDetector is what a redaction gets that finds nothing and says what to do with it.
var errNoDetector = setting.At("presets", `Add "presets", "customPattern" or "literals"`)

// matchers returns the pattern and the terms that a redaction or its exceptions name.
func matchers(pattern *string, groups []LiteralGroup) (patterns []string, literals []redaction.Literal, err error) {
	if pattern != nil {
		patterns = []string{*pattern}
	}
	if groups != nil && len(groups) == 0 {
		return nil, nil, setting.At("literals", setting.Empty)
	}
	for index, group := range groups {
		terms, err := group.literals()
		if err != nil {
			return nil, nil, setting.Within("literals."+strconv.Itoa(index), err)
		}
		literals = append(literals, terms...)
	}
	if err := redaction.ValidateLiterals(literals); err != nil {
		return nil, nil, setting.Within("literals", err)
	}
	if literals != nil {
		literals = redaction.NormalizeLiterals(literals)
	}
	return patterns, literals, nil
}

func (g LiteralGroup) literals() ([]redaction.Literal, error) {
	switch {
	case len(g.Values) == 0:
		return nil, setting.At("values", setting.Empty)
	case g.Fuzzy && g.WholeWord != nil && !*g.WholeWord:
		return nil, setting.At("wholeWord", `"fuzzy" finds only whole words. Remove "wholeWord" or "fuzzy"`)
	}
	literals := make([]redaction.Literal, len(g.Values))
	for index, text := range g.Values {
		literals[index] = redaction.Literal{Text: text, IgnoreCase: g.IgnoreCase, WholeWord: g.WholeWord, Fuzzy: g.Fuzzy}
		if _, err := literals[index].Validate(); err != nil {
			return nil, setting.Within("values."+strconv.Itoa(index), err)
		}
	}
	return literals, nil
}

// partsOf reads the parts that a redaction names. It refuses a part that is unknown or named twice, and a
// request part beside "request", which already holds it.
func partsOf(names []string) (parts redaction.Parts, err error) {
	if names == nil {
		return redaction.RequestParts, nil
	}
	if err := setting.OneOf(partNames...).CheckSome(names); err != nil {
		return 0, err
	}
	for index, name := range names {
		named := namedParts[name]
		if named&redaction.RequestParts != 0 && name != "request" && slices.Contains(names, "request") {
			return 0, setting.At(strconv.Itoa(index), `"request" already includes "%s". Remove one of them`, name)
		}
		parts |= named
	}
	return parts, nil
}

// canonicalParts names parts in one spelling: nothing for the whole request, which is the default, and
// "request" wherever every request part is read.
func canonicalParts(parts redaction.Parts) (names []string) {
	if parts == redaction.RequestParts {
		return nil
	}
	for _, name := range partNames {
		if named := namedParts[name]; parts&named == named {
			names, parts = append(names, name), parts&^named
		}
	}
	return names
}

// empty reports whether the redaction finds nothing.
func (c *Config) empty() bool {
	return c == nil || len(c.Presets) == 0 && len(c.CustomPatterns) == 0 && len(c.Literals) == 0
}

// parts are those that the redaction reads.
func (c *Config) parts() redaction.Parts {
	parts, _ := partsOf(c.Parts)
	return parts
}

// Changes reports whether the redaction has a detector that replaces, restores or refuses matches in one
// of parts. One that only records them changes nothing.
func (c *Config) Changes(parts redaction.Parts) bool {
	return !c.empty() && c.parts()&parts != 0 && c.Action != "record"
}

// Refuses reports whether a match of the redaction refuses the request or its response.
func (c *Config) Refuses() bool { return c != nil && c.Action == "refuse" }

// Digest identifies the matcher that the redaction compiles to, hashing it once across requests.
func (c *Config) Digest() [64]byte {
	if c == nil {
		return sha512.Sum512(nil)
	}
	c.digestOnce.Do(func() {
		raw, _ := json.Marshal(c)
		c.digest = sha512.Sum512(raw)
	})
	return c.digest
}

// Compile builds the matcher of the redaction.
func (c *Config) Compile() (*redaction.Policy, error) {
	options := redaction.Options{
		Parts: c.parts(), Action: actions[c.Action], ExportsKeep: c.Exports == exportsKeep,
		Literals: c.Literals, Placeholder: c.Placeholder, Settings: c.Digest(),
	}
	for _, preset := range c.Presets {
		options.Patterns = append(options.Patterns, redaction.Pattern(preset))
	}
	options.CustomPatterns = CustomPatterns(c.CustomPatterns)
	if excepted := c.Exceptions; excepted != nil {
		options.Exceptions = redaction.Exceptions{CustomPatterns: CustomPatterns(excepted.CustomPatterns), Literals: excepted.Literals}
	}
	return redaction.CompilePolicy(options)
}

// CustomPatterns returns expressions as a matcher takes them.
func CustomPatterns(expressions []string) (patterns []redaction.CustomPattern) {
	for _, expression := range expressions {
		patterns = append(patterns, redaction.CustomPattern{Expression: expression})
	}
	return patterns
}

// ForRecords returns the redaction that the detectors are for the records of an export destination.
func (d *Detectors) ForRecords() (*Config, error) {
	d.once.Do(func() {
		if d.Presets == nil && d.CustomPattern == nil && d.Literals == nil {
			d.err = errNoDetector
			return
		}
		d.config, d.err = (&Source{
			Detectors: Detectors{Presets: d.Presets, CustomPattern: d.CustomPattern, Literals: d.Literals, Placeholder: d.Placeholder, Exceptions: d.Exceptions},
			Parts:     []string{"request", "response"},
		}).Config()
	})
	return d.config, d.err
}

// Digest identifies the redaction of the records.
func (d *Detectors) Digest() [64]byte {
	config, _ := d.ForRecords()
	return config.Digest()
}

// Matcher returns the matcher of the redaction of the records: the one that equal redactions share, or one
// that this call builds.
func (d *Detectors) Matcher() (*redaction.Policy, error) {
	if d.matcher != nil {
		return d.matcher()
	}
	config, err := d.ForRecords()
	if err != nil {
		return nil, err
	}
	return config.Compile()
}

// Sharing returns the detectors with a matcher that equal ones share.
func (d *Detectors) Sharing(matcher func() (*redaction.Policy, error)) *Detectors {
	return &Detectors{Presets: d.Presets, CustomPattern: d.CustomPattern, Literals: d.Literals, Placeholder: d.Placeholder, Exceptions: d.Exceptions, matcher: matcher}
}
