// Package redactionconfig owns the portable redaction policy contract.
package redactionconfig

import (
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
)

// MaxCustomPatternBytes bounds the text of a custom pattern.
const MaxCustomPatternBytes = 512

var presets = []redaction.Pattern{
	redaction.PatternEmailAddress,
	redaction.PatternPhoneNumber,
	redaction.PatternSocialSecurityNumber,
	redaction.PatternCreditCardNumber,
	redaction.PatternIPAddress,
	redaction.PatternAPIKeysAndSecrets,
	redaction.PatternBankIdentifiers,
	redaction.PatternNationalIdentifiers,
	redaction.PatternHealthIdentifiers,
	redaction.PatternHiddenCharacters,
}

// partNames names the parts that a redaction can read, in the order that a policy lists them. "request"
// is every part of a request, and a redaction that names no part reads those.
var partNames = []string{"request", "system", "user", "assistant", "tool_results", "tools", "response"}

func namedParts(name string) (redaction.Parts, bool) {
	switch name {
	case "request":
		return redaction.RequestParts, true
	case "system":
		return redaction.PartsOf(redaction.PartSystem), true
	case "user":
		return redaction.PartsOf(redaction.PartUser), true
	case "assistant":
		return redaction.PartsOf(redaction.PartAssistant), true
	case "tool_results":
		return redaction.PartsOf(redaction.PartToolResults), true
	case "tools":
		return redaction.PartsOf(redaction.PartTools), true
	case "response":
		return redaction.PartsOf(redaction.PartResponse), true
	}
	return 0, false
}

// actions names what a redaction does with a match. "replace" writes a placeholder, "restore" writes a
// numbered placeholder and puts the value back in the response, "refuse" fails the request, and "record"
// counts the match and leaves the text as it is.
var actions = map[string]redaction.Action{
	"": redaction.ActionReplace, "replace": redaction.ActionReplace, "restore": redaction.ActionRestore,
	"refuse": redaction.ActionRefuse, "record": redaction.ActionRecord,
}

// Source is a redaction as a policy writes it.
type Source struct {
	Detectors
	Parts  []string `json:"parts,omitempty"`
	Action string   `json:"action,omitempty"`
}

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
// literals normal, and its parts and its action empty for the defaults, which are the whole request and
// replacing a match.
type Config struct {
	CustomPatterns []string            `json:"customPatterns,omitempty"`
	Presets        []string            `json:"presets"`
	Literals       []redaction.Literal `json:"literals,omitempty"`
	Parts          []string            `json:"parts,omitempty"`
	Action         string              `json:"action,omitempty"`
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

// Config returns the redaction in its one spelling.
func (s *Source) Config() (*Config, error) {
	if s.Presets != nil && len(s.Presets) == 0 {
		return nil, errors.New("redaction presets require at least one preset")
	}
	config := &Config{Presets: append([]string{}, s.Presets...)}
	slices.Sort(config.Presets)
	var err error
	if config.CustomPatterns, config.Literals, err = matchers(s.CustomPattern, s.Literals); err != nil {
		return nil, err
	}
	if s.Placeholder != nil {
		if config.Placeholder = *s.Placeholder; config.Placeholder == "" || len(config.CustomPatterns)+len(config.Literals) == 0 {
			return nil, errors.New("a redaction placeholder names what a custom pattern or literals find")
		}
	}
	if s.Exceptions != nil {
		config.Exceptions = &Excepted{}
		if config.Exceptions.CustomPatterns, config.Exceptions.Literals, err = matchers(s.Exceptions.CustomPattern, s.Exceptions.Literals); err != nil {
			return nil, err
		}
	}
	if s.Parts != nil && len(s.Parts) == 0 {
		return nil, errors.New("redaction parts require at least one part")
	}
	parts, err := partsOf(s.Parts)
	if err != nil {
		return nil, err
	}
	config.Parts = canonicalParts(parts)
	if config.Action = s.Action; s.Action == "replace" {
		config.Action = ""
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if len(config.Literals) > 0 {
		config.Literals = redaction.NormalizeLiterals(config.Literals)
	}
	if excepted := config.Exceptions; excepted != nil && len(excepted.Literals) > 0 {
		excepted.Literals = redaction.NormalizeLiterals(excepted.Literals)
	}
	return config, nil
}

// matchers returns the pattern and the terms that a redaction or its exceptions name.
func matchers(pattern *string, groups []LiteralGroup) (patterns []string, literals []redaction.Literal, err error) {
	if pattern != nil {
		patterns = []string{*pattern}
	}
	if groups != nil && len(groups) == 0 {
		return nil, nil, errors.New("invalid literal groups")
	}
	for _, group := range groups {
		if len(group.Values) == 0 || len(literals)+len(group.Values) > redaction.MaxLiterals {
			return nil, nil, errors.New("literal groups require 1–1,000 values in total")
		}
		for _, text := range group.Values {
			literals = append(literals, redaction.Literal{Text: text, IgnoreCase: group.IgnoreCase, WholeWord: group.WholeWord, Fuzzy: group.Fuzzy})
		}
	}
	return patterns, literals, nil
}

// partsOf reads the parts that a redaction names. It refuses a part that is unknown or named twice, and a
// request part beside "request", which already holds it.
func partsOf(names []string) (redaction.Parts, error) {
	if len(names) == 0 {
		return redaction.RequestParts, nil
	}
	var parts redaction.Parts
	for _, name := range names {
		named, known := namedParts(name)
		if !known {
			return 0, fmt.Errorf("unknown redaction part %q", name)
		}
		if parts&named != 0 {
			return 0, fmt.Errorf("redaction part %q is named twice", name)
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
		if named, _ := namedParts(name); parts&named == named {
			names, parts = append(names, name), parts&^named
		}
	}
	return names
}

// empty reports whether the redaction finds nothing.
func (c *Config) empty() bool {
	return c == nil || len(c.Presets) == 0 && len(c.CustomPatterns) == 0 && len(c.Literals) == 0
}

// scope returns the parts and the action of the redaction as its matcher takes them.
func (c *Config) scope() (redaction.Parts, redaction.Action, error) {
	parts, err := partsOf(c.Parts)
	if err != nil {
		return 0, 0, err
	}
	action, known := actions[c.Action]
	if !known {
		return 0, 0, fmt.Errorf("unknown redaction action %q", c.Action)
	}
	if action == redaction.ActionRestore && parts&redaction.PartsOf(redaction.PartResponse) != 0 {
		return 0, 0, errors.New("a redaction that restores values reads only request parts")
	}
	return parts, action, nil
}

func (c *Config) Validate() error {
	if c == nil {
		return nil
	}
	if c.Presets == nil {
		return errors.New("redaction presets are missing")
	}
	for i, name := range c.Presets {
		if !slices.Contains(presets, redaction.Pattern(name)) {
			return fmt.Errorf("unknown redaction preset %q", name)
		}
		if slices.Contains(c.Presets[:i], name) {
			return fmt.Errorf("duplicate redaction preset %q", name)
		}
	}
	if err := validateMatchers(c.CustomPatterns, c.Literals); err != nil {
		return err
	}
	if err := redaction.ValidatePlaceholder(c.Placeholder); err != nil {
		return err
	}
	if excepted := c.Exceptions; excepted != nil {
		if len(excepted.CustomPatterns) == 0 && len(excepted.Literals) == 0 {
			return errors.New("redaction exceptions need a custom pattern or literals")
		}
		if err := validateMatchers(excepted.CustomPatterns, excepted.Literals); err != nil {
			return err
		}
	}
	if _, _, err := c.scope(); err != nil {
		return err
	}
	if (len(c.Parts) > 0 || c.Action != "" || c.Exceptions != nil) && c.empty() {
		return errors.New("redaction parts, action and exceptions need a preset, a custom pattern or literals")
	}
	return nil
}

func validateMatchers(patterns []string, literals []redaction.Literal) error {
	for i, pattern := range patterns {
		if pattern == "" || len(pattern) > MaxCustomPatternBytes || slices.Contains(patterns[:i], pattern) {
			return fmt.Errorf("a custom pattern has 1 to %d bytes", MaxCustomPatternBytes)
		}
	}
	return redaction.ValidateLiterals(literals)
}

// Changes reports whether the redaction has a detector that replaces, restores or refuses matches in one
// of parts. One that only records them changes nothing.
func (c *Config) Changes(parts redaction.Parts) bool {
	if c.empty() {
		return false
	}
	read, action, err := c.scope()
	return err == nil && read&parts != 0 && action != redaction.ActionRecord
}

// Refuses reports whether a match of the redaction refuses the request or its response.
func (c *Config) Refuses() bool { return c != nil && actions[c.Action] == redaction.ActionRefuse }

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
	parts, action, err := c.scope()
	if err != nil {
		return nil, err
	}
	options := redaction.Options{Parts: parts, Action: action, Literals: c.Literals, Placeholder: c.Placeholder, Settings: c.Digest()}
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
			d.err = errors.New("the redaction of a destination needs a preset, a custom pattern or literals")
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
