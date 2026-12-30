package policy

import (
	"errors"
	"maps"
	"slices"

	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction/redactionconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening/screeningconfig"
)

// ActiveProcessing contains the request's selected and decrypted processing sections.
type ActiveProcessing struct {
	// Config is the request's configuration with the sections that its keys opened (WithOpened).
	Config    *Config
	Redaction *redaction.Policy
	Export    *exportconfig.Config
	Screening *screeningconfig.Config
}

// processingParts are the processing sections that apply: those that a chain composed, or the
// policy's own.
func (c *Config) processingParts() []*Processing {
	switch {
	case c == nil:
		return nil
	case len(c.ProcessingSources) == 0 && c.Processing != nil:
		return []*Processing{c.Processing}
	}
	return c.ProcessingSources
}

// InputCheck names the setting that must read all input text, input.asciiOnly or a redaction
// that changes or refuses a part of the request, or returns "" when the policy
// sets neither. Either refuses an attachment that stays opaque. An
// encrypted redaction that applies counts whatever it holds, since only the request's key opens
// it, so routing and each pair's preparation give the same answer.
func (c *Config) InputCheck() string {
	if c == nil {
		return ""
	}
	if c.Input != nil && c.Input.ASCIIOnly {
		return "input.asciiOnly"
	}
	for _, part := range c.processingParts() {
		if part != nil && part.Redaction.Changes(redaction.RequestParts) {
			return "redaction"
		}
	}
	for _, processing := range c.ActiveEncryptedSections {
		if processing.Units&permissionRedaction != 0 {
			return "redaction"
		}
	}
	return ""
}

// InputCheckOrigin locates the first policy that holds the setting that InputCheck names.
func (c *Config) InputCheckOrigin() (Origin, bool) {
	if c.Input != nil && c.Input.ASCIIOnly {
		return c.ASCIIOrigin()
	}
	first, found := c.RedactionOrigin(redaction.RequestParts)
	for _, processing := range c.ActiveEncryptedSections {
		if processing.Units&permissionRedaction != 0 && (!found || processing.origin.before(first)) {
			first, found = processing.origin, true
		}
	}
	return first, found
}

// RequestCheck names the setting that must read everything that a request says, and locates the first
// policy that holds it: what InputCheck names, or a screening whose service checks the content
// of requests. An encrypted screening counts whatever it holds.
func (c *Config) RequestCheck() (setting string, first Origin, found bool) {
	if setting = c.InputCheck(); setting != "" {
		first, found = c.InputCheckOrigin()
		return setting, first, found
	}
	reads := func(processing *Processing) bool {
		return processing != nil && processing.Screening != nil && slices.ContainsFunc(processing.Screening.Services, func(service screeningconfig.Service) bool {
			content, _ := service.SendsContent()
			return content && service.Performs(screeningconfig.CheckRequest)
		})
	}
	first, found = c.firstProcessing(reads)
	checks := found || slices.ContainsFunc(c.processingParts(), reads)
	if c != nil {
		for _, processing := range c.ActiveEncryptedSections {
			if processing.Units&permissionScreening != 0 && (!found || processing.origin.before(first)) {
				first, found, checks = processing.origin, true, true
			}
		}
	}
	if !checks {
		return "", first, false
	}
	return "screening", first, found
}

// RedactionOrigin locates the first policy whose readable redaction changes or refuses text
// in one of parts.
func (c *Config) RedactionOrigin(parts redaction.Parts) (Origin, bool) {
	return c.firstProcessing(func(processing *Processing) bool { return processing.Redaction.Changes(parts) })
}

// firstProcessing locates the first policy whose readable processing sections match.
func (c *Config) firstProcessing(match func(*Processing) bool) (first Origin, found bool) {
	if c == nil {
		return first, found
	}
	for i, processing := range c.ProcessingSources {
		if origin := c.processingOrigins[i]; match(processing) && (!found || origin.before(first)) {
			first, found = origin, true
		}
	}
	return first, found
}

// RefusingSetting is a setting that refuses a request for what it finds there: a redaction
// that refuses its matches, or a check of a screening service. Settings is the digest of the setting.
// A refusal carries it in place of the policy, because equal settings of several policies share one
// matcher and one question.
type RefusingSetting struct {
	Settings [64]byte
	Origin   Origin
}

// RefusingSettings lists the settings that can refuse a request for its content, in the chain's order.
func (c *Config) RefusingSettings() []RefusingSetting {
	if c == nil {
		return nil
	}
	var refusing []RefusingSetting
	for i, processing := range c.ProcessingSources {
		if processing.Redaction.Refuses() {
			refusing = append(refusing, RefusingSetting{processing.Redaction.Digest(), c.processingOrigins[i]})
		}
		if processing.Screening != nil {
			for _, service := range processing.Screening.Services {
				for _, check := range [...]string{screeningconfig.CheckRequest, screeningconfig.CheckResponse} {
					if service.Performs(check) {
						refusing = append(refusing, RefusingSetting{service.Identity(check), c.processingOrigins[i]})
					}
				}
			}
		}
	}
	slices.SortStableFunc(refusing, func(a, b RefusingSetting) int { return a.Origin.compare(b.Origin) })
	return refusing
}

// ExportConfig retains independent destinations from every applicable source. Those that only the
// policy of a request names are private.
func (c *Config) ExportConfig() (*exportconfig.Config, error) {
	parts := c.processingParts()
	for i := range parts {
		if parts[i] == nil || parts[i].Export == nil || len(c.processingOrigins) == 0 || c.OriginScope(c.processingOrigins[i]) != RequestScope {
			continue
		}
		own := &exportconfig.Config{Destinations: slices.Clone(parts[i].Export.Destinations)}
		for j := range own.Destinations {
			own.Destinations[j].Private = true
		}
		parts = slices.Clone(parts)
		parts[i] = &Processing{Export: own}
	}
	return combineExports(parts)
}

// ScreeningConfig asks the services of every applicable source, which must all allow the request.
func (c *Config) ScreeningConfig() (*screeningconfig.Config, error) {
	return combineScreenings(c.processingParts())
}

func combineExports(parts []*Processing) (*exportconfig.Config, error) {
	return combineReceivers(parts, func(p *Processing) *exportconfig.Config { return p.Export }, exportconfig.Combine)
}

func combineScreenings(parts []*Processing) (*screeningconfig.Config, error) {
	return combineReceivers(parts, func(p *Processing) *screeningconfig.Config { return p.Screening }, screeningconfig.Combine)
}

// combineReceivers combines the receivers that each part names in one section, or returns nil when
// none names any.
func combineReceivers[T any](parts []*Processing, of func(*Processing) *T, combine func(...*T) (*T, error)) (*T, error) {
	var configs []*T
	for _, p := range parts {
		if p == nil {
			continue
		}
		if config := of(p); config != nil {
			configs = append(configs, config)
		}
	}
	if len(configs) == 0 {
		return nil, nil
	}
	return combine(configs...)
}

// SectionsError says which bound of one policy its processing sections pass
// together and, in a request, names the policy. The reason holds counts and
// no setting, so it is safe to show for encrypted sections too.
type SectionsError struct {
	Origin Origin
	Scope  Scope
	err    error
}

func (e *SectionsError) Error() string { return e.err.Error() }
func (e *SectionsError) Unwrap() error { return e.err }

// CheckSections bounds what the processing sections of one policy hold together:
// its own and those of its rules, which one request can match at
// once. The policies of a request combine without a bound of their own, so
// these bounds are what keeps one request's matchers, deliveries and questions
// finite: exportconfig.MaxDestinations destinations, screeningconfig.MaxServices
// services, redaction.MaxLiterals literal rules in
// redaction.MaxLiteralTotalBytes, and the custom patterns that one redaction
// policy compiles, counting the exceptions of its redactions and the redactions
// of its destinations. Each section passed the same bounds alone.
func CheckSections(sections []*Processing) error {
	seen := make(map[*Processing]bool, len(sections))
	var literals []redaction.Literal
	patterns, exceptions := map[string]bool{}, map[string]bool{}
	var placeholders []string
	for _, processing := range sections {
		if processing == nil || seen[processing] {
			continue
		}
		seen[processing] = true
		redactions, err := processing.redactions()
		if err != nil {
			return configError("%v", err)
		}
		for _, selected := range redactions {
			literals = append(literals, selected.Literals...)
			if selected.Placeholder != "" {
				placeholders = append(placeholders, selected.Placeholder)
			}
			for _, pattern := range selected.CustomPatterns {
				patterns[pattern] = true
			}
			if excepted := selected.Exceptions; excepted != nil {
				literals = append(literals, excepted.Literals...)
				for _, pattern := range excepted.CustomPatterns {
					exceptions[pattern] = true
				}
			}
		}
	}
	exports, err := combineExports(sections)
	if err != nil {
		return err
	}
	if exports != nil && len(exports.Destinations) > exportconfig.MaxDestinations {
		return &SectionsError{err: configError("a policy exports to at most %d destinations, counting its rules", exportconfig.MaxDestinations)}
	}
	screenings, err := combineScreenings(sections)
	if err != nil {
		return err
	}
	if screenings != nil && len(screenings.Services) > screeningconfig.MaxServices {
		return &SectionsError{err: configError("a policy asks at most %d screening services, counting its rules", screeningconfig.MaxServices)}
	}
	if redaction.ValidateLiterals(literals) != nil {
		return &SectionsError{err: configError("a policy holds at most %d redaction literals in %d bytes, counting its rules", redaction.MaxLiterals, redaction.MaxLiteralTotalBytes)}
	}
	// One pattern compiled with its own section.
	if len(patterns)+len(exceptions)+len(placeholders) > 1 {
		custom := func(patterns map[string]bool) []redaction.CustomPattern {
			return redactionconfig.CustomPatterns(slices.Collect(maps.Keys(patterns)))
		}
		if err := redaction.ValidateCustomPatterns(custom(patterns), custom(exceptions), placeholders); err != nil {
			return &SectionsError{err: configError("%v", err)}
		}
	}
	return nil
}

// redactions are the policy's or the rule's own redaction and those of its export destinations.
func (p *Processing) redactions() (redactions []*redactionconfig.Config, err error) {
	if p.Redaction != nil {
		redactions = append(redactions, p.Redaction)
	}
	if p.Export == nil {
		return redactions, nil
	}
	for _, destination := range p.Export.Destinations {
		if destination.Redaction == nil {
			continue
		}
		selected, err := destination.Redaction.ForRecords()
		if err != nil {
			return nil, err
		}
		redactions = append(redactions, selected)
	}
	return redactions, nil
}

// checkPatterns compiles the custom patterns of the redactions, with those of their exceptions.
func (p *Processing) checkPatterns() error {
	if p == nil {
		return nil
	}
	redactions, err := p.redactions()
	if err != nil {
		return configError("%v", err)
	}
	var patterns, exceptions []redaction.CustomPattern
	var placeholders []string
	for _, selected := range redactions {
		patterns = append(patterns, redactionconfig.CustomPatterns(selected.CustomPatterns)...)
		if selected.Placeholder != "" {
			placeholders = append(placeholders, selected.Placeholder)
		}
		if selected.Exceptions != nil {
			exceptions = append(exceptions, redactionconfig.CustomPatterns(selected.Exceptions.CustomPatterns)...)
		}
	}
	if err := redaction.ValidateCustomPatterns(patterns, exceptions, placeholders); err != nil {
		return configError("%v", err)
	}
	return nil
}

// checkSections bounds a policy with its rules when it compiles.
func (s *Source) checkSections() error {
	sections := make([]*Processing, 0, 1+len(s.Rules))
	sections = append(sections, s.Config.Processing)
	for _, rule := range s.Rules {
		sections = append(sections, rule.Value.Config.Processing)
	}
	for _, processing := range sections {
		if err := processing.checkPatterns(); err != nil {
			return err
		}
	}
	return CheckSections(sections)
}

// WithOpened returns c with the opened sections of its ActiveEncryptedSections,
// in their order, among its processing sections. Only a gateway reads what an
// encrypted section holds, so each policy that opened one is bounded here with
// its other sections that apply.
func (c *Config) WithOpened(opened []*Processing) (*Config, error) {
	out := *c
	out.ProcessingSources = append([]*Processing{}, c.ProcessingSources...)
	out.processingOrigins = append([]Origin{}, c.processingOrigins...)
	checked := map[int]bool{}
	for i, processing := range opened {
		origin := c.ActiveEncryptedSections[i].origin
		out.ProcessingSources = append(out.ProcessingSources, processing)
		out.processingOrigins = append(out.processingOrigins, origin)
		checked[origin.Source] = false
	}
	for i, origin := range out.processingOrigins {
		position := origin.Source
		if done, opened := checked[position]; done || !opened {
			continue
		}
		checked[position] = true
		var sections []*Processing
		for j := i; j < len(out.ProcessingSources); j++ {
			if out.processingOrigins[j].Source == position {
				sections = append(sections, out.ProcessingSources[j])
			}
		}
		if err := CheckSections(sections); err != nil {
			if failed := (*SectionsError)(nil); errors.As(err, &failed) {
				failed.Origin, failed.Scope = Origin{Source: position}, c.sources[position].Scope
			}
			return nil, err
		}
	}
	return &out, nil
}

// Processing holds the sections of a policy or a rule that process the content of a request and its
// reply. Each combines on its own.
type Processing struct {
	// Classification keeps an empty list, which replaces the defaults' classifiers.
	Classification []string             `json:"classification,omitzero"`
	Export         *exportconfig.Config `json:"export,omitempty"`
	// Instructions keeps a value without text, which replaces the defaults' text.
	Instructions *Instructions `json:"instructions,omitempty"`
	// Pacing keeps a value without an interval, which replaces the defaults' pacing.
	Pacing         *Pacing                 `json:"pacing,omitempty"`
	PromptCaching  string                  `json:"promptCaching,omitempty"`
	Redaction      *redactionconfig.Config `json:"redaction,omitempty"`
	Screening      *screeningconfig.Config `json:"screening,omitempty"`
	TextExtraction TextExtraction          `json:"textExtraction,omitempty"`
}

// processingUnits are the processing sections. A requirement of one replaces only the defaults of
// the same section.
const processingUnits = permissionRedaction | textExtractionUnits | permissionExport | permissionPromptCaching | permissionClassification | permissionPacing | permissionScreening | permissionInstructions

func (p *Processing) units() Permission {
	var units Permission
	if p != nil && p.Redaction != nil {
		units |= permissionRedaction
	}
	if p != nil {
		units |= p.TextExtraction.units()
	}
	if p != nil && p.Export != nil {
		units |= permissionExport
	}
	if p != nil && p.PromptCaching != "" {
		units |= permissionPromptCaching
	}
	if p != nil && p.Classification != nil {
		units |= permissionClassification
	}
	if p != nil && p.Pacing != nil {
		units |= permissionPacing
	}
	if p != nil && p.Screening != nil {
		units |= permissionScreening
	}
	if p != nil && p.Instructions != nil {
		units |= permissionInstructions
	}
	return units
}

// only returns the sections among units, sharing their settings, or nil when
// none of them is set.
func (p *Processing) only(units Permission) *Processing {
	set := p.units()
	if set&units == 0 {
		return nil
	}
	if set&^units == 0 {
		return p
	}
	part := &Processing{}
	if units&permissionRedaction != 0 {
		part.Redaction = p.Redaction
	}
	if units&set&textExtractionUnits != 0 {
		part.TextExtraction = TextExtraction{}
		for key, mode := range p.TextExtraction {
			if units&textExtractionUnit(key) != 0 {
				part.TextExtraction[key] = mode
			}
		}
	}
	if units&permissionExport != 0 {
		part.Export = p.Export
	}
	if units&permissionPromptCaching != 0 {
		part.PromptCaching = p.PromptCaching
	}
	if units&permissionClassification != 0 {
		part.Classification = p.Classification
	}
	if units&permissionPacing != 0 {
		part.Pacing = p.Pacing
	}
	if units&permissionScreening != 0 {
		part.Screening = p.Screening
	}
	if units&permissionInstructions != 0 {
		part.Instructions = p.Instructions
	}
	return part
}

func (p *Processing) validate() error {
	if p == nil {
		return nil
	}
	if err := p.Export.Validate(); err != nil {
		return configError("%v", err)
	}
	if err := p.Screening.Validate(); err != nil {
		return configError("invalid screening configuration")
	}
	if err := p.Redaction.Validate(); err != nil {
		return configError("%v", err)
	}
	if p.TextExtraction != nil {
		if err := p.TextExtraction.validate(); err != nil {
			return err
		}
	}
	if p.PromptCaching != "" {
		if err := validatePromptCaching(p.PromptCaching); err != nil {
			return err
		}
	}
	if err := validateClassification(p.Classification); err != nil {
		return err
	}
	if err := p.Pacing.validate(); err != nil {
		return err
	}
	return p.Instructions.validate()
}
