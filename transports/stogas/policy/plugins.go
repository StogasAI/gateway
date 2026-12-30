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

// ActivePlugins contains the request's selected and decrypted plugin settings.
type ActiveProcessing struct {
	// Config is the request's configuration with the plugins that its keys opened (WithOpened).
	Config    *Config
	Redaction *redaction.Policy
	Export    *exportconfig.Config
	Screening *screeningconfig.Config
}

// TextExtraction returns the text extraction settings of the policy's plugins as one set, which
// gives each file the strongest mode that any of them sets for it, or nil when they set none.
func (c *Config) TextExtraction() TextExtraction { return combineTextExtraction(c.processingParts()) }

// pluginParts are the plugin sections that apply: those that a chain composed, or the policy's own.
func (c *Config) processingParts() []*Processing {
	switch {
	case c == nil:
		return nil
	case len(c.ProcessingSources) == 0 && c.Processing != nil:
		return []*Processing{c.Processing}
	}
	return c.ProcessingSources
}

// combineTextExtraction returns one set that gives each file the strongest mode that the parts
// set for it, or nil when they set none. A part's media type decides for its files in place of
// that part's family, so a key combines what each part gives the key's files, and the set shares
// a single part's settings.
func combineTextExtraction(parts []*Processing) TextExtraction {
	var sets []TextExtraction
	for _, part := range parts {
		if part != nil && part.TextExtraction != nil {
			sets = append(sets, part.TextExtraction)
		}
	}
	switch len(sets) {
	case 0:
		return nil
	case 1:
		return sets[0]
	}
	combined := TextExtraction{}
	for _, keys := range sets {
		for key := range keys {
			if _, done := combined[key]; done {
				continue
			}
			mode := ""
			for _, set := range sets {
				if own, ok := set.set(key); ok {
					mode = strongerTextExtraction(mode, own)
				}
			}
			combined[key] = mode
		}
	}
	return combined
}

// MediaTypes returns the policy's input.mediaTypes, or nil.
func (c *Config) MediaTypes() *MediaTypes {
	if c == nil || c.Input == nil {
		return nil
	}
	return c.Input.MediaTypes
}

// InputCheck names the setting that must read all input text, input.asciiOnly or a
// plugins.redaction that changes or refuses a part of the request, or returns "" when the policy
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
			return "plugins.redaction"
		}
	}
	for _, processing := range c.ActiveEncryptedSections {
		if processing.Units&permissionRedaction != 0 {
			return "plugins.redaction"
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
// policy that holds it: what InputCheck names, or a plugins.screening whose service checks the content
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
	return "plugins.screening", first, found
}

// RedactionOrigin locates the first policy whose readable plugins.redaction changes or refuses text
// in one of parts.
func (c *Config) RedactionOrigin(parts redaction.Parts) (Origin, bool) {
	return c.firstProcessing(func(processing *Processing) bool { return processing.Redaction.Changes(parts) })
}

// firstPlugins locates the first policy whose readable plugins match.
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

// RefusingPlugin is a plugin's setting that refuses a request for what the plugin finds: a redaction
// that refuses its matches, or a check of a screening service. Settings is the digest of the setting.
// A refusal carries it in place of the policy, because equal settings of several policies share one
// matcher and one question.
type RefusingSetting struct {
	Settings [64]byte
	Origin   Origin
}

// RefusingPlugins lists the settings of the plugins that can refuse a request, in the chain's order.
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

// combineReceivers combines what each plugin section names for one plugin, or returns nil when
// none names anything.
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

// SectionsError says which bound of one policy its plugin sections pass
// together and, in a request, names the policy. The reason holds counts and
// no setting, so it is safe to show for encrypted plugins too.
type SectionsError struct {
	Origin Origin
	Scope  Scope
	err    error
}

func (e *SectionsError) Error() string { return e.err.Error() }
func (e *SectionsError) Unwrap() error { return e.err }

// CheckSections bounds what the plugin sections of one policy hold together:
// its own plugins and those of its rules, which one request can match at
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

// redactions are the redactions of a plugin section: its own, and those of its export destinations.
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

// checkPatterns compiles the custom patterns of the section and of its export destinations, with those of
// their exceptions.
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

// WithOpened returns c with the opened plugins of its ActiveEncryptedPlugins,
// in their order, among its plugin sections. Only a gateway reads what an
// encrypted plugin holds, so each policy that opened one is bounded here with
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
