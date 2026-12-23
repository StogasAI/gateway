package policy

import "github.com/maximhq/bifrost/transports/stogas/plugins/redaction"

func CompileRedaction(config *Config) (*redaction.Policy, error) {
	if config != nil && len(config.PluginSources) > 0 {
		parts := make([]*redaction.Policy, 0, len(config.PluginSources))
		for _, plugins := range config.PluginSources {
			// Export and text extraction compile to no matcher.
			if plugins == nil || plugins.Redaction == nil {
				continue
			}
			part, err := CompileRedaction(&Config{Plugins: plugins})
			if err != nil {
				return nil, err
			}
			parts = append(parts, part)
		}
		if len(parts) > 0 {
			return redaction.CombinePolicies(parts)
		}
		return redaction.CompilePolicy(redaction.Options{})
	}
	var patterns []redaction.Pattern
	var custom []redaction.CustomPattern
	var literals []redaction.Literal
	options := redaction.Options{Parts: redaction.RequestParts}
	if config != nil && config.Plugins != nil && config.Plugins.Redaction != nil {
		var err error
		if options.Parts, options.Action, err = config.Plugins.Redaction.scope(); err != nil {
			return nil, err
		}
		options.Settings = config.Plugins.RedactionDigest()
		literals = config.Plugins.Redaction.Literals
		for _, preset := range config.Plugins.Redaction.Presets {
			patterns = append(patterns, redaction.Pattern(preset))
		}
		for _, expression := range config.Plugins.Redaction.CustomPatterns {
			custom = append(custom, redaction.CustomPattern{Expression: expression})
		}
	}
	options.Patterns, options.CustomPatterns, options.Literals = patterns, custom, literals
	return redaction.CompilePolicy(options)
}
