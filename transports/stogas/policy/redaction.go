package policy

import "github.com/maximhq/bifrost/transports/stogas/plugins/redaction"

// CompileRedaction builds the matcher of the redactions that apply.
func CompileRedaction(config *Config) (*redaction.Policy, error) {
	var parts []*redaction.Policy
	for _, plugins := range config.pluginParts() {
		if plugins == nil || plugins.Redaction == nil {
			continue
		}
		part, err := plugins.Redaction.Compile()
		if err != nil {
			return nil, err
		}
		parts = append(parts, part)
	}
	return redaction.CombinePolicies(parts)
}
