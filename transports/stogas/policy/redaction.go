package policy

import "github.com/maximhq/bifrost/transports/stogas/processing/redaction"

// CompileRedaction builds the matcher of the redactions that apply.
func CompileRedaction(config *Config) (*redaction.Policy, error) {
	var parts []*redaction.Policy
	for _, processing := range config.processingParts() {
		if processing == nil || processing.Redaction == nil {
			continue
		}
		part, err := processing.Redaction.Compile()
		if err != nil {
			return nil, err
		}
		parts = append(parts, part)
	}
	return redaction.CombinePolicies(parts)
}
