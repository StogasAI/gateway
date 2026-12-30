package policy

import (
	"cmp"
	"slices"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

// Output caps what a call can write, on every request that the policy applies to: one that asks for more, or for
// nothing where its deployment would do more, runs at the cap. A client such as Codex states no limit and cannot be
// told to, so a filter on what a request asks for would refuse each of its requests. The record of the call names what
// a cap lowered.
type Output struct {
	// MaxTokens is the most output tokens of a call.
	MaxTokens *int `json:"maxTokens,omitempty"`
	// MaxReasoningEffort is the highest effort of ReasoningEfforts that a call reasons with. A model without one so
	// low reasons with its lowest, and one without efforts as its author set it.
	MaxReasoningEffort string `json:"maxReasoningEffort,omitempty"`
	// OnExceed says what becomes of a request that itself asks for more than a cap. One that states nothing runs at
	// the cap in either mode.
	OnExceed string `json:"onExceed,omitempty"`
}

// The values of OnExceed. The first is the default.
const (
	OnExceedLower  = "lower"
	OnExceedRefuse = "refuse"
)

// maxOutputTokens is the largest integer that JSON holds exactly in every language.
const maxOutputTokens = 1<<53 - 1

// OutputCaps returns the caps of the policies, or nil where none sets one.
func (c *Config) OutputCaps() *Output {
	if c == nil {
		return nil
	}
	return c.Output
}

// Refuses reports whether a request that asks for more than a cap gets an error instead of the cap.
func (o *Output) Refuses() bool { return o != nil && o.OnExceed == OnExceedRefuse }

// MaxTokensOrigin locates the policy that sets the composed output.maxTokens.
func (c *Config) MaxTokensOrigin() (Origin, bool) {
	return c.first(permissionMaxTokens, func(source *Source, _ Permission) bool {
		own := source.Config.Output
		return own != nil && own.MaxTokens != nil && *own.MaxTokens == *c.Output.MaxTokens
	})
}

// MaxReasoningEffortOrigin locates the policy that sets the composed output.maxReasoningEffort.
func (c *Config) MaxReasoningEffortOrigin() (Origin, bool) {
	return c.first(permissionMaxReasoningEffort, func(source *Source, _ Permission) bool {
		return source.Config.Output != nil && source.Config.Output.MaxReasoningEffort == c.Output.MaxReasoningEffort
	})
}

func (o *Output) validate() error {
	if o == nil {
		return nil
	}
	switch {
	case o.MaxTokens != nil && *o.MaxTokens < 1:
		return setting.At("maxTokens", "Use a whole number of at least 1")
	case o.MaxTokens != nil && *o.MaxTokens > maxOutputTokens:
		return setting.At("maxTokens", "Use a smaller number")
	}
	return cmp.Or(
		setting.Choice("maxReasoningEffort", o.MaxReasoningEffort, ReasoningEfforts...),
		setting.Choice("onExceed", o.OnExceed, OnExceedLower, OnExceedRefuse),
	)
}

// combine joins two policies' caps, of which the lower of each kind holds, and a request is refused where either
// refuses it. units are those that other sets.
func (o *Output) combine(other *Output, units Permission) *Output {
	if other == nil || units&outputUnits == 0 {
		return o
	}
	combined := Output{}
	if o != nil {
		combined = *o
	}
	if most := other.MaxTokens; units&permissionMaxTokens != 0 && most != nil && (combined.MaxTokens == nil || *most < *combined.MaxTokens) {
		combined.MaxTokens = most
	}
	if effort := other.MaxReasoningEffort; units&permissionMaxReasoningEffort != 0 && effort != "" &&
		(combined.MaxReasoningEffort == "" || slices.Index(ReasoningEfforts, effort) < slices.Index(ReasoningEfforts, combined.MaxReasoningEffort)) {
		combined.MaxReasoningEffort = effort
	}
	if mode := other.OnExceed; units&permissionOnExceed != 0 && mode != "" && combined.OnExceed != OnExceedRefuse {
		combined.OnExceed = mode
	}
	if combined == (Output{}) {
		return o
	}
	return &combined
}
