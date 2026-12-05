package policy

// Padding hides sizes and timing that an observer of the network reads from encrypted
// traffic. It changes no event and no JSON value, so receipts, exports, token counts and
// charges are those of a request without it.
type Padding struct {
	// Response sends each reply, and each write of a stream, in whole blocks.
	Response bool `json:"response,omitzero"`
	// ProviderRequest sends the body of each provider request in whole blocks.
	ProviderRequest bool `json:"providerRequest,omitzero"`
	// IntervalMilliseconds sends the events of a stream together once in each interval, so the
	// time between two writes does not show when a token arrived.
	IntervalMilliseconds int `json:"intervalMilliseconds,omitzero"`
}

// The interval is long enough to hold several tokens of a fast model and short enough that
// a reader still sees the answer grow.
const (
	minPaddingIntervalMilliseconds = 50
	maxPaddingIntervalMilliseconds = 2000
)

// Padding returns what the policy's plugins pad: each part that any of them turns on, and the
// longest interval. A policy that leaves a part off removes nothing, so no key turns off what
// its organization requires.
func (c *Config) Padding() Padding {
	if c == nil {
		return Padding{}
	}
	parts := c.PluginSources
	if len(parts) == 0 && c.Plugins != nil {
		parts = []*Plugins{c.Plugins}
	}
	if padding := combinePadding(parts); padding != nil {
		return *padding
	}
	return Padding{}
}

// combinePadding returns the padding that the parts set together, or nil where none sets any.
func combinePadding(parts []*Plugins) *Padding {
	var out *Padding
	for _, part := range parts {
		if part == nil || part.Padding == nil {
			continue
		}
		if out == nil {
			out = &Padding{}
		}
		out.Response = out.Response || part.Padding.Response
		out.ProviderRequest = out.ProviderRequest || part.Padding.ProviderRequest
		out.IntervalMilliseconds = max(out.IntervalMilliseconds, part.Padding.IntervalMilliseconds)
	}
	return out
}

func (p *Padding) validate() error {
	if p != nil && p.IntervalMilliseconds != 0 &&
		(p.IntervalMilliseconds < minPaddingIntervalMilliseconds || p.IntervalMilliseconds > maxPaddingIntervalMilliseconds) {
		return configError("plugins.padding.intervalMilliseconds must be from %d to %d", minPaddingIntervalMilliseconds, maxPaddingIntervalMilliseconds)
	}
	return nil
}
