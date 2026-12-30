package policy

// Pacing sends each stream of a policy's requests at one steady rate, so an observer of the network
// reads nothing from the times and sizes of its parts. Everything that the gateway sends is padded
// without a setting; a rate delays tokens, so it is a choice. It changes no event, so receipts,
// exports, token counts and charges are those of a stream without it.
type Pacing struct {
	// IntervalMilliseconds is the time between two writes of a stream.
	IntervalMilliseconds int `json:"intervalMilliseconds,omitzero"`
}

// The interval is long enough to hold several tokens of a fast model and short enough that
// a reader still sees the answer grow.
const (
	minPacingIntervalMilliseconds = 50
	maxPacingIntervalMilliseconds = 2000
)

// Pacing returns the longest interval that any of the policy's plugins set. A policy that leaves
// it out removes nothing, so no key turns off what its organization requires.
func (c *Config) Pacing() Pacing {
	if c == nil {
		return Pacing{}
	}
	parts := c.ProcessingSources
	if len(parts) == 0 && c.Processing != nil {
		parts = []*Processing{c.Processing}
	}
	if pacing := combinePacing(parts); pacing != nil {
		return *pacing
	}
	return Pacing{}
}

// combinePacing returns the pacing that the parts set together, or nil where none sets any.
func combinePacing(parts []*Processing) *Pacing {
	var out *Pacing
	for _, part := range parts {
		if part == nil || part.Pacing == nil {
			continue
		}
		if out == nil {
			out = &Pacing{}
		}
		out.IntervalMilliseconds = max(out.IntervalMilliseconds, part.Pacing.IntervalMilliseconds)
	}
	return out
}

func (p *Pacing) validate() error {
	if p != nil && p.IntervalMilliseconds != 0 &&
		(p.IntervalMilliseconds < minPacingIntervalMilliseconds || p.IntervalMilliseconds > maxPacingIntervalMilliseconds) {
		return errPacingInterval
	}
	return nil
}

var errPacingInterval = configError("plugins.pacing.intervalMilliseconds must be from %d to %d", minPacingIntervalMilliseconds, maxPacingIntervalMilliseconds)
