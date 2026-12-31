package policy

import "slices"

// Padding modes. The gateway pads what it sends for a request, so that an observer of the network
// cannot read the words of a reply from the sizes of its parts. Off turns that off. On is what
// applies anyway, and keeps every other policy and the request itself from turning it off.
const (
	PaddingOff = "off"
	PaddingOn  = "on"
)

var paddingModes = []string{PaddingOff, PaddingOn}

// Padding returns the mode that the policies of a request set, or "" where none sets one. On wins, so
// no key turns off what its organization requires.
func (c *Config) Padding() string { return combinePadding(c.processingParts()) }

func combinePadding(parts []*Processing) string {
	return strongestMode(paddingModes, parts, func(part *Processing) string { return part.Padding })
}

// strongestMode returns the mode that comes last in modes among those that the parts set, or "" where
// none sets one.
func strongestMode(modes []string, parts []*Processing, of func(*Processing) string) string {
	strongest := -1
	for _, part := range parts {
		if part != nil {
			strongest = max(strongest, slices.Index(modes, of(part)))
		}
	}
	if strongest < 0 {
		return ""
	}
	return modes[strongest]
}
