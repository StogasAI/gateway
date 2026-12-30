package policy

import (
	"cmp"
	"mime"
	"slices"
	"sort"
	"strings"
	_ "time/tzdata"
)

type Input struct {
	ASCIIOnly  bool        `json:"asciiOnly,omitzero"`
	MediaTypes *MediaTypes `json:"mediaTypes,omitempty"`
}

// MaxMediaTypes is how many entries a media type list holds.
const MaxMediaTypes = 64

// MediaTypes limits attachments by media type. An entry is a media type, such as image/png, or
// every type of a class, such as image/*.
type MediaTypes struct {
	// Allow, when present, admits only attachments of its types: an empty list admits none.
	Allow []string `json:"allow,omitzero"`
	// Deny refuses attachments of its types.
	Deny []string `json:"deny,omitzero"`
}

func (in *Input) validate() error {
	if in == nil || in.MediaTypes == nil {
		return nil
	}
	types := in.MediaTypes
	if types.Allow == nil && types.Deny == nil {
		return configError("input.mediaTypes requires allow or deny")
	}
	for _, list := range []struct {
		name   string
		values []string
	}{{"allow", types.Allow}, {"deny", types.Deny}} {
		if len(list.values) > MaxMediaTypes {
			return configError("input.mediaTypes.%s lists at most %d types", list.name, MaxMediaTypes)
		}
		seen := map[string]bool{}
		for _, value := range list.values {
			if !validMediaTypePattern(value) {
				return configError("input.mediaTypes.%s has %q, which is not a lowercase media type such as image/png or class such as image/*", list.name, value)
			}
			if seen[value] {
				return configError("input.mediaTypes.%s lists %q twice", list.name, value)
			}
			seen[value] = true
		}
	}
	return nil
}

func validMediaTypePattern(value string) bool {
	class, subtype, ok := strings.Cut(value, "/")
	if !ok || len(value) > 255 || value != strings.ToLower(value) || class == "*" {
		return false
	}
	if subtype == "*" {
		value = class + "/x"
	}
	parsed, params, err := mime.ParseMediaType(value)
	return err == nil && len(params) == 0 && parsed == value
}

// mediaTypeMatches reports whether a type or class pattern takes value, which may itself be a
// class such as image/*.
func mediaTypeMatches(pattern, value string) bool {
	return pattern == value || strings.HasSuffix(pattern, "/*") && !strings.HasSuffix(value, "/*") && strings.HasPrefix(value, strings.TrimSuffix(pattern, "*"))
}

// combine returns the checks of both sections: ASCII where either requires it, and the media types of
// both. units are those that other may set.
func (in *Input) combine(other *Input, units Permission) *Input {
	if other == nil {
		return in
	}
	combined := Input{}
	if in != nil {
		combined = *in
	}
	combined.ASCIIOnly = combined.ASCIIOnly || other.ASCIIOnly && units&permissionASCIIOnly != 0
	if units&permissionMediaTypes != 0 {
		combined.MediaTypes = combined.MediaTypes.combine(other.MediaTypes)
	}
	if combined == (Input{}) {
		return in
	}
	return &combined
}

// combine returns the types that both lists allow and the types that either denies.
func (m *MediaTypes) combine(other *MediaTypes) *MediaTypes {
	if m == nil || other == nil {
		return cmp.Or(m, other)
	}
	combined := &MediaTypes{Allow: m.Allow, Deny: sortedUnion(m.Deny, other.Deny)}
	switch {
	case m.Allow == nil:
		combined.Allow = other.Allow
	case other.Allow != nil:
		combined.Allow = []string{}
		for _, x := range m.Allow {
			for _, y := range other.Allow {
				switch {
				case mediaTypeMatches(x, y):
					combined.Allow = append(combined.Allow, y)
				case mediaTypeMatches(y, x):
					combined.Allow = append(combined.Allow, x)
				}
			}
		}
		combined.Allow = sortedUnion(combined.Allow, nil)
	}
	return combined
}

func sortedUnion(a, b []string) []string {
	if a == nil && b == nil {
		return nil
	}
	out := append(append([]string{}, a...), b...)
	sort.Strings(out)
	return slices.Compact(out)
}

// Refuses reports whether the media types refuse an attachment whose class, such as image, and
// full type, such as image/png, are known as far as they are: an empty type is unknown. An
// attachment whose type is unknown is refused wherever its type could decide.
func (m *MediaTypes) Refuses(class, value string) bool {
	if m == nil {
		return false
	}
	could := func(pattern string) bool {
		switch {
		case value != "":
			return mediaTypeMatches(pattern, value)
		case class != "":
			return strings.HasPrefix(pattern, class+"/")
		}
		return true
	}
	if slices.ContainsFunc(m.Deny, could) {
		return true
	}
	if m.Allow == nil {
		return false
	}
	for _, pattern := range m.Allow {
		if value != "" && mediaTypeMatches(pattern, value) || value == "" && class != "" && pattern == class+"/*" {
			return false
		}
	}
	return true
}

// MediaTypes returns the policy's input.mediaTypes, or nil.
func (c *Config) MediaTypes() *MediaTypes {
	if c == nil || c.Input == nil {
		return nil
	}
	return c.Input.MediaTypes
}
