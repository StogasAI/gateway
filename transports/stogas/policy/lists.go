package policy

import (
	"slices"
	"strings"
)

// Lists admits a value that allow, when present, lists and that deny does not.
// Countries, connection modes, key exchanges, authentication methods and
// workload issuers use them. A composed config holds the values that every
// policy allows, so an empty allow list admits none, and the values that any
// policy denies.
type Lists struct {
	Allow []string `json:"allow,omitzero"`
	Deny  []string `json:"deny,omitzero"`
	// sorted marks lists that validation or composition put in order, so a
	// lookup searches them instead of reading every value.
	sorted bool
}

// validate checks the lists of a setting, whose entries are each a noun that
// valid accepts and that expected describes. An empty deny list replaces a
// default and refuses nothing, and a deny list of every value, as a default,
// refuses until a nearer scope sets its own lists. An allow list that admits
// nothing would refuse every request, which disabling the resource already
// says. Valid lists are left sorted.
func (l *Lists) validate(setting, noun, expected string, valid func(string) bool) error {
	if l == nil {
		return nil
	}
	if l.Allow == nil && l.Deny == nil {
		return configError("%s requires allow or deny", setting)
	}
	if l.Allow != nil && len(l.Allow) == 0 {
		return configError("%s.allow requires at least one %s", setting, noun)
	}
	for _, list := range [2]struct {
		name   string
		values []string
	}{{"allow", l.Allow}, {"deny", l.Deny}} {
		for _, value := range list.values {
			if !valid(value) {
				return configError("%s.%s has %q, which is not %s", setting, list.name, value, expected)
			}
		}
		// A list holds up to a whole source of values, so order finds a repeat
		// without comparing every pair.
		slices.Sort(list.values)
		for index := 1; index < len(list.values); index++ {
			if list.values[index] == list.values[index-1] {
				return configError("%s.%s lists %s twice", setting, list.name, list.values[index])
			}
		}
	}
	l.sorted = true
	if l.Allow != nil && !slices.ContainsFunc(l.Allow, l.admits) {
		return configError("%s.deny holds every %s that allow lists", setting, noun)
	}
	return nil
}

// admits reports whether the lists accept value. Absent lists accept every
// value, and a country of a client in none is empty.
func (l *Lists) admits(value string) bool {
	return l == nil || (l.Allow == nil || l.holds(l.Allow, value)) && !l.holds(l.Deny, value)
}

func (l *Lists) holds(list []string, value string) bool {
	if l.sorted {
		_, found := slices.BinarySearch(list, value)
		return found
	}
	return slices.Contains(list, value)
}

// inOrder returns the lists sorted, which every compiled source's lists are.
// An empty allow list, which admits nothing, stays one.
func (l *Lists) inOrder() *Lists {
	if l.sorted {
		return l
	}
	out := &Lists{Allow: slices.Clone(l.Allow), Deny: slices.Clone(l.Deny), sorted: true}
	slices.Sort(out.Allow)
	slices.Sort(out.Deny)
	return out
}

// combineLists returns the values that every list allows and the values that
// any denies, in order. A chain's lists can hold several hundred thousand
// values together, so they join in one pass.
func combineLists(lists []*Lists) *Lists {
	switch len(lists) {
	case 0:
		return nil
	case 1:
		return lists[0]
	}
	out := &Lists{sorted: true}
	for _, list := range lists {
		list = list.inOrder()
		if list.Deny != nil {
			out.Deny = append(out.Deny, list.Deny...)
		}
		switch {
		case list.Allow == nil:
		case out.Allow == nil:
			out.Allow = list.Allow
		default:
			shared := []string{}
			for i, j := 0, 0; i < len(out.Allow) && j < len(list.Allow); {
				switch order := strings.Compare(out.Allow[i], list.Allow[j]); {
				case order < 0:
					i++
				case order > 0:
					j++
				default:
					shared = append(shared, out.Allow[i])
					i, j = i+1, j+1
				}
			}
			out.Allow = shared
		}
	}
	if out.Deny != nil {
		slices.Sort(out.Deny)
		out.Deny = slices.Compact(out.Deny)
	}
	return out
}
