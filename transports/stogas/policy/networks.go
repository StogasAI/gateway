package policy

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Networks limits requests by where they come from. Both lists take
// addresses, CIDR ranges, AS numbers, onion for the clients of the onion
// service, tor for Tor exit relays, and vpn and hosting for the networks of
// VPN and hosting providers.
type Networks struct {
	// Allow, when present, admits only clients in one of its networks.
	Allow []string `json:"allow,omitzero"`
	// Deny refuses clients in its networks.
	Deny []string `json:"deny,omitzero"`

	// allows holds the allow list of each policy, and a client must be in a
	// network of every one. Lists of only addresses and onion intersect into
	// one. A list that names an AS, tor, vpn or hosting stays apart, because
	// those meet a range only through the gateway's tables.
	allows []networkSet
	deny   networkSet
}

// EffectiveNetworks shows composed network lists: the allow lists that a
// client must each be in, and the networks that any policy denies.
type EffectiveNetworks struct {
	Allow [][]string `json:"allow,omitzero"`
	Deny  []string   `json:"deny,omitzero"`
}

// The names that network lists take besides addresses, ranges and AS
// numbers, in the order that a composed list gives them.
var networkNames = []struct {
	name string
	kind networkKinds
}{{"tor", kindTor}, {"vpn", kindVPN}, {"hosting", kindHosting}, {"onion", kindOnion}}

type networkKinds uint8

const (
	kindOnion networkKinds = 1 << iota
	kindTor
	kindVPN
	kindHosting
)

// networkSet is a parsed network list. Its ranges are sorted and none holds
// another, so at most one holds an address: the last that starts at or
// before it.
type networkSet struct {
	ranges []netip.Prefix
	ases   []uint32
	kinds  networkKinds
}

func (n *Networks) validate() error {
	if n == nil {
		return nil
	}
	if n.Allow == nil && n.Deny == nil {
		return configError("access.networks requires allow or deny")
	}
	// An empty deny list replaces a default and refuses nobody. An empty
	// allow list would refuse every client, which enabled already says.
	if n.Allow != nil && len(n.Allow) == 0 {
		return configError("access.networks.allow requires at least one entry")
	}
	allow, err := parseNetworks("allow", n.Allow)
	if err != nil {
		return err
	}
	if n.deny, err = parseNetworks("deny", n.Deny); err != nil {
		return err
	}
	n.allows = nil
	if n.Allow != nil {
		if n.deny.holdsAll(allow) {
			return configError("access.networks.deny holds every network that allow lists")
		}
		n.allows = []networkSet{allow}
	}
	return nil
}

// refusal returns why the lists refuse the client, or Admitted. Address
// ranges decide first, because they need no list of the gateway's.
func (n *Networks) refusal(client Client) Refusal {
	if client.Onion {
		if n.deny.kinds&kindOnion != 0 {
			return RefusedOnion
		}
		for _, allow := range n.allows {
			if allow.kinds&kindOnion == 0 {
				return RefusedOnion
			}
		}
		return Admitted
	}
	address := client.Address
	if !address.IsValid() {
		if len(n.allows) > 0 || len(n.deny.ranges) > 0 || len(n.deny.ases) > 0 || n.deny.kinds != 0 {
			return RefusedAddress
		}
		return Admitted
	}
	if _, denied := networkHolding(n.deny.ranges, address); denied {
		return RefusedAddress
	}
	for _, allow := range n.allows {
		if _, in := networkHolding(allow.ranges, address); !in && allow.named(client) == Admitted {
			return RefusedAddress
		}
	}
	return n.deny.named(client)
}

// named returns the refusal for the first named network of the set that
// holds the client: Tor, then the AS, then vpn and hosting, so that a
// refusal names the narrowest fact.
func (s networkSet) named(client Client) Refusal {
	_, inAS := slices.BinarySearch(s.ases, client.AS)
	for _, fact := range [...]struct {
		listed, holds bool
		refusal       Refusal
	}{
		{s.kinds&kindTor != 0, client.TorExit, RefusedTorExit},
		{len(s.ases) > 0, inAS, RefusedAS},
		{s.kinds&kindVPN != 0, client.VPN, RefusedVPN},
		{s.kinds&kindHosting != 0, client.Hosting, RefusedHosting},
	} {
		if fact.listed && fact.holds {
			return fact.refusal
		}
	}
	return Admitted
}

// holdsAll reports whether the set lists every network of other.
func (s networkSet) holdsAll(other networkSet) bool {
	return len(subtractNetworks(other.ranges, s.ranges)) == 0 && other.kinds&^s.kinds == 0 &&
		!slices.ContainsFunc(other.ases, func(number uint32) bool {
			_, listed := slices.BinarySearch(s.ases, number)
			return !listed
		})
}

// addressesOnly reports whether the set names only addresses and onion, which
// intersect exactly.
func (s networkSet) addressesOnly() bool {
	return len(s.ases) == 0 && s.kinds&^kindOnion == 0
}

func (s networkSet) equal(other networkSet) bool {
	return s.kinds == other.kinds && slices.Equal(s.ranges, other.ranges) && slices.Equal(s.ases, other.ases)
}

// combineNetworks returns the allow lists of every policy and the networks
// that any denies. A chain's lists can hold several hundred thousand entries
// together, so they join in one pass.
func combineNetworks(lists []*Networks) *Networks {
	switch len(lists) {
	case 0:
		return nil
	case 1:
		return lists[0]
	}
	out := &Networks{}
	var ranges []netip.Prefix
	var ases []uint32
	var addresses *networkSet
	denies := false
	for _, list := range lists {
		ranges = append(ranges, list.deny.ranges...)
		ases = append(ases, list.deny.ases...)
		out.deny.kinds |= list.deny.kinds
		denies = denies || list.Deny != nil
		for _, allow := range list.allows {
			switch {
			case !allow.addressesOnly():
				if !slices.ContainsFunc(out.allows, allow.equal) {
					out.allows = append(out.allows, allow)
				}
			case addresses == nil:
				addresses = &allow
			default:
				addresses = &networkSet{ranges: intersectNetworks(addresses.ranges, allow.ranges), kinds: addresses.kinds & allow.kinds}
			}
		}
	}
	if addresses != nil {
		out.allows = append([]networkSet{*addresses}, out.allows...)
	}
	slices.Sort(ases)
	out.deny.ranges, out.deny.ases = disjointNetworks(ranges), slices.Compact(ases)
	// Deny stays nil where no policy set one, so the effective policy shows
	// only lists that policies set.
	if denies {
		out.Deny = out.deny.strings()
	}
	return out
}

// Effective returns the lists as the effective policy shows them.
func (n *Networks) Effective() *EffectiveNetworks {
	if n == nil {
		return nil
	}
	out := &EffectiveNetworks{}
	for _, allow := range n.allows {
		out.Allow = append(out.Allow, allow.strings())
	}
	if n.Deny != nil {
		out.Deny = n.deny.strings()
	}
	return out
}

func (s networkSet) strings() []string {
	out := make([]string, 0, len(s.ranges)+len(s.ases)+len(networkNames))
	for _, network := range s.ranges {
		out = append(out, network.String())
	}
	for _, number := range s.ases {
		out = append(out, "AS"+strconv.FormatUint(uint64(number), 10))
	}
	for _, named := range networkNames {
		if s.kinds&named.kind != 0 {
			out = append(out, named.name)
		}
	}
	return out
}

// parseNetworks reads a network list. A range must name its first address,
// and an IPv4 network takes its IPv4 form, because the gateway reads an IPv4
// client in that form. An AS number takes the form AS64496.
func parseNetworks(list string, entries []string) (networkSet, error) {
	var set networkSet
	ases, ranges := map[uint32]bool{}, map[netip.Prefix]bool{}
	for _, entry := range entries {
		number, isAS := parseAS(entry)
		kind := networkKinds(0)
		for _, named := range networkNames {
			if entry == named.name {
				kind = named.kind
			}
		}
		if isAS && ases[number] || set.kinds&kind != 0 {
			return networkSet{}, configError("access.networks.%s lists %s twice", list, entry)
		}
		if isAS {
			set.ases, ases[number] = append(set.ases, number), true
			continue
		}
		if kind != 0 {
			set.kinds |= kind
			continue
		}
		network, err := parseNetwork(list, entry)
		if err != nil {
			return networkSet{}, err
		}
		if ranges[network] {
			return networkSet{}, configError("access.networks.%s lists %s twice", list, network)
		}
		set.ranges, ranges[network] = append(set.ranges, network), true
	}
	slices.Sort(set.ases)
	set.ranges = disjointNetworks(set.ranges)
	return set, nil
}

func parseNetwork(list, entry string) (netip.Prefix, error) {
	var network netip.Prefix
	if strings.Contains(entry, "/") {
		parsed, err := netip.ParsePrefix(entry)
		if err != nil {
			return netip.Prefix{}, invalidNetwork(list, entry)
		}
		network = parsed
	} else {
		address, err := netip.ParseAddr(entry)
		if err != nil || address.Zone() != "" {
			return netip.Prefix{}, invalidNetwork(list, entry)
		}
		network = netip.PrefixFrom(address, address.BitLen())
	}
	if network.Addr().Is4In6() {
		return netip.Prefix{}, configError("access.networks.%s has %q, which must use its IPv4 form", list, entry)
	}
	if network != network.Masked() {
		return netip.Prefix{}, configError("access.networks.%s has %q, which must start at %s", list, entry, network.Masked())
	}
	return network, nil
}

func invalidNetwork(list, entry string) error {
	return configError("access.networks.%s has %q, which is not an IP address, CIDR range, AS number, onion, tor, vpn or hosting", list, entry)
}

// parseAS reads an AS number in the form AS64496. AS0 is reserved, and no
// number has a leading zero.
func parseAS(entry string) (uint32, bool) {
	digits, ok := strings.CutPrefix(entry, "AS")
	if !ok || digits == "" || digits[0] == '0' {
		return 0, false
	}
	number, err := strconv.ParseUint(digits, 10, 32)
	return uint32(number), err == nil
}

// disjointNetworks sorts networks and drops each one inside another. Two CIDR
// ranges either nest or do not overlap.
func disjointNetworks(networks []netip.Prefix) []netip.Prefix {
	slices.SortFunc(networks, func(a, b netip.Prefix) int {
		if order := a.Addr().Compare(b.Addr()); order != 0 {
			return order
		}
		return a.Bits() - b.Bits()
	})
	out := networks[:0]
	for _, network := range networks {
		if len(out) == 0 || !out[len(out)-1].Overlaps(network) {
			out = append(out, network)
		}
	}
	return slices.Clip(out)
}

// networkHolding returns the network of disjoint, sorted networks that holds
// address.
func networkHolding(networks []netip.Prefix, address netip.Addr) (netip.Prefix, bool) {
	index, found := slices.BinarySearchFunc(networks, address, func(network netip.Prefix, address netip.Addr) int {
		return network.Addr().Compare(address)
	})
	if found {
		return networks[index], true
	}
	if index > 0 && networks[index-1].Contains(address) {
		return networks[index-1], true
	}
	return netip.Prefix{}, false
}

// intersectNetworks returns the addresses in both disjoint, sorted lists: each
// range of one list that lies inside a range of the other.
func intersectNetworks(a, b []netip.Prefix) []netip.Prefix {
	out := []netip.Prefix{}
	for _, pair := range [2][2][]netip.Prefix{{a, b}, {b, a}} {
		for _, network := range pair[0] {
			if outer, ok := networkHolding(pair[1], network.Addr()); ok && outer.Bits() <= network.Bits() {
				out = append(out, network)
			}
		}
	}
	return disjointNetworks(out)
}

// subtractNetworks returns the ranges of a that no range of b holds. A range
// of b inside one of a leaves that one, since part of it stays.
func subtractNetworks(a, b []netip.Prefix) []netip.Prefix {
	out := []netip.Prefix{}
	for _, network := range a {
		if outer, ok := networkHolding(b, network.Addr()); !ok || outer.Bits() > network.Bits() {
			out = append(out, network)
		}
	}
	return out
}
