package policy

import (
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/location"
)

// How the client reached the gateway: ordinary TLS, TLS with the gateway's
// attestation evidence, or an end-to-end encrypted session. Request logs name
// the same modes.
const (
	TransportHTTPS       = "https"
	TransportAttestedTLS = "attested_tls"
	TransportE2EE        = "e2ee"
)

var transports = []string{TransportHTTPS, TransportAttestedTLS, TransportE2EE}

// The key exchanges that protect a request on its way to the gateway. Ordinary
// HTTPS and attested TLS take the name of their TLS group, and an end-to-end
// encrypted session takes the name that the SDK gives its setup. Request logs
// name the same key exchanges.
const (
	KeyExchangeSecP384r1MLKEM1024            = "secp384r1mlkem1024"
	KeyExchangeX25519MLKEM768                = "x25519mlkem768"
	KeyExchangeSecP256r1MLKEM768             = "secp256r1mlkem768"
	KeyExchangeSecP384r1                     = "secp384r1"
	KeyExchangeMLKEM1024P384                 = "mlkem1024-p384"
	KeyExchangeMLKEM1024P384FrodoKEM1344X448 = "mlkem1024-p384-frodokem-1344-x448"
)

// keyExchanges lists them as errors do: the hybrid TLS groups, the classical
// one, then the session setups.
var keyExchanges = []string{
	KeyExchangeSecP384r1MLKEM1024, KeyExchangeX25519MLKEM768, KeyExchangeSecP256r1MLKEM768,
	KeyExchangeSecP384r1,
	KeyExchangeMLKEM1024P384, KeyExchangeMLKEM1024P384FrodoKEM1344X448,
}

// transportKeyExchanges lists the key exchanges that each connection mode can
// have, the one that most clients use first.
var transportKeyExchanges = map[string][]string{
	TransportHTTPS:       {KeyExchangeX25519MLKEM768, KeyExchangeSecP384r1MLKEM1024, KeyExchangeSecP256r1MLKEM768, KeyExchangeSecP384r1},
	TransportAttestedTLS: {KeyExchangeSecP384r1MLKEM1024},
	TransportE2EE:        {KeyExchangeMLKEM1024P384, KeyExchangeMLKEM1024P384FrodoKEM1344X448},
}

// How a request proved that it may use its key: the key's secret, the token of
// one of the key's workload identities, or the token of a member's dashboard
// session, which the Playground sends. Request logs name the same methods.
const (
	AuthenticationSecret    = "secret"
	AuthenticationWorkload  = "workload"
	AuthenticationDashboard = "dashboard"
)

var authentications = []string{AuthenticationSecret, AuthenticationWorkload, AuthenticationDashboard}

// The kind of key that sends a request: a member's own key or a service key. A key keeps its kind,
// and request logs state it through the member folder that only a member key has.
const (
	KeyKindMember  = "member"
	KeyKindService = "service"
)

// maxIssuerLength is the longest issuer that a workload identity takes.
const maxIssuerLength = 512

// workloadIssuer reports whether value is an issuer that a workload identity
// can name: an https URL of printable ASCII without credentials, a query or a
// fragment, which tokens state exactly as written. Control's identities follow
// the same rule.
func workloadIssuer(value string) bool {
	rest, ok := strings.CutPrefix(value, "https://")
	if !ok || len(value) > maxIssuerLength || rest == "" || rest[0] == '/' {
		return false
	}
	for i := range len(rest) {
		if c := rest[i]; c <= ' ' || c > '~' || c == '?' || c == '#' || c == '@' {
			return false
		}
	}
	parsed, err := url.Parse(value)
	return err == nil && parsed.Host != ""
}

// Lists admits a value that allow, when present, lists and that deny does not.
// Countries, connection modes, key exchanges, authentication methods, workload
// issuers and each kind of catalog ID use them. A composed
// config holds the values that every policy allows, so an empty allow list
// admits none, and the values that any policy denies.
type Lists struct {
	Allow []string `json:"allow,omitzero"`
	Deny  []string `json:"deny,omitzero"`
	// sorted marks lists that validation or composition put in order, so a
	// lookup searches them instead of reading every value.
	sorted bool
	// resolved holds a list of catalog IDs with its names read by a
	// catalog's Names. Validation sets it on a policy's own catalog lists.
	resolved *namedLists
	// parts holds the policies' own lists that combined into these, which a
	// catalog's names read one by one.
	parts []*Lists
}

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

// Client is where a request came from, with what the gateway's network lists
// say about its address.
type Client struct {
	// Address is invalid for a client of the onion service, which reaches the
	// gateway through its relay and has no address of its own.
	Address netip.Addr
	Onion   bool
	// Country is the ISO 3166-1 code of the address, or empty.
	Country string
	// AS is the number of the autonomous system that announces the address,
	// or 0.
	AS uint32
	// TorExit is an address of a Tor exit relay. VPN and Hosting are
	// addresses of the networks of VPN providers and of hosting providers.
	// The gateway takes requests only once every list has loaded, so each fact
	// is known.
	TorExit, VPN, Hosting bool
}

// Arrival is how a request reached the gateway and proved its key. Access lists
// check each fact, and conditions read those that the request's record states:
// all but the client's address and networks and the workload issuer.
type Arrival struct {
	// Client is where the request came from: the address that the load
	// balancer's PROXY header states, with what the gateway's lists say about
	// it, or the onion service.
	Client Client
	// Transport is the connection mode that the request arrived over.
	Transport string
	// KeyExchange is the key exchange of that connection, or of the session of
	// an end-to-end encrypted request.
	KeyExchange string
	// Authentication is how the request proved that it may use its key, and
	// WorkloadIssuer the issuer of its workload identity when it used one.
	Authentication string
	WorkloadIssuer string
}

// Facts gives the facts of the arrival that Stating takes, by the same names.
func (a Arrival) Facts() map[string]string {
	return map[string]string{
		"authentication": a.Authentication, "clientCountry": a.Client.RecordedCountry(),
		"keyExchange": a.KeyExchange, "transport": a.Transport,
	}
}

// Stating returns the arrival with the given facts in place of its own, each by
// the name of the request field that reads it, and the access lists that check
// them. A connection mode brings a key exchange that it can have, and a key
// exchange brings a mode that can have it. It reports false for a fact or a
// value that no request has, and for a mode and a key exchange that no request
// has together.
func (a Arrival) Stating(facts map[string]string) (Arrival, Permission, bool) {
	var lists Permission
	for name, value := range facts {
		if !ValidFieldValue("request."+name, value) {
			return a, 0, false
		}
		switch name {
		case "authentication":
			a.Authentication, lists = value, lists|permissionAuthentication
		case "clientCountry":
			a.Client, lists = Client{Country: value}, lists|permissionCountries
			if value == location.Unknown {
				a.Client.Country = ""
			}
		case "keyExchange":
			a.KeyExchange, lists = value, lists|permissionKeyExchanges
		case "transport":
			a.Transport, lists = value, lists|permissionTransports
		default:
			return a, 0, false
		}
	}
	if slices.Contains(transportKeyExchanges[a.Transport], a.KeyExchange) {
		return a, lists, true
	}
	switch lists & (permissionTransports | permissionKeyExchanges) {
	case permissionTransports:
		a.KeyExchange = transportKeyExchanges[a.Transport][0]
	case permissionKeyExchanges:
		a.Transport = transports[slices.IndexFunc(transports, func(mode string) bool {
			return slices.Contains(transportKeyExchanges[mode], a.KeyExchange)
		})]
	case permissionTransports | permissionKeyExchanges:
		return a, 0, false
	}
	return a, lists, true
}

// RecordedCountry is the client's country as a request record names it: a
// country of the catalog, or location.Unknown for the clients that no entry of
// access.countries holds, which are an onion client, an address that the
// country list places nowhere and a code that this gateway's catalog lacks.
// A record so names only locations of the catalog.
func (c Client) RecordedCountry() string {
	if countryCode(c.Country) {
		return c.Country
	}
	return location.Unknown
}

// Within lists the client's recorded country and every region that covers it,
// in order, as access.countries names them. A client in no country is within
// unknown alone.
func (c Client) Within() []string {
	if places := countryWithin[c.Country]; places != nil {
		return places
	}
	return unknownCountry
}

var unknownCountry = []string{location.Unknown}

// Refusal says why the access lists of a policy refuse a client.
type Refusal uint8

const (
	Admitted Refusal = iota
	// RefusedAddress refuses an address outside every allowed network or
	// inside a denied one, and a client whose address the gateway could not
	// read.
	RefusedAddress
	RefusedOnion
	RefusedAS
	RefusedTorExit
	RefusedVPN
	RefusedHosting
	RefusedCountry
)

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

// The access lists that check an arrival, each a unit of policy settings.
const (
	AccessNetworks        = permissionNetworks
	AccessCountries       = permissionCountries
	AccessTransports      = permissionTransports
	AccessKeyExchanges    = permissionKeyExchanges
	AccessAuthentication  = permissionAuthentication
	AccessWorkloadIssuers = permissionWorkloadIssuers
	AccessLists           = accessUnits &^ permissionSchedule
)

// Refuses returns the first of the given access lists of the policies that
// refuses the arrival, or 0 when they all admit it. For a network or a country
// it also returns why.
func (c *Config) Refuses(arrival Arrival, lists Permission) (Permission, Refusal) {
	if c == nil {
		return 0, Admitted
	}
	return c.Access.refuses(arrival, lists)
}

// CheckedFacts names the facts of an arrival that the access lists of the
// policies check, as Stating takes them.
func (c *Config) CheckedFacts() []string {
	if c == nil || c.Access == nil {
		return nil
	}
	var facts []string
	for _, list := range []struct {
		fact string
		set  *Lists
	}{{"authentication", c.Access.Authentication}, {"clientCountry", c.Access.Countries}, {"keyExchange", c.Access.KeyExchanges}, {"transport", c.Access.Transports}} {
		if list.set != nil {
			facts = append(facts, list.fact)
		}
	}
	return facts
}

func (a *Access) refuses(arrival Arrival, lists Permission) (Permission, Refusal) {
	if a == nil {
		return 0, Admitted
	}
	if a.Networks != nil && lists&permissionNetworks != 0 {
		if refusal := a.Networks.refusal(arrival.Client); refusal != Admitted {
			return permissionNetworks, refusal
		}
	}
	switch {
	case lists&permissionCountries != 0 && !a.Countries.admits(arrival.Client.Country):
		return permissionCountries, RefusedCountry
	case lists&permissionTransports != 0 && !a.Transports.admits(arrival.Transport):
		return permissionTransports, Admitted
	case lists&permissionKeyExchanges != 0 && !a.KeyExchanges.admits(arrival.KeyExchange):
		return permissionKeyExchanges, Admitted
	case lists&permissionAuthentication != 0 && !a.Authentication.admits(arrival.Authentication):
		return permissionAuthentication, Admitted
	// Only a workload identity has an issuer.
	case lists&permissionWorkloadIssuers != 0 && arrival.Authentication == AuthenticationWorkload && !a.WorkloadIssuers.admits(arrival.WorkloadIssuer):
		return permissionWorkloadIssuers, Admitted
	}
	return 0, Admitted
}

// RefusalOrigin locates the first policy that sets the list with which Refuses
// refuses the arrival.
func (c *Config) RefusalOrigin(arrival Arrival, lists Permission) (Origin, bool) {
	list, _ := c.Refuses(arrival, lists)
	for i, entry := range c.sources {
		if refused, _ := entry.Value.Config.Access.refuses(arrival, list&c.allowedSettings(entry.Value)); refused != 0 {
			return c.origin(i), true
		}
	}
	return Origin{}, false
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
