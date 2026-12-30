package policy

import (
	"net/netip"
	"net/url"
	"slices"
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
// encrypted session takes the name that the SDK gives it. ML-KEM-1024 alone has
// one name for both. Request logs name the same key exchanges.
const (
	KeyExchangeSecP384r1MLKEM1024      = "secp384r1mlkem1024"
	KeyExchangeX25519MLKEM768          = "x25519mlkem768"
	KeyExchangeSecP256r1MLKEM768       = "secp256r1mlkem768"
	KeyExchangeSecP384r1               = "secp384r1"
	KeyExchangeX25519                  = "x25519"
	KeyExchangeSecP256r1               = "secp256r1"
	KeyExchangeMLKEM1024               = "mlkem1024"
	KeyExchangeMLKEM1024P384           = "mlkem1024-p384"
	KeyExchangeMLKEM1024X448SNTRUP1277 = "mlkem1024-x448-sntrup1277"
)

// keyExchanges lists them as errors do: the hybrid TLS groups, the classical
// ones, ML-KEM-1024 alone, then the other ones of sessions.
var keyExchanges = []string{
	KeyExchangeSecP384r1MLKEM1024, KeyExchangeX25519MLKEM768, KeyExchangeSecP256r1MLKEM768,
	KeyExchangeSecP384r1, KeyExchangeX25519, KeyExchangeSecP256r1,
	KeyExchangeMLKEM1024,
	KeyExchangeMLKEM1024P384, KeyExchangeMLKEM1024X448SNTRUP1277,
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

// The access lists that check an arrival, each a unit of policy settings.
const (
	AccessNetworks        = permissionNetworks
	AccessCountries       = permissionCountries
	AccessTransports      = permissionTransports
	AccessKeyExchanges    = permissionKeyExchanges
	AccessAuthentication  = permissionAuthentication
	AccessWorkloadIssuers = permissionWorkloadIssuers
)

// Refuses returns the first access list of the policies that refuses the
// arrival, or 0 when they all admit it. For a network or a country it also
// returns why.
func (c *Config) Refuses(arrival Arrival) (Permission, Refusal) {
	if c == nil {
		return 0, Admitted
	}
	return c.Access.refuses(arrival, accessUnits)
}

// AccessOrigin locates the first policy whose list, which Refuses returned, refuses the arrival.
func (c *Config) AccessOrigin(arrival Arrival, list Permission) (Origin, bool) {
	return c.first(list, func(source *Source, units Permission) bool {
		refusing, _ := source.Config.Access.refuses(arrival, units)
		return refusing != 0
	})
}

// refuses returns the first of lists that refuses the arrival, as Refuses does.
func (a *Access) refuses(arrival Arrival, lists Permission) (Permission, Refusal) {
	if a == nil {
		return 0, Admitted
	}
	if lists&permissionNetworks != 0 && a.Networks != nil {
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
	case lists&permissionWorkloadIssuers != 0 && arrival.Authentication == AuthenticationWorkload &&
		!a.WorkloadIssuers.admits(arrival.WorkloadIssuer):
		return permissionWorkloadIssuers, Admitted
	}
	return 0, Admitted
}

type Access struct {
	Schedule   *Schedule `json:"schedule,omitempty"`
	Networks   *Networks `json:"networks,omitempty"`
	Countries  *Lists    `json:"countries,omitempty"`
	Transports *Lists    `json:"transports,omitempty"`
	// KeyExchanges limits requests by the key exchange of their connection or
	// encrypted session, as Transports limits them by its mode.
	KeyExchanges *Lists `json:"keyExchanges,omitempty"`
	// Authentication limits requests by how they proved that they may use the
	// key: its secret, a workload identity or a dashboard session.
	Authentication *Lists `json:"authentication,omitempty"`
	// WorkloadIssuers limits the requests that a workload identity proved by
	// the issuer of the identity's tokens, such as one tenant's.
	WorkloadIssuers *Lists `json:"workloadIssuers,omitempty"`
}

func (a *Access) validate() error {
	if a == nil {
		return nil
	}
	if a.Schedule == nil && a.Networks == nil && a.Countries == nil && a.Transports == nil && a.KeyExchanges == nil && a.Authentication == nil && a.WorkloadIssuers == nil {
		return configError("access requires schedule, networks, countries, transports, keyExchanges, authentication or workloadIssuers")
	}
	if err := a.Networks.validate(); err != nil {
		return err
	}
	if err := a.Countries.validate("access.countries", "country", "an ISO 3166-1 alpha-2 country code or a region such as eu", countryEntry); err != nil {
		return err
	}
	if a.Countries != nil {
		// A region in deny can hold every country of an allow list that names
		// none of the same entries.
		a.Countries = &Lists{Allow: countriesOf(a.Countries.Allow), Deny: countriesOf(a.Countries.Deny)}
		if err := a.Countries.validate("access.countries", "country", "", countryCode); err != nil {
			return err
		}
	}
	if err := a.Transports.validate("access.transports", "connection mode", "https, attested_tls or e2ee", func(mode string) bool {
		return slices.Contains(transports, mode)
	}); err != nil {
		return err
	}
	if err := a.KeyExchanges.validate("access.keyExchanges", "key exchange", strings.Join(keyExchanges[:len(keyExchanges)-1], ", ")+" or "+keyExchanges[len(keyExchanges)-1], func(name string) bool {
		return slices.Contains(keyExchanges, name)
	}); err != nil {
		return err
	}
	if err := a.Authentication.validate("access.authentication", "method", "secret, workload or dashboard", func(method string) bool {
		return slices.Contains(authentications, method)
	}); err != nil {
		return err
	}
	if err := a.WorkloadIssuers.validate("access.workloadIssuers", "issuer", "an https URL without a query or fragment", workloadIssuer); err != nil {
		return err
	}
	return a.Schedule.validate()
}
