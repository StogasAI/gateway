package catalog

import (
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
)

// RequestPolicy is an immutable policy prepared from the key's cached sources.
// The selected policy transforms input exactly once, after routing finishes.
type RequestPolicy struct {
	Config *policy.Config
	// Versions names the resource of each saved policy of Config, by its position. Config names
	// none, because keys with equal policies share it.
	Versions             *billing.PolicyVersions
	RedactionPolicy      *redaction.Policy
	LoadRedactionPolicy  func() (*redaction.Policy, error)
	LoadActiveProcessing func(*policy.Config) (*policy.ActiveProcessing, error)
}

// refusedBy names the policy at origin with the rule or the limit in it, or nothing when no policy
// was found.
func (p RequestPolicy) refusedBy(origin policy.Origin, found bool) billing.RefusedBy {
	if !found {
		return billing.RefusedBy{}
	}
	by := billing.RefusedBy{Policy: billing.PolicyName{Scope: p.Config.OriginScope(origin)}, Rule: origin.Rule, Limit: origin.Limit}
	// The request's own policy stands after the saved ones and has no ID.
	if p.Versions != nil && origin.Source < len(*p.Versions) {
		by.Policy.ID = (*p.Versions)[origin.Source].ID
	}
	return by
}

// ScheduleRefusal returns the refusal that the access schedules of the policies give a request at
// now, or false when they admit it.
func (p RequestPolicy) ScheduleRefusal(now time.Time) (APIError, bool) {
	if !p.Config.DeniedAt(now) {
		return APIError{}, false
	}
	denied := ErrScheduleDenied
	denied.RefusedBy = p.refusedBy(p.Config.DenyOrigin(now))
	return denied, true
}

// AccessRefusal returns the refusal that the access lists of the policies give an arrival, or
// false when they admit it. The message names what the gateway saw.
func (p RequestPolicy) AccessRefusal(arrival policy.Arrival) (APIError, bool) {
	list, refusal := p.Config.Refuses(arrival)
	var denied APIError
	switch list {
	case 0:
		return APIError{}, false
	case policy.AccessNetworks:
		denied = APIError{Code: "network_denied", Message: "Requests are not allowed " + clientOrigin(arrival.Client, refusal) + "."}
	case policy.AccessCountries:
		denied = APIError{Code: "country_denied", Message: "Requests are not allowed " + clientOrigin(arrival.Client, refusal) + "."}
	case policy.AccessTransports:
		denied = APIError{Code: "transport_denied", Message: "Requests are not allowed over " + transportNames[arrival.Transport] + "."}
	case policy.AccessKeyExchanges:
		denied = APIError{Code: "key_exchange_denied", Message: "Requests are not allowed with the key exchange " + arrival.KeyExchange + "."}
		// Only a local gateway accepts a connection without TLS.
		if arrival.KeyExchange == "" {
			denied.Message = "Requests are not allowed without a key exchange."
		}
	case policy.AccessAuthentication:
		denied = APIError{Code: "authentication_denied", Message: "Requests are not allowed with " + authenticationNames[arrival.Authentication] + "."}
	case policy.AccessWorkloadIssuers:
		denied = APIError{Code: "workload_issuer_denied", Message: "Requests are not allowed with a workload identity from the issuer " + arrival.WorkloadIssuer + "."}
	}
	denied.StatusCode, denied.Type = http.StatusForbidden, "permission_denied"
	denied.RefusedBy = p.refusedBy(p.Config.AccessOrigin(arrival, list))
	return denied, true
}

// clientOrigin says where a refused client came from: its address, which is the one to allow or
// to take off a deny list, and the fact about it that a list refused.
func clientOrigin(client policy.Client, refusal policy.Refusal) string {
	from := "from this network"
	switch {
	case client.Onion:
		from = "through the onion service"
	case client.Address.IsValid():
		from = "from " + client.Address.String()
	case client.Country != "":
		// A simulation states a country without an address.
		return "from " + client.Country
	}
	as := "AS" + strconv.FormatUint(uint64(client.AS), 10)
	switch refusal {
	case policy.RefusedAS:
		return from + " in " + as
	case policy.RefusedTorExit:
		return from + ", a Tor exit relay"
	case policy.RefusedVPN:
		return from + " in " + as + ", a VPN provider's network"
	case policy.RefusedHosting:
		return from + " in " + as + ", a hosting provider's network"
	case policy.RefusedCountry:
		switch {
		case client.Country != "":
			return from + " in " + client.Country
		case client.Address.IsValid():
			return from + ", which is in no known country"
		}
		return from + ", which has no country"
	}
	return from
}

// transportNames spell each connection mode as the docs do.
var transportNames = map[string]string{
	policy.TransportHTTPS: "ordinary HTTPS", policy.TransportAttestedTLS: "attested TLS", policy.TransportE2EE: "E2EE",
}

// authenticationNames spell each way that a request proves its key as errors do.
var authenticationNames = map[string]string{
	policy.AuthenticationSecret: "the key's secret", policy.AuthenticationWorkload: "a workload identity", policy.AuthenticationDashboard: "a dashboard session",
}

// refuser is a setting that can refuse the content of the request or its reply (policy.RefusingSetting),
// with the policy that holds it.
type refuser struct {
	settings [64]byte
	by       billing.RefusedBy
}

// refusers lists such settings in the order of their policies.
type refusers []refuser

func (p RequestPolicy) refusers() refusers {
	var list refusers
	for _, section := range p.Config.RefusingSettings() {
		list = append(list, refuser{section.Settings, p.refusedBy(section.Origin, true)})
	}
	return list
}

// first names the first policy that holds one of the settings.
func (r refusers) first(settings ...[64]byte) billing.RefusedBy {
	for _, refuser := range r {
		if slices.Contains(settings, refuser.settings) {
			return refuser.by
		}
	}
	return billing.RefusedBy{}
}
