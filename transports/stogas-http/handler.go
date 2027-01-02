package stogashttp

import (
	"crypto/tls"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// Request state belongs to one handler. Provider work receives its own state
// before it can outlive the handler; it must never retain the response writer.
type requestContext struct {
	request        *http.Request
	writer         http.ResponseWriter
	body           []byte
	requestDigest  []byte
	memory         *requestMemoryLease
	response       *publicResponse
	credential     *apiCredential
	claims         *billing.APIKeyClaims
	policyVersions *billing.LoggedPolicyVersions
	// requestPolicySHA512 names the policy that the request sent, once it compiled.
	requestPolicySHA512 string
	// acceptedPolicies are the policy chains and single policies that the caller accepts.
	acceptedPolicies acceptedPolicies
	tokenCredential  *billing.TokenCredential
	// encrypted is the request inside its encrypted session, if it came through one.
	encrypted   *channel.ServerRequest
	requestID   string
	requestType string
	// requestedModels are the models that the request names, for its record.
	requestedModels []string
	// encryptionKeyIDs are the roots the request needs, and
	// missingEncryptionKeyIDs those that it did not send and whose pairs left
	// its plan for that.
	encryptionKeyIDs, missingEncryptionKeyIDs []string
	// skippedCandidates are the pairs of the request's run that got no provider call.
	skippedCandidates []billing.SkippedCandidate
	admissionCounted  bool
	// held says that the request got a hold, and so a record of its own.
	held bool
	// classifies is set for a request of the gateway's own that has a model classify another one: how that one
	// arrived, which is how this one counts as arriving.
	classifies *policy.Arrival
	// dryRun answers with the provider bodies instead of calling a provider, and records no request.
	dryRun           bool
	startedAt        time.Time
	deliveryDeadline time.Time
	// unpadded marks a request whose reply is not padded, and pacing is how its policies pace its stream.
	unpadded              bool
	pacing                policy.Pacing
	responseWait          *responseDeadline
	stopClientObservation func()
	// providerRan reports that a provider ran the request or may still be
	// running it, so that a retry by the client could run it twice.
	providerRan atomic.Bool
	// ending says of a finished inference that its response leaves now, and finalize settles it after
	// its response is complete.
	ending, finalize func()
	// share is the request's place among the requests that prepare, once it has one.
	share *shareTicket
}

// client is where the request came from. Behind the load balancer its address
// is the PROXY header's source, and forwarding headers never set it. Clients
// of the onion service share its relay's address, so they have none.
func (s *Server) client(ctx *requestContext) policy.Client {
	if ctx.classifies != nil {
		return ctx.classifies.Client
	}
	peer, err := netip.ParseAddrPort(ctx.request.RemoteAddr)
	if err != nil {
		return policy.Client{}
	}
	if address := peer.Addr().Unmap(); address != s.config.OnionRelayAddress {
		return s.networkLists.client(address)
	}
	return policy.Client{Onion: true}
}

// arrival is how the request reached the gateway and proved its key.
func (s *Server) arrival(ctx *requestContext, credential apiCredential) policy.Arrival {
	authentication, issuer := credential.authentication()
	return policy.Arrival{Client: s.client(ctx), Transport: ctx.transport(), KeyExchange: ctx.keyExchange(), Authentication: authentication, WorkloadIssuer: issuer}
}

// transport names how the client reached the gateway.
func (ctx *requestContext) transport() string {
	if ctx.classifies != nil {
		return ctx.classifies.Transport
	}
	if ctx.encrypted != nil {
		return policy.TransportE2EE
	}
	if conn := ingressConn(ctx.request.Context()); conn != nil && conn.attested.Load() {
		return policy.TransportAttestedTLS
	}
	return policy.TransportHTTPS
}

// keyExchange names the key exchange that protects the request: the setup of
// its encrypted session, or the TLS group of its connection. A request over a
// connection without TLS, which only a local gateway accepts, has none.
func (ctx *requestContext) keyExchange() string {
	if ctx.classifies != nil {
		return ctx.classifies.KeyExchange
	}
	if ctx.encrypted != nil {
		return sessionKeyExchanges[ctx.encrypted.KeyExchange]
	}
	if ctx.request.TLS == nil {
		return ""
	}
	return tlsKeyExchanges[ctx.request.TLS.CurveID]
}

var sessionKeyExchanges = map[byte]string{
	channel.KeyExchangeMLKEM1024:               policy.KeyExchangeMLKEM1024,
	channel.KeyExchangeMLKEM1024P384:           policy.KeyExchangeMLKEM1024P384,
	channel.KeyExchangeMLKEM1024X448SNTRUP1277: policy.KeyExchangeMLKEM1024X448SNTRUP1277,
}

// tlsKeyExchanges names the groups of ordinary and of attested TLS.
var tlsKeyExchanges = map[tls.CurveID]string{
	tls.SecP384r1MLKEM1024: policy.KeyExchangeSecP384r1MLKEM1024,
	tls.X25519MLKEM768:     policy.KeyExchangeX25519MLKEM768,
	tls.SecP256r1MLKEM768:  policy.KeyExchangeSecP256r1MLKEM768,
	tls.CurveP384:          policy.KeyExchangeSecP384r1,
	tls.X25519:             policy.KeyExchangeX25519,
	tls.CurveP256:          policy.KeyExchangeSecP256r1,
	tls.MLKEM1024:          policy.KeyExchangeMLKEM1024,
}

type requestHandler func(*requestContext)

func (handler requestHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	handler(&requestContext{request: request, writer: writer, startedAt: time.Now()})
}
