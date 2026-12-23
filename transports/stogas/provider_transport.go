package stogas

import (
	"context"
	"crypto/tls"
	"time"

	"github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/chutese2ee"
	"github.com/maximhq/bifrost/transports/stogas/keyexchange"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
	"github.com/valyala/fasthttp"
)

type (
	// signIn gets what signs one call, so that a call late in a long request gets a current token.
	signIn func(ctx context.Context) (signer, error)
	// signer returns the headers that sign a call with body.
	signer func(body []byte) (map[string]string, error)
)

// providerAccount is what the calls of a pair sign in with. applyUpstreamCredentials puts it on the
// pair's context.
type providerAccount struct {
	// key is what core sends. signIn replaces the placeholder that it holds then.
	key schemas.Key
	// url is the call's whole URL, or empty for the one that core builds.
	url    string
	signIn signIn
}

type providerAccountKey struct{}

// signedByGateway is the API key of an account that signs in with signIn. Core looks for an identity
// of the machine when a key is empty, and a provider refuses this one if a call ever stays unsigned.
const signedByGateway = "signed-by-the-gateway"

func setProviderAccount(ctx *schemas.BifrostContext, account providerAccount) {
	ctx.SetValue(providerAccountKey{}, account)
}

func providerAccountFrom(ctx context.Context) (providerAccount, bool) {
	account, ok := ctx.Value(providerAccountKey{}).(providerAccount)
	return account, ok
}

// signedCall is where a call goes and what signs it, for the transport that sends it.
type signedCall struct {
	url  string
	sign signer
}

type signedCallKey struct{}

func (c signedCall) apply(request *fasthttp.Request) error {
	headers, err := c.sign(request.Body())
	if err != nil {
		return err
	}
	for _, name := range [...]string{"Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key"} {
		request.Header.Del(name)
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	if c.url != "" {
		request.SetRequestURI(c.url)
	}
	return nil
}

// providerTransport sends the calls of every provider that core implements. Core builds one client
// for each provider, and a client fixes the TLS key exchanges of all its connections, while the
// catalog states the key exchange for each route. So the transport sends each call over the client
// that its route requires (providerio.SetKeyExchange), after it signed the call.
type providerTransport struct{ clients providerio.Clients }

func (t *providerTransport) RoundTrip(_ *fasthttp.HostClient, request *fasthttp.Request, response *fasthttp.Response) (retry bool, err error) {
	ctx := utils.RequestContext(request)
	providerio.TakeBody(ctx, request)
	if call, ok := ctx.Value(signedCallKey{}).(signedCall); ok {
		if call.apply(request) != nil {
			// The gateway could not sign the call, which says nothing about the way to the provider.
			return false, &utils.NotSentError{Err: outcome.New(outcome.Unknown)}
		}
	}
	return false, t.clients.For(ctx).Do(request, response)
}

// providerConnectTimeout bounds the name lookup and the TCP connection of a call, and then its TLS
// handshake, which nothing else ends before the request's own deadline. It leaves time for three
// repeats of a lost first packet.
const providerConnectTimeout = 10 * time.Second

// newProviderClients builds the clients that send the calls of every provider. A confidential
// gateway outside local development has one for each key exchange rule that a route can state, and
// another gateway has one client for both. tlsConfig is nil, or adds the certificates of a test's
// server.
func newProviderClients(tlsConfig *tls.Config, confidential, allowPrivateNetwork bool) providerio.Clients {
	if !confidential {
		client := newProviderClient(tlsConfig, allowPrivateNetwork)
		return providerio.Clients{PostQuantum: client, HybridOrP384: client}
	}
	return providerio.Clients{
		PostQuantum:  preferStrongestHybrid(newProviderClient(keyexchange.RequirePostQuantum(tlsConfig), allowPrivateNetwork)),
		HybridOrP384: preferStrongestHybrid(newProviderClient(keyexchange.RequireHybridOrP384(tlsConfig), allowPrivateNetwork)),
	}
}

// preferStrongestHybrid makes client open its TLS connections with the strongest hybrid that each
// host takes.
func preferStrongestHybrid(client *fasthttp.Client) *fasthttp.Client {
	dialer := keyexchange.NewDialer(client.Dial, client.TLSConfig, providerConnectTimeout)
	client.ConfigureClient = func(host *fasthttp.HostClient) error {
		if host.IsTLS {
			host.Dial = dialer.Dial
		}
		return nil
	}
	return client
}

// ProviderConnections is how many connections a client opens to one host, core's own limit. A
// further call waits for a free one.
const ProviderConnections = schemas.DefaultMaxConnsPerHost

// newProviderClient builds a client with the connection limits that core gives a provider's own.
func newProviderClient(tlsConfig *tls.Config, allowPrivateNetwork bool) *fasthttp.Client {
	// Core's dialer refuses private addresses and takes its timeout from its client's read timeout,
	// which for calls has to be a whole reply's.
	dialer := utils.ConfigureDialer(&fasthttp.Client{ReadTimeout: providerConnectTimeout}, allowPrivateNetwork)
	return &fasthttp.Client{
		Dial:                dialer.Dial,
		TLSConfig:           tlsConfig,
		ReadTimeout:         billing.GatewayRequestLifetime,
		WriteTimeout:        billing.GatewayRequestLifetime,
		MaxConnWaitTimeout:  billing.GatewayRequestLifetime,
		MaxConnsPerHost:     ProviderConnections,
		MaxIdleConnDuration: schemas.DefaultKeepAliveTimeoutInSeconds * time.Second,
		MaxConnDuration:     schemas.DefaultMaxConnDurationInSeconds * time.Second,
		ConnPoolStrategy:    fasthttp.FIFO,
		RetryIfErr:          retryUnsent,
		Transport:           providerio.NewTransport(maxProviderResponseBodySize, false),
	}
}

// maxUnsentRetries is how many dead pooled connections one call passes over, as core allows.
const maxUnsentRetries = 3

// retryUnsent sends a call again on another connection when a pooled one died before it took the
// whole request, which the provider cannot have run then. Core also repeats a call that got no
// answer on a pooled connection, which would pay twice for one that the provider ran.
func retryUnsent(_ *fasthttp.Request, attempts int, err error) (resetTimeout, retry bool) {
	return false, attempts <= maxUnsentRetries && utils.RequestNotSent(err)
}

// chutesStandardCallKey marks a Chutes call whose deployment is on the standard route.
type chutesStandardCallKey struct{}

// SetChutesCall passes a Chutes provider call into the transport of the route that its deployment
// is on, over a connection with the key exchange that providerio.SetKeyExchange named. An
// end-to-end encrypted route takes the chute and GPU count that the deployment names, and
// chutese2ee sends it. When the catalog states that the route supports cancellation, chutese2ee
// also tells the request when the stream reports running usage, after which the call can stop with
// its client. A standard route sends the call to Chutes' own API over ordinary TLS, where nothing is
// encrypted end to end, so its reply carries no encryption proof, and its stream reports usage only
// at the end.
func SetChutesCall(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, attempts int, retryAllowed func() bool) {
	if resolution.Deployment.DataHandling.EndToEndEncrypted {
		upstream := resolution.Deployment.Upstream
		target := chutese2ee.ModelTarget{ChuteID: upstream.ChuteID}
		if upstream.GPUCount != nil {
			target.GPUCount = *upstream.GPUCount
		}
		chutese2ee.SetInvocation(ctx, target, attempts, retryAllowed)
		if state, ok := StateFrom(ctx); ok && resolution.Deployment.SupportsCancellation {
			chutese2ee.SetUsageObserver(ctx, state.MarkRunningUsage)
		}
		return
	}
	ctx.SetValue(chutesStandardCallKey{}, true)
}

// isStandardCall reports a Chutes call that goes to Chutes' own API rather than through chutese2ee.
func isStandardCall(ctx context.Context) bool {
	standard, _ := ctx.Value(chutesStandardCallKey{}).(bool)
	return standard
}

// chutesTransport sends the calls of the Chutes provider. A call without a route decision takes the
// encrypted path, which refuses a call that has no invocation before it sends anything.
type chutesTransport struct{ encrypted, standard fasthttp.RoundTripper }

func (t *chutesTransport) RoundTrip(host *fasthttp.HostClient, request *fasthttp.Request, response *fasthttp.Response) (retry bool, err error) {
	if isStandardCall(utils.RequestContext(request)) {
		return t.standard.RoundTrip(host, request, response)
	}
	return t.encrypted.RoundTrip(host, request, response)
}
