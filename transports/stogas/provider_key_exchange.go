package stogas

import (
	"context"

	"github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
	"github.com/valyala/fasthttp"
)

// keyExchangeTransport is the custom transport of every core provider. Core builds one client for
// a provider, and a client fixes the TLS key exchanges of all its connections, while the catalog
// states the key exchange for each route and one core provider runs routes that differ, as AWS
// does for Bedrock and Claude Platform. So the transport sends each call over the client that its
// route requires, which the call's context names (providerio.SetKeyExchange).
type keyExchangeTransport struct{ clients providerio.Clients }

// RoundTrip serves fasthttp's interface. Core calls DoRequestWithContext, which carries the rule.
func (t *keyExchangeTransport) RoundTrip(_ *fasthttp.HostClient, request *fasthttp.Request, response *fasthttp.Response) (bool, error) {
	return false, t.DoRequestWithContext(utils.RequestContext(request), request, response)
}

func (t *keyExchangeTransport) DoRequestWithContext(ctx context.Context, request *fasthttp.Request, response *fasthttp.Response) error {
	return utils.DoRequestWithContext(ctx, t.clients.For(ctx), request, response)
}
