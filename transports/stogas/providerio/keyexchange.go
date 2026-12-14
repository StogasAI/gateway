package providerio

import (
	"context"

	"github.com/valyala/fasthttp"
)

type acceptsP384Key struct{}

// SetKeyExchange passes into a provider call what the catalog states for the call's route. With
// postQuantum, the call goes only over a connection with a post-quantum hybrid key exchange, and
// without it over one with a hybrid or P-384. Install it before provider dispatch: a call without
// it requires a hybrid.
func SetKeyExchange(ctx interface{ SetValue(any, any) }, postQuantum bool) {
	ctx.SetValue(acceptsP384Key{}, !postQuantum)
}

// Clients are the HTTP clients of one provider API, which differ only in the TLS key exchange that
// their connections take. A TLS client fixes its key exchanges for every connection that it opens
// and keeps, so one client cannot serve both rules.
type Clients struct {
	// PostQuantum refuses a connection without a post-quantum hybrid.
	PostQuantum *fasthttp.Client
	// HybridOrP384 also takes P-384, for a route with a host that offers no hybrid.
	HybridOrP384 *fasthttp.Client
}

// For returns the client that a call's route requires.
func (c Clients) For(ctx context.Context) *fasthttp.Client {
	if accepts, _ := ctx.Value(acceptsP384Key{}).(bool); accepts {
		return c.HybridOrP384
	}
	return c.PostQuantum
}

// CloseIdleConnections closes the idle connections of both clients.
func (c Clients) CloseIdleConnections() {
	for _, client := range []*fasthttp.Client{c.PostQuantum, c.HybridOrP384} {
		if client != nil {
			client.CloseIdleConnections()
		}
	}
}
