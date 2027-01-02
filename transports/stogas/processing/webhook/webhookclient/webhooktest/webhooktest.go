// Package webhooktest lets tests call receivers without the shares of a gateway.
package webhooktest

import (
	"context"
	"net"

	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
)

// Gateway has room for every call. A test embeds it to refuse one.
type Gateway struct {
	// Connect reaches an address, or is nil for the network.
	Connect func(ctx context.Context, address string) (net.Conn, error)
}

func (g Gateway) Dial(ctx context.Context, _, address string) (net.Conn, error) {
	if g.Connect != nil {
		return g.Connect(ctx, address)
	}
	return new(net.Dialer).DialContext(ctx, "tcp", address)
}

func (Gateway) Send(ctx context.Context, _ string, _ int64, _ bool) error { return ctx.Err() }

func (Gateway) Unsent(string, int64) {}

func (Gateway) Work(_ context.Context, _ string, _ int, do func(webhookclient.Place) error) error {
	return do(place{})
}

type place struct{}

func (place) Pause() error                    { return nil }
func (place) Outside(wait func() error) error { return wait() }
