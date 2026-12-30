package stogashttp

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
)

// Anybody can send tokens that Control never signed, and each takes a gateway a part of a
// millisecond to refuse. So the check of one waits for its client's turn, as a key exchange does.
func TestTokenChecksWaitForTheirTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &Server{turns: ingress.NewTurns()}
		client, socket := net.Pipe()
		defer client.Close()
		conn := &ingressTLSConn{Conn: server.turns.Server(socket, &tls.Config{})}
		defer conn.Close()
		check := func(ctx context.Context, payer string) (checked bool, response string) {
			request := newTestRequest(t)
			request.request = request.request.WithContext(withHTTPConnection(ctx, conn))
			request.encrypted = &channel.ServerRequest{Payer: payer}
			if err := server.unpaidTurn(request)(func() { checked = true }); err != nil {
				server.writeLocalError(request, billingFailure{err})
			}
			return checked, testResponse(request).Body.String()
		}
		completed := func() (customers, strangers uint64) {
			exchanges := server.turns.Diagnostics().KeyExchanges
			return exchanges.Customers.Completed, exchanges.Strangers.Completed
		}

		if checked, response := check(t.Context(), ""); !checked || response != "" {
			t.Fatalf("the check of an idle gateway did not run: %s", response)
		}
		if customers, strangers := completed(); customers != 0 || strangers != 1 {
			t.Fatalf("a stranger's check counted for customers %d and strangers %d times", customers, strangers)
		}
		// Whoever has paid in an encrypted session is a customer on any connection.
		if checked, _ := check(t.Context(), "organization"); !checked {
			t.Fatal("a customer's check did not run")
		}
		if customers, strangers := completed(); customers != 1 || strangers != 1 {
			t.Fatalf("a customer's check counted for customers %d and strangers %d times", customers, strangers)
		}

		// Strangers hold half of the places at most.
		var leave []func()
		for range max(1, server.turns.Diagnostics().KeyExchanges.Places/2) {
			left, err := server.turns.Enter(t.Context(), ingress.Caller{Client: ingress.At(netip.MustParseAddr("192.0.2.1"))}, ingress.Setup)
			if err != nil {
				t.Fatal(err)
			}
			leave = append(leave, left)
		}
		began := time.Now()
		if checked, response := check(t.Context(), ""); checked || !strings.Contains(response, "gateway_unavailable") || time.Since(began) != 5*time.Second {
			t.Fatalf("a check that got no turn ran %t after %s: %s", checked, time.Since(began), response)
		}
		gone, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Second, cancel)
		if checked, response := check(gone, ""); checked || response != "" {
			t.Fatalf("a check whose caller left ran %t: %s", checked, response)
		}
		time.AfterFunc(time.Second, leave[0])
		began = time.Now()
		if checked, response := check(t.Context(), ""); !checked || time.Since(began) != time.Second {
			t.Fatalf("a check did not run in its turn, after %s: %s", time.Since(began), response)
		}
		for _, left := range leave[1:] {
			left()
		}
	})
}
