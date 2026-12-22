package keyexchange

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestRequirePostQuantumTakesOnlyAHybrid(t *testing.T) {
	config := RequirePostQuantum(nil)
	if config.MinVersion != tls.VersionTLS13 || config.MaxVersion != tls.VersionTLS13 || !slices.Equal(config.CurvePreferences, PostQuantum) {
		t.Fatalf("TLS %x to %x with %v", config.MinVersion, config.MaxVersion, config.CurvePreferences)
	}
	for _, hybrid := range PostQuantum {
		if err := config.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: hybrid}); err != nil {
			t.Fatalf("hybrid %v: %v", hybrid, err)
		}
	}
	for _, classical := range []tls.CurveID{tls.X25519, tls.CurveP384} {
		if err := config.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: classical}); err == nil {
			t.Fatalf("classical %v was accepted", classical)
		}
	}
}

func TestRequirePostQuantumKeepsTheConfigurationsOwnRules(t *testing.T) {
	refused := errors.New("refused")
	given := &tls.Config{ServerName: "db.example", MinVersion: tls.VersionTLS12, VerifyConnection: func(tls.ConnectionState) error { return refused }}
	config := RequirePostQuantum(given)
	if config.ServerName != "db.example" || given.MinVersion != tls.VersionTLS12 {
		t.Fatalf("server name %q, the given configuration now starts at %x", config.ServerName, given.MinVersion)
	}
	if err := config.VerifyConnection(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: PostQuantum[0]}); !errors.Is(err, refused) {
		t.Fatalf("the configuration's own check was skipped: %v", err)
	}
}

// A server without a hybrid must have P-384: one that has only 256-bit curves is refused, and one
// that prefers X25519 is moved to P-384, as Bedrock's runtime is.
func TestRequireHybridOrP384(t *testing.T) {
	for name, tc := range map[string]struct {
		offered []tls.CurveID
		want    tls.CurveID
	}{
		"a hybrid":            {[]tls.CurveID{tls.X25519, tls.CurveP384, tls.X25519MLKEM768}, tls.X25519MLKEM768},
		"P-384 without one":   {[]tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}, tls.CurveP384},
		"only 256-bit curves": {[]tls.CurveID{tls.X25519, tls.CurveP256}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.NotFoundHandler())
			server.TLS = &tls.Config{CurvePreferences: tc.offered}
			server.StartTLS()
			defer server.Close()
			config := RequireHybridOrP384(server.Client().Transport.(*http.Transport).TLSClientConfig)
			connection, err := tls.Dial("tcp", server.Listener.Addr().String(), config)
			if tc.want == 0 {
				if err == nil {
					_ = connection.Close()
					t.Fatal("a server with only 256-bit curves was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close()
			if state := connection.ConnectionState(); state.Version != tls.VersionTLS13 || state.CurveID != tc.want {
				t.Fatalf("TLS %x with %v", state.Version, state.CurveID)
			}
		})
	}
}
