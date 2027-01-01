package stogashttp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/confidential/identity"
	confidentialruntime "github.com/maximhq/bifrost/transports/stogas/confidential/runtime"
	proxyproto "github.com/pires/go-proxyproto"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestGatewayTLSNegotiatesHTTP2AndDrainsActiveResponse(t *testing.T) {
	gateway := &Server{
		config:   stogas.Config{Confidential: stogas.ConfidentialConfig{Environment: "staging"}},
		secure:   &confidentialruntime.Runtime{Certs: testCertificateStore(t)},
		requests: newRequestDrain(),
		// Room for exactly one socket and its request.
		memory: &requestMemoryAdmission{budget: budgetToStart(connectionRetainedBytes + requestRetainedBytes)},
	}
	gateway.memory.reclaim = gateway.reclaimIdleMemory
	gateway.routes()
	finish, waiting := make(chan struct{}), make(chan struct{})
	var finishOnce sync.Once
	defer finishOnce.Do(func() { close(finish) })
	gateway.server.Handler = requestHandler(gateway.publicRequests(func(ctx *requestContext) {
		if !gateway.requests.begin() {
			http.Error(ctx.writer, "draining", http.StatusServiceUnavailable)
			return
		}
		defer gateway.requests.end()
		writer := &responseWriter{writer: ctx.writer, control: http.NewResponseController(ctx.writer), idle: time.Second}
		_, _ = writer.Write([]byte("before"))
		// The client can read these bytes before the write returns, and memory
		// pressure ends an unpaid response while it writes.
		close(waiting)
		select {
		case <-finish:
		case <-ctx.request.Context().Done():
			return
		}
		_, _ = writer.Write([]byte("after"))
	}))
	listener := testListener(t)
	serveDone := make(chan error, 1)
	go func() { serveDone <- gateway.server.Serve(gateway.wrapListener(listener)) }()
	t.Cleanup(func() { _ = gateway.server.Close() })
	raw, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := proxyproto.HeaderProxyFromAddrs(2, raw.LocalAddr(), raw.RemoteAddr()).WriteTo(raw); err != nil {
		t.Fatal(err)
	}
	conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err := conn.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if conn.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatal("gateway listener did not negotiate HTTP/2")
	}
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	framer := http2.NewFramer(conn, conn)
	if err := framer.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	for _, field := range []hpack.HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"}, {Name: ":authority", Value: "gateway.test"}, {Name: ":path", Value: "/"}} {
		if err := encoder.WriteField(field); err != nil {
			t.Fatal(err)
		}
	}
	if err := framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true}); err != nil {
		t.Fatal(err)
	}
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		if settings, ok := frame.(*http2.SettingsFrame); ok && !settings.IsAck() {
			if err := framer.WriteSettingsAck(); err != nil {
				t.Fatal(err)
			}
		}
		if data, ok := frame.(*http2.DataFrame); ok && string(data.Data()) == "before" {
			break
		}
	}
	<-waiting
	shutdownContext, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	// Memory pressure cannot close the socket carrying this unfinished stream.
	candidate, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proxyproto.HeaderProxyFromAddrs(2, candidate.LocalAddr(), candidate.RemoteAddr()).WriteTo(candidate); err != nil {
		t.Fatal(err)
	}
	_ = candidate.SetReadDeadline(time.Now().Add(time.Second))
	var rejected [1]byte
	_, rejectErr := candidate.Read(rejected[:])
	_ = candidate.Close()
	if !errors.Is(rejectErr, syscall.ECONNRESET) {
		t.Fatalf("full memory admitted a new socket: %v", rejectErr)
	}
	gateway.clientSockets.mu.Lock()
	closed := gateway.clientSockets.idle.closed
	gateway.clientSockets.mu.Unlock()
	gateway.waitingClients.mu.Lock()
	ended := gateway.waitingClients.ended
	gateway.waitingClients.mu.Unlock()
	if closed != 0 || ended != 0 || gateway.memory.diagnostics().ConfidentialReservationFailures != 1 {
		t.Fatalf("pressure closed active work: %d sockets, %d requests", closed, ended)
	}
	defer cancel()
	shutdownDone := make(chan struct{})
	go func() { gateway.shutdownWithContext(shutdownContext); close(shutdownDone) }()
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		if goaway, ok := frame.(*http2.GoAwayFrame); ok {
			if goaway.ErrCode != http2.ErrCodeNo || goaway.LastStreamID != 1 {
				t.Fatalf("unexpected GOAWAY: %v", goaway)
			}
			break
		}
	}
	if gateway.requests.begin() {
		t.Fatal("shutdown admitted new work")
	}
	select {
	case <-shutdownDone:
		t.Fatal("shutdown abandoned active response")
	default:
	}
	finishOnce.Do(func() { close(finish) })
	var tail bytes.Buffer
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		if data, ok := frame.(*http2.DataFrame); ok && data.StreamID == 1 {
			tail.Write(data.Data())
			if data.StreamEnded() {
				break
			}
		}
	}
	if tail.String() != "after" {
		t.Fatalf("drained response = %q", tail.String())
	}
	select {
	case <-shutdownDone:
	case <-shutdownContext.Done():
		t.Fatal("shutdown did not finish")
	}
	if err := <-serveDone; !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("Serve = %v", err)
	}
}

// The LB keeps existing sockets on an unready member, so only the gateway can
// move their clients to a ready one.
func TestUnreadyGatewayReleasesConnectionsAndSessions(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		gateway := &Server{secure: &confidentialruntime.Runtime{}, memory: newRequestMemoryAdmission(), requests: newRequestDrain()}
		endpoint := httptest.NewUnstartedServer(gateway.publicAdmission(func(*requestContext) { t.Error("unready gateway dispatched a request") }))
		closed := make(chan struct{}, 1)
		endpoint.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				select {
				case closed <- struct{}{}:
				default:
				}
			}
		}
		endpoint.EnableHTTP2 = http2
		endpoint.StartTLS()
		response, err := endpoint.Client().Post(endpoint.URL+"/v1/chat/completions", "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if (response.ProtoMajor == 2) != http2 || response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Stogas-Refused") != "?1" || !bytes.Contains(body, []byte("gateway_unavailable")) {
			t.Fatalf("HTTP/%d unready response %d %s", response.ProtoMajor, response.StatusCode, body)
		}
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatalf("HTTP/%d connection stayed on the unready gateway", response.ProtoMajor)
		}
		endpoint.Close()
	}
	f := newSessionHTTPFixture(t, func(*requestContext) { t.Error("unready gateway dispatched a session request") }, true)
	f.server.secure = &confidentialruntime.Runtime{}
	wire, decoder := f.request([]byte(`{"method":"POST","path":"/v1/responses","headers":{}}`), []byte("{}"))
	result, body := readSessionResponse(t, f.post(t, wire, true), decoder)
	if result.Status != http.StatusServiceUnavailable || !result.Refused || !bytes.Contains(body, []byte("gateway_unavailable")) {
		t.Fatal("unready gateway did not refuse inside the session")
	}
}

func TestConfidentialStagingWrapsListenerWithTLS(t *testing.T) {
	store := testCertificateStore(t)
	server := &Server{
		config: stogas.Config{Confidential: stogas.ConfidentialConfig{Environment: "staging"}},
		secure: &confidentialruntime.Runtime{Certs: store},
	}
	listener := testListener(t)
	defer listener.Close()

	wrapped := server.wrapListener(listener)
	if wrapped == listener {
		t.Fatal("expected confidential staging listener to be TLS-wrapped")
	}
}

func TestConfidentialLocalKeepsPlainListener(t *testing.T) {
	store := testCertificateStore(t)
	server := &Server{
		config: stogas.Config{Confidential: stogas.ConfidentialConfig{Environment: "local"}},
		secure: &confidentialruntime.Runtime{Certs: store},
	}
	listener := testListener(t)
	defer listener.Close()

	wrapped := server.wrapListener(listener)
	if wrapped != listener {
		t.Fatalf("expected local listener to remain plain, got %T", wrapped)
	}
}

func TestConfidentialTLSConfigReadsCurrentActiveCertificate(t *testing.T) {
	material, err := identity.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	firstChain, roots := testCertificateChainPEM(t, material[identity.P384], time.Now().Add(24*time.Hour))
	nextChain, _ := testCertificateChainPEM(t, material[identity.P384], time.Now().Add(48*time.Hour))
	nextCerts, err := parseTestCertificateChain(nextChain)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(nextCerts[0])
	store, err := identity.NewBootCertificateStore(material, roots)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.InstallBootChain(firstChain, "api-staging.stogas.ai"); err != nil {
		t.Fatal(err)
	}
	server := &Server{
		config: stogas.Config{Confidential: stogas.ConfidentialConfig{Environment: "staging"}},
		secure: &confidentialruntime.Runtime{Certs: store},
	}

	first, err := server.confidentialTLSConfig().GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("get initial certificate: %v", err)
	}

	if err := store.InstallBootChain(nextChain, "api-staging.stogas.ai"); err != nil {
		t.Fatalf("install active chain: %v", err)
	}
	second, err := server.confidentialTLSConfig().GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("get updated certificate: %v", err)
	}
	if bytes.Equal(second.Certificate[0], first.Certificate[0]) || !bytes.Equal(second.Certificate[0], nextCerts[0].Raw) {
		t.Fatal("expected TLS config to read the updated active certificate")
	}
}

func TestConfidentialTLSConfigAllowsModernTLS12AndPrefersHybridTLS13(t *testing.T) {
	server := &Server{
		config: stogas.Config{Confidential: stogas.ConfidentialConfig{Environment: "staging"}},
		secure: &confidentialruntime.Runtime{Certs: testCertificateStore(t)},
	}
	config := server.confidentialTLSConfig()
	if config.MinVersion != tls.VersionTLS12 {
		t.Fatalf("minimum TLS version = %x, want TLS 1.2", config.MinVersion)
	}
	wantCipherSuites := []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}
	if len(config.CipherSuites) != len(wantCipherSuites) {
		t.Fatalf("TLS 1.2 cipher suite count = %d, want %d", len(config.CipherSuites), len(wantCipherSuites))
	}
	for index := range wantCipherSuites {
		if config.CipherSuites[index] != wantCipherSuites[index] {
			t.Fatalf("TLS 1.2 cipher suite %d = %x, want %x", index, config.CipherSuites[index], wantCipherSuites[index])
		}
	}
	want := []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.CurveP384,
	}
	if len(config.CurvePreferences) != len(want) {
		t.Fatalf("TLS curve count = %d, want %d", len(config.CurvePreferences), len(want))
	}
	for index := range want {
		if config.CurvePreferences[index] != want[index] {
			t.Fatalf("TLS curve %d = %v, want %v", index, config.CurvePreferences[index], want[index])
		}
	}
	// Request logs and access.keyExchanges name every group that a client can negotiate.
	for _, group := range append(want, tls.MLKEM1024, tls.X25519, tls.CurveP256) {
		if tlsKeyExchanges[group] == "" {
			t.Fatalf("TLS curve %v has no key exchange name", group)
		}
	}
}

func TestConfidentialTLSConfigNegotiatesCompatibleAndHybridClients(t *testing.T) {
	server := &Server{
		config: stogas.Config{Confidential: stogas.ConfidentialConfig{Environment: "staging"}},
		secure: &confidentialruntime.Runtime{Certs: testCertificateStore(t)},
	}
	tests := []struct {
		name        string
		client      *tls.Config
		wantVersion uint16
		wantCurve   tls.CurveID
		wantP256    bool // whose certificate is on P-256 and not on P-384
	}{
		{
			name: "modern TLS 1.2",
			client: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				MaxVersion:         tls.VersionTLS12,
				CipherSuites:       []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
				CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
				InsecureSkipVerify: true, // Test certificate pinning is covered separately.
			},
			wantVersion: tls.VersionTLS12,
			wantCurve:   tls.CurveP384,
		},
		{
			name: "classical TLS 1.3",
			client: &tls.Config{
				MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13,
				// The client's first key share is for X25519, so the server asks for P-384.
				CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
				InsecureSkipVerify: true, // Test certificate pinning is covered separately.
			},
			wantVersion: tls.VersionTLS13,
			wantCurve:   tls.CurveP384,
		},
		{
			name: "the strongest hybrid that a client has",
			client: &tls.Config{
				// Go sends X25519MLKEM768's key share first whatever this order is.
				CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.CurveP384},
				InsecureSkipVerify: true, // Test certificate pinning is covered separately.
			},
			wantVersion: tls.VersionTLS13,
			wantCurve:   tls.SecP384r1MLKEM1024,
		},
		{
			name: "ML-KEM-1024 alone when a client has no hybrid",
			client: &tls.Config{
				CurvePreferences:   []tls.CurveID{tls.MLKEM1024, tls.CurveP384},
				InsecureSkipVerify: true, // Test certificate pinning is covered separately.
			},
			wantVersion: tls.VersionTLS13,
			wantCurve:   tls.MLKEM1024,
		},
		{
			name: "the strongest hybrid before ML-KEM-1024 alone",
			client: &tls.Config{
				CurvePreferences:   []tls.CurveID{tls.MLKEM1024, tls.SecP384r1MLKEM1024},
				InsecureSkipVerify: true, // Test certificate pinning is covered separately.
			},
			wantVersion: tls.VersionTLS13,
			wantCurve:   tls.SecP384r1MLKEM1024,
		},
		{
			name: "any hybrid before ML-KEM-1024 alone",
			client: &tls.Config{
				CurvePreferences:   []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768},
				InsecureSkipVerify: true, // Test certificate pinning is covered separately.
			},
			wantVersion: tls.VersionTLS13,
			wantCurve:   tls.X25519MLKEM768,
		},
		{
			name: "prefer hybrid TLS 1.3",
			client: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				MaxVersion:         tls.VersionTLS13,
				CurvePreferences:   []tls.CurveID{tls.X25519, tls.X25519MLKEM768},
				InsecureSkipVerify: true, // Test certificate pinning is covered separately.
			},
			wantVersion: tls.VersionTLS13,
			wantCurve:   tls.X25519MLKEM768,
		},
		{
			name: "X25519 from a client that has only 256-bit curves",
			client: &tls.Config{
				CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
				InsecureSkipVerify: true, // Test certificate pinning is covered separately.
			},
			wantVersion: tls.VersionTLS13,
			wantCurve:   tls.X25519,
		},
		{
			name: "P-256 from a client that has nothing else",
			client: &tls.Config{
				CurvePreferences:   []tls.CurveID{tls.CurveP256},
				InsecureSkipVerify: true, // Test certificate pinning is covered separately.
			},
			wantVersion: tls.VersionTLS13,
			wantCurve:   tls.CurveP256,
		},
		{
			name: "TLS 1.2 as Envoy speaks it by default",
			client: &tls.Config{
				MaxVersion:         tls.VersionTLS12,
				CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
				InsecureSkipVerify: true, // Test certificate pinning is covered separately.
			},
			wantVersion: tls.VersionTLS12,
			wantCurve:   tls.X25519,
			wantP256:    true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			state := negotiateTLS(t, server.confidentialTLSConfig(), test.client)
			if state.Version != test.wantVersion {
				t.Fatalf("negotiated TLS version = %x, want %x", state.Version, test.wantVersion)
			}
			if state.CurveID != test.wantCurve {
				t.Fatalf("negotiated TLS curve = %v, want %v", state.CurveID, test.wantCurve)
			}
			// Under TLS 1.2, OpenSSL and BoringSSL refuse a certificate on a curve that they did not
			// list. Go's client takes it, so only this comparison shows what they would do.
			want := elliptic.P384()
			if test.wantP256 {
				want = elliptic.P256()
			}
			if key := state.PeerCertificates[0].PublicKey.(*ecdsa.PublicKey); key.Curve != want {
				t.Fatalf("certificate on %s, want %s", key.Curve.Params().Name, want.Params().Name)
			}
		})
	}
}

func TestConfidentialTLSConfigRefusesClientsWithoutACommonGroup(t *testing.T) {
	server := &Server{
		config: stogas.Config{Confidential: stogas.ConfidentialConfig{Environment: "staging"}},
		secure: &confidentialruntime.Runtime{Certs: testCertificateStore(t)},
	}
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		serverConnection, clientConnection := tlsPair(t)
		serverResult := make(chan error, 1)
		go func() {
			serverResult <- tls.Server(serverConnection, server.confidentialTLSConfig()).Handshake()
			serverConnection.Close()
		}()
		client := tls.Client(clientConnection, &tls.Config{
			MinVersion:         version,
			MaxVersion:         version,
			CurvePreferences:   []tls.CurveID{tls.CurveP521},
			InsecureSkipVerify: true, // Test certificate pinning is covered separately.
		})
		if err := client.Handshake(); err == nil {
			t.Fatalf("a client got TLS %x with only P-521", version)
		}
		clientConnection.Close()
		if err := <-serverResult; err == nil {
			t.Fatalf("the server took TLS %x with only P-521", version)
		}
	}
}

// tlsPair connects a client and a server over loopback TCP. An in-memory pipe has no buffer,
// and after a HelloRetryRequest both sides write at once, which would block both.
func tlsPair(t *testing.T) (server, client net.Conn) {
	t.Helper()
	listener := testListener(t)
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, _ := listener.Accept()
		accepted <- connection
	}()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server = <-accepted
	if server == nil {
		t.Fatal("loopback connection was not accepted")
	}
	t.Cleanup(func() { server.Close(); client.Close() })
	return server, client
}

func negotiateTLS(t *testing.T, serverConfig, clientConfig *tls.Config) tls.ConnectionState {
	t.Helper()
	serverConnection, clientConnection := tlsPair(t)
	server := tls.Server(serverConnection, serverConfig)
	client := tls.Client(clientConnection, clientConfig)
	serverResult := make(chan error, 1)
	go func() {
		serverResult <- server.Handshake()
	}()
	if err := client.Handshake(); err != nil {
		t.Fatalf("client TLS handshake: %v", err)
	}
	if err := <-serverResult; err != nil {
		t.Fatalf("server TLS handshake: %v", err)
	}
	return client.ConnectionState()
}

func TestStartFailsWhenPrivateReadinessListenerCannotBind(t *testing.T) {
	occupied := testListener(t)
	defer occupied.Close()
	_, occupiedPort, err := net.SplitHostPort(occupied.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	server := &Server{config: stogas.Config{
		Host:                 "127.0.0.1",
		MaxRequestBodyMiB:    1,
		Port:                 "0",
		PrivateReadinessPort: occupiedPort,
	}}
	server.routes()
	if err := server.Start(); err == nil || !strings.Contains(err.Error(), "listen for private readiness") {
		t.Fatalf("expected private readiness bind failure, got %v", err)
	}
}

func testListener(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	return listener
}

func testCertificateStore(t *testing.T) *identity.CertificateStore {
	t.Helper()
	material, err := identity.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	roots, chains := x509.NewCertPool(), [len(identity.Kinds)][]byte{}
	for kind, key := range material {
		chain, _ := testCertificateChainPEM(t, key, time.Now().Add(24*time.Hour))
		roots.AppendCertsFromPEM(chain)
		chains[kind] = chain
	}
	store, err := identity.NewBootCertificateStore(material, roots)
	if err != nil {
		t.Fatal(err)
	}
	for _, chain := range chains {
		if err = store.InstallBootChain(chain, "api-staging.stogas.ai"); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

func testCertificateChainPEM(t *testing.T, key identity.TLSKey, notAfter time.Time) ([]byte, *x509.CertPool) {
	t.Helper()
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "api-staging.stogas.ai",
		},
		DNSNames:              []string{"api-staging.stogas.ai"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              notAfter.UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		// A chain of a public authority holds about this much more.
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 999}, Value: make([]byte, 3300)}},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.Private.PublicKey, key.Private)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse test certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), roots
}

func parseTestCertificateChain(chain []byte) ([]*x509.Certificate, error) {
	block, _ := pem.Decode(chain)
	if block == nil {
		return nil, errors.New("test certificate PEM is invalid")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	return []*x509.Certificate{cert}, nil
}
