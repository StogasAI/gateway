package stogashttp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proofhttp"
	confidentialruntime "github.com/maximhq/bifrost/transports/stogas/confidential/runtime"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
	"github.com/maximhq/bifrost/transports/stogas/keyexchange"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	proxyproto "github.com/pires/go-proxyproto"
	"golang.org/x/net/netutil"
)

const (
	// Public sockets have no count limit: each spends memory admission while it
	// is open. The private listeners serve only load-balancer checks and the
	// monitor.
	readinessConcurrency    = 64
	serverReadBufferSize    = 16 * 1024
	readinessReadBufferSize = 4 * 1024
	serverReadTimeout       = 5 * time.Minute
	readinessReadTimeout    = 30 * time.Second
	readinessIdleTimeout    = time.Minute
	// Longer than OkHttp's five minutes, the most that a common client keeps an
	// idle connection, so that clients close first and never send a request into
	// a closing one. Someone who reads an answer before the next turn also waits
	// for no new connection and its proof. Memory pressure closes idle sockets
	// sooner.
	serverIdleTimeout = 6 * time.Minute
	// A quiet model does not write to the client and does not use this timeout.
	// It applies only while a socket write cannot make progress.
	downstreamWriteIdleTimeout = time.Minute
	// Cleanup starts after admitted requests get their full lifetime. Keep this
	// separate from the client write timeout so billing retries can finish.
	serverShutdownTimeout    = 5 * time.Minute
	guestShutdownHardCap     = billing.GatewayRequestLifetime + serverShutdownTimeout
	serverTCPKeepalivePeriod = 30 * time.Second
)

var errInvalidIngressHeader = errors.New("invalid ingress PROXYv2 header")

var (
	ErrConfidentialCertificateProvisioning   = errors.New("confidential certificate provisioning failed")
	ErrConfidentialRuntimeInitialization     = errors.New("confidential runtime initialization failed")
	ErrConfidentialRuntimeSecretApplication  = errors.New("confidential runtime secret application failed")
	ErrConfidentialSecretReleaseInstallation = errors.New("confidential secret release installation failed")
	ErrGatewayRuntimeInitialization          = errors.New("gateway runtime initialization failed")
)

type Server struct {
	exports               *exporter.Engine
	screening             *webhookclient.Client
	receivers             *receivers
	config                stogas.Config
	runtime               *stogas.Runtime
	server                *http.Server
	readinessServer       *http.Server
	diagnosticsServer     *http.Server
	proofs                *proofhttp.Service
	sessions              *channel.Store
	sessionNodeID         string
	connections           *attest.ConnectionProver
	secure                *confidentialruntime.Runtime
	requests              *requestDrain
	admission             requestAdmissionCounters
	providers             providerReach
	providerCalls         providerCalls
	pairWaits             pairWaits
	networkLists          *networkLists
	clientSockets         clientSockets
	turns                 *ingress.Turns
	sessionStarts         sessionStarts
	waitingClients        waitingClients
	peers                 peers
	relayed               relayCounters
	jsonDecode            requestWorkActivity
	preprocessing         requestWorkActivity
	share                 *cpuShare
	memory                *requestMemoryAdmission
	startedAt             time.Time
	publicConnections     connectionCounters
	privateConnections    connectionCounters
	diagnosticConnections connectionCounters
	httpErrors            *secureHTTPLogWriter
}

func New(ctx context.Context, config stogas.Config) (*Server, error) {
	if config.Confidential.ControlConfigured() {
		if err := config.Confidential.Validate(); err != nil {
			return nil, err
		}
	} else if err := config.Validate(); err != nil {
		return nil, err
	}

	memory := newRequestMemoryAdmission()
	if config.Confidential.ControlConfigured() {
		if err := memory.protectRequestMemory(config.MaxRequestBodyMiB * 1024 * 1024); err != nil {
			return nil, err
		}
	}
	turns := ingress.NewTurns()
	secure, err := confidentialruntime.Start(ctx, config.Confidential, confidentialruntime.Resources{
		Quote:   memory.confidentialReservation(quoteRetainedBytes),
		Session: memory.confidentialReservation(encryptedSessionRetainedBytes),
		Turns:   turns,
	})
	if err != nil {
		return nil, classifyConfidentialRuntimeInitializationError(err)
	}
	var releasedSecrets stogas.ConfidentialSecretLookup
	nodeID := ""
	if secure != nil {
		releasedSecrets = secure.Secrets
		nodeID = secure.NodeID()
	}
	if err := stogas.ApplyConfidentialRuntimeSecrets(&config, releasedSecrets); err != nil {
		if secure != nil {
			secure.Close()
		}
		return nil, fmt.Errorf("%w: %w", ErrConfidentialRuntimeSecretApplication, err)
	}
	runtime, err := stogas.NewRuntime(ctx, config, nodeID)
	if err != nil {
		if secure != nil {
			secure.Close()
		}
		return nil, fmt.Errorf("%w: %w", ErrGatewayRuntimeInitialization, err)
	}
	if secure != nil {
		// The boot's keys sign every batch of request log rows.
		runtime.Billing().SetLogSigner(secure.Proofs)
	}
	share := newCPUShare()
	runtime.Billing().ShareCPU(func(organization string, compile func()) error {
		return share.run(context.Background(), organization, 0, shareMaxWait, func(*shareTicket) error { compile(); return nil })
	})
	lists := startNetworkLists(ctx, confidentialruntime.NewArtifacts(config.Confidential.Environment, config.EvidenceOrigin))

	s := &Server{
		config:       config,
		requests:     newRequestDrain(),
		memory:       memory,
		turns:        turns,
		startedAt:    time.Now().UTC(),
		runtime:      runtime,
		secure:       secure,
		networkLists: lists,
		peers:        peers{read: runtime.Billing().Peers},
		share:        share,
	}
	localReceivers := config.Confidential.Environment == "local" && config.AllowPrivateProviderNetwork
	userAgent := "stogas-gateway/" + strings.TrimPrefix(stogas.GatewayVersion, "v")
	s.receivers = newReceivers(memory, share, turns, localReceivers)
	s.exports = exporter.New(context.Background(), exporter.Options{
		Receivers: webhookclient.Options{Gateway: s.receivers.exports(), Local: localReceivers, UserAgent: userAgent},
		Trials:    s.receivers.trials(),
		NewLease:  memory.newExportLease, Room: memory.exportRoom(), RoleCredentials: runtime.AWSRoleCredentials,
		Failed:    inJSON[exporter.Failure](runtime.Billing().RecordExportFailures),
		Succeeded: inJSON[exporter.Success](runtime.Billing().RecordExportSuccesses),
		Panicked:  func() { stogas.RecordPanic("export_panicked") },
	})
	s.screening = webhookclient.New(webhookclient.Options{Gateway: s.receivers.questions(), Local: localReceivers, UserAgent: userAgent})
	if secure != nil {
		s.proofs = secure.Proofs
		s.sessions = secure.Sessions
		s.sessionNodeID = secure.NodeID()
		s.connections = secure.Connections
	}
	memory.reclaim = s.reclaimIdleMemory
	s.routes()
	return s, nil
}

// inJSON is a function that takes a list as its JSON.
func inJSON[T any](take func(context.Context, json.RawMessage) error) func(context.Context, []T) error {
	return func(ctx context.Context, list []T) error {
		encoded, err := json.Marshal(list)
		if err != nil {
			return err
		}
		return take(ctx, encoded)
	}
}

func classifyConfidentialRuntimeInitializationError(err error) error {
	stage := ErrConfidentialRuntimeInitialization
	switch {
	case errors.Is(err, confidentialruntime.ErrSecretReleaseInstallation):
		stage = ErrConfidentialSecretReleaseInstallation
	case errors.Is(err, confidentialruntime.ErrCertificateInstruction):
		stage = ErrConfidentialCertificateProvisioning
	}
	return fmt.Errorf("%w: %w", stage, err)
}

// endpointOf returns the method that a path of the API takes and what answers it, or nothing for a
// path that the API lacks.
func endpointOf(path string) (method string, answer func(*Server, *requestContext)) {
	switch path {
	case "/v1/catalog":
		return http.MethodGet, (*Server).catalog
	case "/v1/models":
		return http.MethodGet, (*Server).models
	case policyValidationPath:
		return http.MethodPost, (*Server).validatePolicy
	case policySimulationPath:
		return http.MethodPost, (*Server).simulatePolicy
	case keyLimitsPath:
		return http.MethodGet, (*Server).keyLimits
	case claudeUsagePath:
		return http.MethodGet, (*Server).claudeUsage
	case keyOptionsPath:
		return http.MethodPost, (*Server).keyOptions
	case byokCheckPath:
		return http.MethodPost, (*Server).checkByok
	case storedByokProbePath:
		return http.MethodPost, (*Server).probeStoredByok
	case storedByokCheckPath:
		return http.MethodPost, (*Server).checkStoredByok
	case storedByokAzureDeploymentsPath:
		return http.MethodPost, (*Server).listStoredAzureDeployments
	case storedByokReachPath:
		return http.MethodPost, (*Server).reachStoredByok
	}
	switch {
	case isInferencePath(path):
		return http.MethodPost, (*Server).inference
	case strings.HasPrefix(path, catalogPartsPath):
		return http.MethodGet, (*Server).catalogPart
	case isModelPath(path):
		return http.MethodGet, (*Server).model
	}
	return "", nil
}

// readsBody reports whether the path takes a request with a body, which needs a credential.
func readsBody(path string) bool {
	method, _ := endpointOf(path)
	return method == http.MethodPost
}

func (s *Server) dispatch(ctx *requestContext) {
	method, answer := endpointOf(ctx.request.URL.Path)
	switch requested := ctx.request.Method; {
	case answer == nil:
		s.notFound(ctx)
	// A HEAD is a GET whose reply net/http sends without its body.
	case requested != method && !(requested == http.MethodHead && method == http.MethodGet):
		ctx.writer.Header().Set("Allow", method)
		s.writeError(ctx, http.StatusMethodNotAllowed, map[string]any{"error": map[string]any{
			"message": ctx.request.URL.EscapedPath() + " accepts only " + method + " requests.", "type": "invalid_request_error",
		}})
	default:
		answer(s, ctx)
	}
}

func (s *Server) routes() {
	if s.turns == nil {
		s.turns = ingress.NewTurns()
	}
	s.httpErrors = newSecureHTTPLogWriter(os.Stderr)
	connectionLogger := log.New(s.httpErrors, "", 0)
	newServer := func(handler http.Handler, private bool, counters *connectionCounters) *http.Server {
		readTimeout, idleTimeout, headerBytes := serverReadTimeout, serverIdleTimeout, serverReadBufferSize
		if private {
			readTimeout, idleTimeout, headerBytes = readinessReadTimeout, readinessIdleTimeout, readinessReadBufferSize
		}
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetHTTP2(true)
		observe := counters.observe
		if !private {
			observe = func(conn net.Conn, state http.ConnState) {
				s.clientSockets.observe(conn, state)
				if _, ok := conn.(*ingressTLSConn); !ok || state != http.StateClosed {
					counters.observe(conn, state) // or else once it has ended
				}
			}
		}
		return &http.Server{
			Handler: counters.handler(handler), ConnState: observe,
			ConnContext: withHTTPConnection,
			Protocols:   protocols, ReadHeaderTimeout: readinessReadTimeout,
			ReadTimeout: readTimeout, IdleTimeout: idleTimeout, MaxHeaderBytes: headerBytes,
			ErrorLog: connectionLogger,
			HTTP2: &http.HTTP2Config{
				MaxConcurrentStreams: 250, MaxDecoderHeaderTableSize: 4096, MaxEncoderHeaderTableSize: 4096,
				// Go keeps a read buffer as large as the largest frame each connection
				// has sent. TLS records carry at most 16 KiB, so larger frames save
				// only frame headers.
				MaxReadFrameSize: 16 << 10,
				// A connection sends at most this much in a round trip. Small requests
				// wait behind what a larger window lets pile up on the way.
				MaxReceiveBufferPerConnection: 2 << 20, MaxReceiveBufferPerStream: 2 << 20,
				WriteByteTimeout: downstreamWriteIdleTimeout,
				CountError:       stogas.RecordHTTP2Error,
			},
		}
	}
	s.server = newServer(chain(s.dispatch, s.publicRequests, securityHeaders, s.admitLocation, cors, s.sessionTransport, s.publicAdmission, s.requestBodyAdmission), false, &s.publicConnections)
	checks := http.NewServeMux()
	checks.Handle("GET /ready", requestHandler(s.readiness))
	s.readinessServer = newServer(checks, true, &s.privateConnections)
	management := http.NewServeMux()
	management.Handle("GET /diagnostics/v1", requestHandler(s.diagnostics))
	management.Handle("POST /drain", requestHandler(s.drain))
	s.diagnosticsServer = newServer(management, true, &s.diagnosticConnections)
}

func (s *Server) Start() error {
	serverAddr := net.JoinHostPort(s.config.Host, s.config.Port)
	readinessAddr := net.JoinHostPort(s.config.Host, s.config.PrivateReadinessPort)
	listenConfig := net.ListenConfig{KeepAlive: serverTCPKeepalivePeriod}
	listener, err := listenConfig.Listen(context.Background(), "tcp", serverAddr)
	if err != nil {
		s.shutdown()
		return fmt.Errorf("listen on %s: %w", serverAddr, err)
	}
	readinessListener, err := listenConfig.Listen(context.Background(), "tcp", readinessAddr)
	if err != nil {
		_ = listener.Close()
		s.shutdown()
		return fmt.Errorf("listen for private readiness on %s: %w", readinessAddr, err)
	}
	listener = s.wrapListener(listener)
	readinessListener = netutil.LimitListener(readinessListener, readinessConcurrency)
	var diagnosticsListener net.Listener
	if s.serveConfidentialTLS() {
		diagnosticsListener, err = listenConfig.Listen(context.Background(), "tcp", net.JoinHostPort(s.config.Host, privateDiagnosticsPort))
		if err != nil {
			_ = listener.Close()
			_ = readinessListener.Close()
			s.shutdown()
			return fmt.Errorf("listen for private diagnostics: %w", err)
		}
		diagnosticsListener = tls.NewListener(netutil.LimitListener(diagnosticsListener, readinessConcurrency), s.diagnosticsTLSConfig())
	}

	type serveResult struct {
		public bool
		err    error
	}
	errCh := make(chan serveResult, 3)
	go func() {
		errCh <- serveResult{public: true, err: s.server.Serve(listener)}
	}()
	go func() {
		errCh <- serveResult{err: s.readinessServer.Serve(readinessListener)}
	}()
	if diagnosticsListener != nil {
		go func() { errCh <- serveResult{err: s.diagnosticsServer.Serve(diagnosticsListener)} }()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	slog.Info("gateway listening", "address", serverAddr, "readiness", readinessAddr)

	drainRequested := s.secureShutdownRequested()
	for {
		select {
		case sig := <-sigCh:
			slog.Info("request drain requested", "signal", sig.String())
			s.shutdown()
			return nil
		case result := <-errCh:
			if result.public && errors.Is(result.err, http.ErrServerClosed) && s.requests.diagnostics().Draining {
				continue
			}
			slog.Info("server stopped accepting connections; draining admitted requests")
			s.shutdown()
			return result.err
		case <-drainRequested:
			drainRequested = nil
			slog.Info("confidential guest drain requested; awaiting host stop")
			go s.drainPublic()
		}
	}
}

func (s *Server) secureShutdownRequested() <-chan struct{} {
	if s == nil || s.secure == nil {
		return nil
	}
	return s.secure.ShutdownRequested()
}

func (s *Server) wrapListener(listener net.Listener) net.Listener {
	if !s.serveConfidentialTLS() {
		return listener
	}
	if s.memory == nil {
		s.memory = newRequestMemoryAdmission()
	}
	return s.ingressListener(listener, s.confidentialTLSConfig())
}

func (s *Server) ingressListener(listener net.Listener, config *tls.Config) net.Listener {
	return &ingressTLSListener{Listener: proxyIngress(listener), server: s, config: ingress.ForClients(config)}
}

type ingressTLSListener struct {
	net.Listener
	server *Server
	config *tls.Config
}

func (l *ingressTLSListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(sessionSetupBudget)
	// PROXY parsing remains lazy, in net/http's connection goroutine. Its
	// deadline and TLS authentication share the same acceptance-time budget.
	_ = conn.SetDeadline(deadline)
	secured := &ingressTLSConn{Conn: l.server.turns.Server(conn, l.config), server: l.server, socket: conn, deadline: deadline}
	secured.Ended = func() {
		secured.releaseMemory()
		l.server.clientSockets.ended(secured)
		l.server.publicConnections.observe(secured, http.StateClosed)
	}
	return secured, nil
}

// The socket's memory stays charged until it has ended, because crypto/tls
// retains the certificate and handshake state after setup.
type ingressTLSConn struct {
	*ingress.Conn
	server   *Server
	socket   net.Conn
	deadline time.Time
	// relayed is a connection that another gateway has opened for a client, as the
	// handshake finds out, before the connection's first request.
	relayed bool
	// attested is whether the client has the proof of the connection.
	attested atomic.Bool
	relaying sync.Once
	owners   *relays
	mu       sync.Mutex
	closed   bool
	release  func()
}

func (c *ingressTLSConn) HandshakeContext(ctx context.Context) error {
	client, err := c.server.admitConnection(c)
	if err != nil {
		return err
	}
	// net/http sets its TLS deadlines after RemoteAddr has parsed PROXY. A
	// handshake-only context prevents that from renewing the setup allowance.
	ctx, cancel := context.WithDeadline(ctx, c.deadline)
	defer cancel()
	return c.Start(ctx, client)
}

// hold keeps the memory until the socket closes, or returns it at once if the
// socket closed during admission.
func (c *ingressTLSConn) hold(release func()) bool {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		release()
		return false
	}
	c.release = release
	c.mu.Unlock()
	return true
}

// evict ends the connection without a word to its client, which may not listen.
// net/http still runs its normal TLS cleanup afterwards. The memory counts as free
// at once, and whoever needs it does not wait for the socket to close.
func (c *ingressTLSConn) evict() {
	c.releaseMemory()
	go c.Reset()
}

// releaseMemory returns the socket's memory once. The lock stays held while it
// does, so eviction, which counts the memory as free as soon as it returns,
// waits for a release that the socket's own end started.
func (c *ingressTLSConn) releaseMemory() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.release != nil {
		c.release()
		c.release = nil
	}
}

// admitConnection charges the memory of a connection and returns the address of its client, or none
// for one that comes through the onion service's relay, which has one address for every Tor client.
func (s *Server) admitConnection(c *ingressTLSConn) (netip.Addr, error) {
	proxied, ok := c.socket.(*proxyproto.Conn)
	if !ok || proxied.ProxyHeader() == nil {
		return netip.Addr{}, errInvalidIngressHeader
	}
	c.relayed = relayedConnection(proxied.ProxyHeader())
	peer, err := netip.ParseAddrPort(c.RemoteAddr().String())
	client := peer.Addr().Unmap()
	if err != nil || client.IsUnspecified() || client.IsMulticast() {
		return netip.Addr{}, errInvalidIngressHeader
	}
	if client == s.config.OnionRelayAddress {
		client = netip.Addr{}
	}
	release, ok := s.memory.confidentialReservation(connectionRetainedBytes)()
	if !ok || !c.hold(release) {
		return netip.Addr{}, errRequestMemoryCapacity
	}
	s.clientSockets.track(c, s.turns.Known(ingress.At(client)))
	return client, nil
}

// The deployment firewall restricts this listener to the load-balancer
// allocation range, the environment's other gateways and the private monitor.
// All must send v2; HTTP forwarding headers never establish client identity.
func proxyIngress(listener net.Listener) net.Listener {
	return &proxyproto.Listener{
		Listener: ingress.Resetting{Listener: listener}, ReadHeaderTimeout: sessionSetupBudget,
		ConnPolicy: func(proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			return proxyproto.REQUIRE, nil
		},
		ValidateHeader: func(header *proxyproto.Header) error {
			if header.Version != 2 || header.Command != proxyproto.PROXY ||
				(header.TransportProtocol != proxyproto.TCPv4 && header.TransportProtocol != proxyproto.TCPv6) {
				return errInvalidIngressHeader
			}
			return nil
		},
	}
}

func (s *Server) serveConfidentialTLS() bool {
	if s == nil || s.secure == nil || s.secure.Certs == nil {
		return false
	}
	switch s.config.Confidential.Environment {
	case "staging", "production":
		return true
	default:
		return false
	}
}

func (s *Server) ordinaryTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		// Go's first records would be as short as a packet, so that a client can read the beginning of
		// an answer sooner. A client uses ours only once an event or all of it has come, and each event
		// has a record of its own anyway.
		DynamicRecordSizingDisabled: true,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		// A hybrid group protects a connection while either of its parts holds, so the hybrids
		// of 256-bit curves stay for the clients that have no other. Without a hybrid, a
		// connection rests on its curve alone. Go ignores this order and prefers
		// X25519MLKEM768, so strongestKeyExchange narrows the list for a client that has
		// SecP384r1MLKEM1024, and takes a 256-bit curve alone only from one that has none of these.
		CurvePreferences: []tls.CurveID{
			tls.SecP384r1MLKEM1024,
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.CurveP384,
		},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if s == nil || s.secure == nil {
				return nil, errors.New("confidential runtime is not initialized")
			}
			return s.secure.Certs.Certificate(hello)
		},
	}
}

func (s *Server) confidentialTLSConfig() *tls.Config {
	return strongestKeyExchange(s.ordinaryTLSConfig())
}

// strongestKeyExchange makes a server use SecP384r1MLKEM1024 with every client that supports
// it. Go's server prefers a hybrid that the client sent a key share for, and Go, OpenSSL and
// BoringSSL clients send X25519MLKEM768's, so a client that supports both would otherwise get
// the weaker one, and an organization that allows only the stronger would refuse a client
// that has it. Such a client pays one more round trip for each new connection.
//
// ML-KEM-1024 alone is for a client that offers no hybrid, as one that follows the NSA's CNSA
// 2.0 does. It rests on one algorithm, so nobody who has a hybrid gets it.
//
// A 256-bit curve alone is for a client that offers nothing else, as Envoy does by default, and
// such a client of TLS 1.2 also gets a certificate on P-256. A refused handshake would tell nobody
// why. The curve does not matter to an encrypted session inside, and a policy can refuse all other
// requests that come over it.
func strongestKeyExchange(config *tls.Config) *tls.Config {
	only := func(version uint16, groups ...tls.CurveID) *tls.Config {
		narrowed := config.Clone()
		narrowed.MinVersion = version
		narrowed.CurvePreferences = groups
		return narrowed
	}
	strongest, alone := only(tls.VersionTLS13, tls.SecP384r1MLKEM1024), only(tls.VersionTLS13, tls.MLKEM1024)
	weakest := only(config.MinVersion, tls.X25519, tls.CurveP256)
	choose := func(hello *tls.ClientHelloInfo) *tls.Config {
		offers := func(group tls.CurveID) bool { return slices.Contains(hello.SupportedCurves, group) }
		// TLS 1.2 has none of the post-quantum groups.
		if slices.Contains(hello.SupportedVersions, tls.VersionTLS13) {
			switch {
			case offers(tls.SecP384r1MLKEM1024):
				return strongest
			case slices.ContainsFunc(keyexchange.PostQuantum, offers):
				return config
			case offers(tls.MLKEM1024):
				return alone
			}
		}
		if !offers(tls.CurveP384) {
			return weakest
		}
		return config
	}
	selected := config.Clone()
	selected.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		chosen := choose(hello)
		if ingress.WantsProof(hello) {
			// A proof is for one connection, so there is nothing to resume.
			chosen = chosen.Clone()
			chosen.SessionTicketsDisabled = true
		}
		return chosen, nil
	}
	return selected
}
