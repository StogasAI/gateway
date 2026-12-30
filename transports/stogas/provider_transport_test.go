package stogas

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/chutese2ee"
	"github.com/maximhq/bifrost/transports/stogas/keyexchange"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
	"github.com/valyala/fasthttp"
	"golang.org/x/sys/unix"
)

// sendThrough sends one request through a transport, as the client of a core provider does.
func sendThrough(ctx context.Context, transport fasthttp.RoundTripper, request *fasthttp.Request, response *fasthttp.Response) error {
	return providerutils.DoStreamingRequest(ctx, &fasthttp.Client{Transport: transport, RetryIfErr: retryUnsent}, request, response)
}

// localClients are the clients of a gateway in local development, which reach a test's servers.
func localClients() providerio.Clients {
	return providerio.Connections{AllowPrivateNetwork: true}.Clients(newProviderClient)
}

// confidentialClients are the clients of a confidential gateway, which trust a test's server.
func confidentialClients(trusted *tls.Config) providerio.Clients {
	return providerio.Connections{Confidential: true, AllowPrivateNetwork: true, TLS: trusted}.Clients(newProviderClient)
}

// keyExchangeServer is a provider that offers only the given TLS 1.3 groups, with the TLS
// configuration of a client that trusts its certificate.
func keyExchangeServer(t *testing.T, groups []tls.CurveID, handler http.HandlerFunc) (string, *tls.Config) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: groups}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return server.URL, &tls.Config{RootCAs: roots}
}

// A confidential gateway sends a call only over the key exchange that the catalog states for the
// call's route: a post-quantum hybrid where the route states postQuantumTls, and a hybrid or
// P-384 where it does not. No call rests on a 256-bit curve alone, and a call that names no route
// requires a hybrid.
func TestAConfidentialGatewayRefusesAKeyExchangeBelowTheRoutesRule(t *testing.T) {
	type call struct {
		name        string
		postQuantum *bool
		sent        bool
	}
	for _, server := range []struct {
		name   string
		groups []tls.CurveID
		calls  []call
	}{
		{"a host with a post-quantum hybrid", []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384, tls.X25519}, []call{
			{"a route that states it", new(true), true}, {"a route that does not", new(false), true}, {"no route", nil, true},
		}},
		{"a host with P-384 and no hybrid", []tls.CurveID{tls.CurveP384, tls.X25519}, []call{
			{"a route that states it", new(true), false}, {"a route that does not", new(false), true}, {"no route", nil, false},
		}},
		{"a host with 256-bit curves only", []tls.CurveID{tls.X25519, tls.CurveP256}, []call{
			{"a route that states it", new(true), false}, {"a route that does not", new(false), false}, {"no route", nil, false},
		}},
	} {
		var served atomic.Int64
		url, trusted := keyExchangeServer(t, server.groups, func(w http.ResponseWriter, _ *http.Request) {
			served.Add(1)
			_, _ = io.WriteString(w, "ok")
		})
		transport := &providerTransport{confidentialClients(trusted)}
		for _, test := range server.calls {
			t.Run(server.name+", "+test.name, func(t *testing.T) {
				before := served.Load()
				ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
				if test.postQuantum != nil {
					providerio.SetKeyExchange(ctx, *test.postQuantum)
				}
				request, response := fasthttp.AcquireRequest(), fasthttp.AcquireResponse()
				defer fasthttp.ReleaseRequest(request)
				defer fasthttp.ReleaseResponse(response)
				request.SetRequestURI(url)
				err := sendThrough(ctx, transport, request, response)
				if sent := err == nil && string(response.Body()) == "ok"; sent != test.sent || served.Load()-before != map[bool]int64{true: 1}[test.sent] {
					t.Fatalf("sent = %t (%v), served %d, want sent %t", sent, err, served.Load()-before, test.sent)
				}
				if err != nil && !providerutils.RequestNotSent(err) {
					t.Fatalf("a refused key exchange = %v, want a call that was not sent", err)
				}
			})
		}
	}
}

// A confidential gateway moves its calls to the strongest hybrid of a host that selects a weaker one
// while it is offered, on both kinds of route.
func TestAConfidentialGatewayUsesTheStrongestHybridOfAHost(t *testing.T) {
	url, trusted := keyExchangeServer(t, []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}, func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, request.TLS.CurveID.String())
	})
	transport := &providerTransport{confidentialClients(trusted)}
	for _, postQuantum := range []bool{true, false} {
		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		providerio.SetKeyExchange(ctx, postQuantum)
		call := func() string {
			request, response := fasthttp.AcquireRequest(), fasthttp.AcquireResponse()
			defer fasthttp.ReleaseRequest(request)
			defer fasthttp.ReleaseResponse(response)
			request.SetRequestURI(url)
			if err := sendThrough(ctx, transport, request, response); err != nil {
				t.Fatal(err)
			}
			return string(response.Body())
		}
		if first := call(); first != tls.X25519MLKEM768.String() {
			t.Fatalf("the first call uses %s, so this host shows nothing", first)
		}
		for deadline := time.Now().Add(10 * time.Second); call() != tls.SecP384r1MLKEM1024.String(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the calls never moved to the strongest hybrid")
			}
		}
	}
}

// A gateway that is not confidential, or runs in local development, requires no key exchange,
// and its one client serves every route.
func TestAGatewayOutsideConfidentialProductionRequiresNoKeyExchange(t *testing.T) {
	var served atomic.Int64
	url, trusted := keyExchangeServer(t, []tls.CurveID{tls.X25519}, func(http.ResponseWriter, *http.Request) { served.Add(1) })
	clients := providerio.Connections{AllowPrivateNetwork: true, TLS: trusted}.Clients(newProviderClient)
	if clients.PostQuantum != clients.HybridOrP384 {
		t.Fatal("two clients without a key exchange rule")
	}
	request, response := fasthttp.AcquireRequest(), fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(request)
	defer fasthttp.ReleaseResponse(response)
	request.SetRequestURI(url)
	if err := sendThrough(t.Context(), &providerTransport{clients}, request, response); err != nil || served.Load() != 1 {
		t.Fatalf("served %d: %v", served.Load(), err)
	}
}

// The rule that the gateway sets on a provider call reaches the transport through core, for a
// buffered reply and for a stream, and a stream's first bytes arrive before the provider ends it.
func TestCorePassesARoutesKeyExchangeToItsCall(t *testing.T) {
	release := make(chan struct{})
	var served atomic.Int64
	url, trusted := keyExchangeServer(t, []tls.CurveID{tls.CurveP384}, func(w http.ResponseWriter, request *http.Request) {
		served.Add(1)
		if request.Header.Get("Accept") != "text/event-stream" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[{"type":"text","text":"hello"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-haiku-5-5\",\"content\":[],\"usage\":{\"input_tokens\":1,\"output_tokens\":0}}}\n\n"+
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n"+
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-request.Context().Done():
		}
		_, _ = io.WriteString(w, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"+
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":1}}\n\n"+
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	})
	implementation, err := newCoreProvider(schemas.Anthropic, schemas.Anthropic, url, &providerTransport{confidentialClients(trusted)})
	if err != nil {
		t.Fatal(err)
	}
	gateway := providers{schemas.Anthropic: {implementation, schemas.Key{Value: literalSecret("test-key")}}}
	call := func(postQuantum, streaming bool) (*schemas.BifrostContext, *schemas.BifrostRequest) {
		ctx := testCallContext(t, nil)
		providerio.SetKeyExchange(ctx, postQuantum)
		return ctx, testCall(schemas.Anthropic, "claude-haiku-5-5", false, streaming)
	}

	if _, failure := gateway.Call(call(true, false)); failure == nil || served.Load() != 0 {
		t.Fatalf("a route that states postQuantumTls reached a host without a hybrid: served %d", served.Load())
	}
	if response, failure := gateway.Call(call(false, false)); failure != nil || len(response.ChatResponse.Choices) != 1 || served.Load() != 1 {
		t.Fatalf("a route without postQuantumTls: %+v, served %d", failure, served.Load())
	}
	if _, failure := gateway.Stream(call(true, true)); failure == nil || served.Load() != 1 {
		t.Fatalf("a stream on a route that states postQuantumTls reached a host without a hybrid: served %d", served.Load())
	}
	// The provider holds the stream open until its first text arrived here.
	stream, failure := gateway.Stream(call(false, true))
	close(release)
	if failure != nil {
		t.Fatalf("stream: %+v", failure.Error)
	}
	last := stream.Started[len(stream.Started)-1].BifrostChatResponse
	if last == nil || last.Choices[0].Delta == nil || last.Choices[0].Delta.Content == nil || *last.Choices[0].Delta.Content != "hello" {
		t.Fatal("the stream's text did not arrive while the provider held the stream open")
	}
	streamChunks(t, stream)
}

// A confidential gateway's two clients differ only in the key exchange, and every provider sends
// its calls through them, Chutes on its standard route.
func TestConfidentialProviderClientsDifferOnlyInTheKeyExchange(t *testing.T) {
	clients := confidentialClients(nil)
	for name, test := range map[string]struct {
		client *fasthttp.Client
		groups []tls.CurveID
	}{
		"post-quantum":    {clients.PostQuantum, keyexchange.PostQuantum},
		"hybrid or P-384": {clients.HybridOrP384, keyexchange.HybridOrP384},
	} {
		config := test.client.TLSConfig
		if config == nil || config.MinVersion != tls.VersionTLS13 || !slices.Equal(config.CurvePreferences, test.groups) {
			t.Fatalf("%s client TLS = %#v", name, config)
		}
	}
	if a, b := clients.PostQuantum, clients.HybridOrP384; a == b || a.MaxConnsPerHost != b.MaxConnsPerHost || a.ReadTimeout != b.ReadTimeout || a.MaxIdleConnDuration != b.MaxIdleConnDuration {
		t.Fatal("the two clients differ in more than the key exchange")
	}
}

type recordingEncryptedTransport struct{ calls atomic.Int64 }

func (r *recordingEncryptedTransport) RoundTrip(*fasthttp.HostClient, *fasthttp.Request, *fasthttp.Response) (bool, error) {
	r.calls.Add(1)
	return false, nil
}

func newTestChutesTransport(encrypted fasthttp.RoundTripper) *chutesTransport {
	return &chutesTransport{encrypted: encrypted, standard: &providerTransport{localClients()}}
}

func chutesChatRequest(url string) *fasthttp.Request {
	request := fasthttp.AcquireRequest()
	request.SetRequestURI(url + "/v1/chat/completions")
	request.Header.SetMethod(http.MethodPost)
	request.Header.Set("Authorization", "Bearer sk-test")
	request.Header.SetContentType("application/json")
	request.SetBodyString(`{"model":"zai-org/GLM-5.2-Fast","messages":[{"role":"user","content":"hi"}]}`)
	return request
}

func TestChutesStandardCallReachesOnlyChutesAPIOverTheStandardClient(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"c","object":"chat.completion","created":1,"model":"glm-5.2-fast-preview","choices":[]}`))
	}))
	defer server.Close()
	encrypted := &recordingEncryptedTransport{}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	SetChutesCall(ctx, &catalog.ResolvedRequest{Deployment: catalog.Deployment{}}, 1, nil)
	if err := sendThrough(ctx, newTestChutesTransport(encrypted), chutesChatRequest(server.URL), fasthttp.AcquireResponse()); err != nil {
		t.Fatal(err)
	}
	if encrypted.calls.Load() != 0 {
		t.Fatal("a standard call reached the encrypted transport")
	}
	if len(paths) != 1 || paths[0] != "/v1/chat/completions" {
		t.Fatalf("standard call reached %v, want only /v1/chat/completions", paths)
	}
}

// A Standard operator is a third party, so its streamed reply must stop at the limit that every
// provider reply has, which fasthttp's own body limit does not apply to streams.
func TestChutesStandardStreamStopsAtTheProviderResponseLimit(t *testing.T) {
	chunk := bytes.Repeat([]byte("a"), 1<<20)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for written := 0; written <= maxProviderResponseBodySize; written += len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer server.Close()
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	SetChutesCall(ctx, &catalog.ResolvedRequest{Deployment: catalog.Deployment{}}, 1, nil)
	response := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseResponse(response)
	response.StreamBody = true
	if err := sendThrough(ctx, newTestChutesTransport(&recordingEncryptedTransport{}), chutesChatRequest(server.URL), response); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, response.BodyStream()); !errors.Is(err, providerio.ErrTooLarge) {
		t.Fatalf("reading a streamed reply over the limit = %v, want providerio.ErrTooLarge", err)
	}
}

func TestChutesStandardConnectFailureIsNotSent(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	SetChutesCall(ctx, &catalog.ResolvedRequest{Deployment: catalog.Deployment{}}, 1, nil)
	err = sendThrough(ctx, newTestChutesTransport(&recordingEncryptedTransport{}), chutesChatRequest("http://"+address), fasthttp.AcquireResponse())
	if err == nil || !providerutils.RequestNotSent(err) || !isStandardCall(ctx) {
		t.Fatalf("standard connect failure = %v, want a not-sent error on a standard call", err)
	}
}

func TestChutesEncryptedCallNeverReachesThePlainUpstream(t *testing.T) {
	var plain atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { plain.Add(1) }))
	defer server.Close()
	encrypted := &recordingEncryptedTransport{}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	SetChutesCall(ctx, &catalog.ResolvedRequest{Deployment: catalog.Deployment{
		DataHandling: catalog.DataHandling{EndToEndEncrypted: true},
		Upstream:     catalog.Upstream{ChuteID: "08901219-159f-55a7-87cf-9d0d02744668", GPUCount: new(8)},
	}}, 1, nil)
	if err := sendThrough(ctx, newTestChutesTransport(encrypted), chutesChatRequest(server.URL), fasthttp.AcquireResponse()); err != nil {
		t.Fatal(err)
	}
	if encrypted.calls.Load() != 1 || plain.Load() != 0 {
		t.Fatalf("encrypted calls = %d, plain requests = %d", encrypted.calls.Load(), plain.Load())
	}
}

func TestChutesCallWithoutRouteDecisionIsRefusedBeforeSending(t *testing.T) {
	var plain atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { plain.Add(1) }))
	defer server.Close()
	encrypted, err := newChutesE2EETransport(Config{ChutesAPIKey: "sk-test"})
	if err != nil {
		t.Fatal(err)
	}
	defer encrypted.Close()
	ctx := testCallContext(t, nil)
	err = sendThrough(ctx, newTestChutesTransport(encrypted), chutesChatRequest(server.URL), fasthttp.AcquireResponse())
	var refused *outcome.Error
	if !errors.As(err, &refused) || refused.Outcome != outcome.ProviderUnavailable || !chutese2ee.NotSent(ctx) || plain.Load() != 0 {
		t.Fatalf("the call failed with %v after %d plain requests", err, plain.Load())
	}
}

// vanish makes the other end of conn see a machine that is gone. The kernel of conn's side drops each
// packet without a signature from then on, and the other end signs none.
func vanish(t *testing.T, conn net.Conn) {
	t.Helper()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Error(err)
		return
	}
	signature := unix.TCPMD5Sig{Keylen: 1}
	peer := (*unix.RawSockaddrInet4)(unsafe.Pointer(&signature.Addr))
	peer.Family = unix.AF_INET
	copy(peer.Addr[:], conn.RemoteAddr().(*net.TCPAddr).IP.To4())
	if controlled := raw.Control(func(fd uintptr) {
		err = unix.SetsockoptTCPMD5Sig(int(fd), unix.IPPROTO_TCP, unix.TCP_MD5SIG, &signature)
	}); controlled != nil || err != nil {
		t.Errorf("the server cannot vanish: %v, %v", controlled, err)
	}
}

type connKey struct{}

// A machine that fails, or a network that does, sends no reset. Whatever a call was doing then, it ends
// after 25 seconds with a lost connection, so that a retry or a fallback can follow. Linux alone would
// repeat a request that nobody received for more than 15 minutes.
func TestACallEndsSoonAfterItsProviderVanished(t *testing.T) {
	t.Parallel()
	const reply = `{"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"gpt-5","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}]}`
	const started = `data: {"id":"chatcmpl-1","object":"chat.completion.chunk","created":1,"model":"gpt-5","choices":[{"index":0,"delta":{"role":"assistant","content":"hi"}}]}` + "\n\n"
	for _, moment := range []string{"before the request", "before the reply", "in the middle of a stream"} {
		t.Run(moment, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			conns, ended := make(chan net.Conn, 1), make(chan struct{})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, request.Body)
				conn := request.Context().Value(connKey{}).(net.Conn)
				if moment == "before the request" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, reply)
					conns <- conn
					return
				}
				if moment == "in the middle of a stream" {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, started)
					w.(http.Flusher).Flush()
				}
				// What was sent so far arrives first.
				time.Sleep(200 * time.Millisecond)
				vanish(t, conn)
				<-ended
			}))
			server.Config.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
				return context.WithValue(ctx, connKey{}, conn)
			}
			server.Start()
			t.Cleanup(server.Close)
			t.Cleanup(func() { close(ended) })

			gateway := testProviders(t, schemas.OpenAI, server.URL)
			call := func() *schemas.BifrostError {
				// The limits of the request itself come later.
				ctx, cancel := schemas.NewBifrostContextWithTimeout(t.Context(), time.Minute)
				t.Cleanup(cancel)
				if moment != "in the middle of a stream" {
					SetState(ctx, testCallState(schemas.OpenAI, schemas.ChatCompletionRequest))
					_, failure := gateway.Call(ctx, testCall(schemas.OpenAI, "gpt-5", false, false))
					return failure
				}
				SetState(ctx, testCallState(schemas.OpenAI, schemas.ChatCompletionStreamRequest))
				stream, failure := gateway.Stream(ctx, testCall(schemas.OpenAI, "gpt-5", false, true))
				if failure != nil {
					t.Fatalf("the stream did not start: %s", failure.GetErrorString())
				}
				for chunk := range stream.Chunks {
					if chunk.BifrostError != nil {
						failure = chunk.BifrostError
					}
				}
				return failure
			}
			if moment == "before the request" {
				if failure := call(); failure != nil {
					t.Fatal(failure.GetErrorString())
				}
				vanish(t, <-conns)
			}
			start := time.Now()
			failure := call()
			if took := time.Since(start); took < 20*time.Second || took > 35*time.Second {
				t.Errorf("the call ended after %s", took)
			}
			if got := outcome.Of(failure); got != outcome.ConnectionError || calls.Load() != 1 {
				t.Errorf("%d requests arrived, and the call ended as %s: %s", calls.Load(), got, failure.GetErrorString())
			}
		})
	}
}

// A server that takes nothing more of a request for as long gets no more time either. It cannot have
// run a request that it does not have, so the call may go out again.
func TestACallEndsWhenItsProviderStopsReading(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		if conn, err := listener.Accept(); err == nil {
			accepted <- conn
		}
	}()
	request, response := fasthttp.AcquireRequest(), fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(request)
	defer fasthttp.ReleaseResponse(response)
	request.SetRequestURI("http://" + listener.Addr().String())
	request.Header.SetMethod(http.MethodPost)
	request.SetBodyRaw(make([]byte, 64<<20)) // more than the kernel takes for a server that does not read
	start := time.Now()
	err = sendThrough(t.Context(), &providerTransport{localClients()}, request, response)
	if took := time.Since(start); !providerutils.RequestNotSent(err) || took < 20*time.Second || took > 35*time.Second {
		t.Fatalf("the call ended after %s: %v", took, err)
	}
	_ = (<-accepted).Close()
}
