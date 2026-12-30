package stogashttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	ref "github.com/StogasAI/stogas/go/reference"
	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/boottest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel/channeltest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proof"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proof/prooftest"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
)

type sessionTestAttester struct {
	calls atomic.Int64
	block <-chan struct{}
	delay time.Duration
}

func (a *sessionTestAttester) Quote(_ context.Context, data [64]byte) ([]byte, error) {
	a.calls.Add(1)
	if a.block != nil {
		<-a.block
	}
	if a.delay > 0 {
		time.Sleep(a.delay)
	}
	report := make([]byte, 1184)
	binary.LittleEndian.PutUint32(report, 3)
	binary.LittleEndian.PutUint32(report[0x34:], 1)
	copy(report[0x50:0x90], data[:])
	return attest.EncodeEnvelope(attest.Envelope{Provider: attest.ProviderSEVGuest, Report: base64.RawURLEncoding.EncodeToString(report)})
}

const sessionFixtureBoot = `{"fixture":"HTTP adapter only"}`

type sessionHTTPFixture struct {
	server   *Server
	endpoint *httptest.Server
	reporter *sessionTestAttester
	client   *channeltest.Client
	sequence uint64
}

func newSessionHTTPFixture(t *testing.T, next requestHandler, http2 bool) *sessionHTTPFixture {
	return newSessionHTTPFixtureWithReporter(t, next, http2, new(sessionTestAttester))
}

func newSessionHTTPFixtureWithReporter(t *testing.T, next requestHandler, http2 bool, reporter *sessionTestAttester) *sessionHTTPFixture {
	t.Helper()
	f := &sessionHTTPFixture{reporter: reporter, server: newSessionGateway(t, "fixture-owner", reporter)}
	f.endpoint = httptest.NewUnstartedServer(f.server.publicRequests(f.server.sessionTransport(next)))
	f.endpoint.Config.ConnContext = withHTTPConnection
	f.endpoint.Config.ConnState = f.server.clientSockets.observe
	f.endpoint.EnableHTTP2 = http2
	f.endpoint.StartTLS()
	t.Cleanup(f.endpoint.Close)
	var protocol int
	f.client, protocol = openTestSession(t, f.endpoint.Client(), f.endpoint.URL)
	if (protocol == 2) != http2 {
		t.Fatal("fixture used the wrong HTTP version")
	}
	return f
}

// newSessionGateway is a gateway that opens encrypted sessions.
func newSessionGateway(t *testing.T, nodeID string, reporter *sessionTestAttester) *Server {
	t.Helper()
	memory := newRequestMemoryAdmission()
	if err := memory.protectRequestMemory(128 * 1024 * 1024); err != nil {
		t.Fatal(err)
	}
	batcher, err := attest.NewBatcher(reporter, boottest.Shared(t).Keys, memory.confidentialReservation(quoteRetainedBytes))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = batcher.Close(context.Background()) })
	boot := attest.BootEvidence{Document: []byte(sessionFixtureBoot), Inclusion: []byte(`{}`)}
	turns := ingress.NewTurns()
	setup, err := channel.NewServerSetup(attest.Production, boot, time.Minute, batcher, turns)
	if err != nil {
		t.Fatal(err)
	}
	store, err := channel.NewStore(setup, memory.confidentialReservation(encryptedSessionRetainedBytes))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	server := &Server{memory: memory, requests: newRequestDrain(), sessions: store, sessionNodeID: nodeID, turns: turns}
	memory.reclaim = server.reclaimIdleMemory
	return server
}

// openTestSession opens a session of a new client, and returns the HTTP version that it came over.
func openTestSession(t *testing.T, client *http.Client, url string) (session *channeltest.Client, protocol int) {
	t.Helper()
	setup := channeltest.NewSetup(ref.MLKEM1024P384)
	response, err := sendSession(t.Context(), client, url, bytes.NewReader(setup.Hello), "")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	wire, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("setup status %d: %v", response.StatusCode, err)
	}
	return channeltest.NewClient(channeltest.Complete(t, setup, wire, []byte(sessionFixtureBoot))), response.ProtoMajor
}

// sendSession sends a message of an encrypted session, for its owner if it names one.
func sendSession(ctx context.Context, client *http.Client, url string, body io.Reader, owner string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url+sessionPath, body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", sessionContentType)
	if owner != "" {
		request.Header.Set(sessionNodeHeader, owner)
	}
	return client.Do(request)
}

func (f *sessionHTTPFixture) post(t *testing.T, wire []byte, owner bool) *http.Response {
	t.Helper()
	node := ""
	if owner {
		node = f.server.sessionNodeID
	}
	response, err := sendSession(t.Context(), f.endpoint.Client(), f.endpoint.URL, bytes.NewReader(wire), node)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

// request encodes the session's next request, and returns the reader of its response.
func (f *sessionHTTPFixture) request(metadata, body []byte) ([]byte, *channeltest.Reply) {
	return f.requestWithRecordSize(metadata, body, channel.MaxRecordPlaintext)
}

func (f *sessionHTTPFixture) requestWithRecordSize(metadata, body []byte, recordSize int) ([]byte, *channeltest.Reply) {
	number := f.sequence
	f.sequence++
	return f.client.Wire(number, metadata, body, recordSize), f.client.Reply(number)
}

func readSessionResponse(t *testing.T, response *http.Response, records *channeltest.Reply) (sessionResponseMetadata, []byte) {
	t.Helper()
	defer response.Body.Close()
	if response.StatusCode != 200 || response.Header.Get("Content-Type") != sessionContentType {
		t.Fatalf("outer status %d", response.StatusCode)
	}
	var metadata sessionResponseMetadata
	var body []byte
	for {
		finished := records.Finished
		kind, plaintext, err := records.Read(response.Body)
		if err == io.EOF {
			break
		}
		if err != nil || finished {
			t.Fatal("invalid response framing", err)
		}
		switch channel.Kind(kind) {
		case channel.Metadata:
			if metadata.Status != 0 {
				t.Fatal("repeated metadata")
			}
			if err := json.Unmarshal(plaintext, &metadata); err != nil {
				t.Fatal(err)
			}
		case channel.Data:
			if metadata.Status == 0 {
				t.Fatal("body before metadata")
			}
			body = append(body, plaintext...)
		case channel.Padding:
			if len(plaintext) != 0 {
				t.Fatal("nonempty keepalive")
			}
		case channel.Finished:
		default:
			t.Fatal("unexpected record")
		}
	}
	if !records.Finished || metadata.Status == 0 {
		t.Fatal("unauthenticated completion")
	}
	return metadata, body
}

func TestSessionHTTPAcknowledgesBeforeUploadAndPreservesLaterStatus(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP2=%t", http2), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			uploaded := make(chan struct{})
			respond := make(chan struct{})
			addresses := make(chan string, 2)
			var dispatched atomic.Int64
			body := bytes.Repeat([]byte("encrypted upload"), 4096)
			f := newSessionHTTPFixture(t, func(request *requestContext) {
				actual, err := io.ReadAll(request.request.Body)
				if err != nil || !bytes.Equal(actual, body) {
					t.Error("upload failed after receipt", err)
					return
				}
				addresses <- request.request.RemoteAddr
				if dispatched.Add(1) == 1 {
					close(uploaded)
					select {
					case <-respond:
					case <-request.request.Context().Done():
						return
					}
				}
				request.writer.Header().Set("Retry-After", "7")
				request.writer.WriteHeader(http.StatusTooManyRequests)
				_, _ = request.writer.Write([]byte("later rejection"))
			}, http2)
			metadata := []byte(`{"method":"POST","path":"/v1/responses","headers":{}}`)
			wire, decoder := f.request(metadata, body)
			firstEnd := channel.RequestPrefixBytes + int(binary.BigEndian.Uint32(wire[channel.RequestPrefixBytes:]))
			input, output := io.Pipe()
			defer input.Close()
			defer output.Close()
			continueUpload := make(chan struct{})
			written := make(chan error, 1)
			go func() {
				_, err := output.Write(wire[:firstEnd])
				if err == nil {
					select {
					case <-continueUpload:
						_, err = output.Write(wire[firstEnd:])
					case <-ctx.Done():
						err = ctx.Err()
					}
				}
				_ = output.CloseWithError(err)
				written <- err
			}()
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, f.endpoint.URL+sessionPath, input)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", sessionContentType)
			request.Header.Set(sessionNodeHeader, f.server.sessionNodeID)
			response, err := f.endpoint.Client().Do(request)
			if err != nil {
				t.Fatal("receipt waited for upload", err)
			}
			defer response.Body.Close()
			kind, payload, err := decoder.Read(response.Body)
			if err != nil || channel.Kind(kind) != channel.Padding || len(payload) != 0 {
				t.Fatalf("first response was not an authenticated receipt: %v %v", kind, err)
			}
			if response.Close {
				t.Fatal("receipt disabled connection reuse")
			}
			close(continueUpload)
			select {
			case <-uploaded:
			case <-ctx.Done():
				t.Fatal("upload stalled after receipt")
			}
			if err := <-written; err != nil {
				t.Fatal(err)
			}
			close(respond)
			result, actual := readSessionResponse(t, response, decoder)
			if result.Status != http.StatusTooManyRequests || result.Headers["Retry-After"] != "7" || string(actual) != "later rejection" {
				t.Fatalf("receipt changed subsequent response: %#v %q", result, actual)
			}
			wire, decoder = f.request(metadata, body)
			readSessionResponse(t, f.post(t, wire, true), decoder)
			if first, second := <-addresses, <-addresses; first != second {
				t.Fatal("completed request did not reuse its HTTPS connection")
			}
		})
	}
}

func TestSessionHTTPEarlyErrorClosesAbandonedHTTP1Upload(t *testing.T) {
	f := newSessionHTTPFixture(t, func(ctx *requestContext) {
		ctx.writer.WriteHeader(http.StatusTooManyRequests)
	}, false)
	wire, decoder := f.request([]byte(`{"method":"POST","path":"/v1/responses","headers":{}}`), nil)
	firstEnd := channel.RequestPrefixBytes + int(binary.BigEndian.Uint32(wire[channel.RequestPrefixBytes:]))
	connection, err := tls.Dial("tcp", f.endpoint.Listener.Addr().String(), f.endpoint.Client().Transport.(*http.Transport).TLSClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(connection, "POST %s HTTP/1.1\r\nHost: fixture\r\nContent-Type: %s\r\n%s: %s\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n", sessionPath, sessionContentType, sessionNodeHeader, f.server.sessionNodeID, firstEnd); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Write(append(wire[:firstEnd:firstEnd], '\r', '\n')); err != nil {
		t.Fatal(err)
	}
	input := bufio.NewReader(connection)
	response, err := http.ReadResponse(input, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	metadata, _ := readSessionResponse(t, response, decoder)
	if metadata.Status != http.StatusTooManyRequests {
		t.Fatal("lost authenticated error")
	}
	// The server stops waiting for the upload unreadUploadTimeout after its response. A server that
	// keeps waiting fails at go test's -timeout.
	if err := connection.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := input.ReadByte(); err != io.EOF {
		t.Fatal("server retained the abandoned upload after its response", err)
	}
}

// sessionRecords sends a request whose reply this handler writes, and returns the content and the
// lengths of the reply's records after its metadata.
func sessionRecords(t *testing.T, handler func(*requestContext)) (content []byte, lengths []int) {
	t.Helper()
	f := newSessionHTTPFixture(t, handler, true)
	wire, reply := f.request([]byte(`{"method":"POST","path":"/v1/responses","headers":{}}`), []byte("{}"))
	response := f.post(t, wire, true)
	defer response.Body.Close()
	wire, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	started := false
	for len(wire) != 0 {
		size := int(binary.BigEndian.Uint32(wire))
		kind, plaintext, err := reply.Open(wire[:size])
		if err != nil {
			t.Fatal(err)
		}
		if started {
			content, lengths = append(content, plaintext...), append(lengths, size)
		}
		started = started || channel.Kind(kind) == channel.Metadata
		wire = wire[size:]
	}
	if !reply.Finished {
		t.Fatal("the reply did not end")
	}
	return content, lengths
}

// Each event of an encrypted stream is one record, and the records have one size whatever the
// tokens are. The events carry no padding of their own.
func TestSessionHTTPShowsNoTokenLength(t *testing.T) {
	tokens := []string{"a", " considerably", " longer", " internationalization", strings.Repeat("z", 400), "."}
	var events string
	content, lengths := sessionRecords(t, func(ctx *requestContext) {
		ctx.writer.Header().Set("Content-Type", "text/event-stream")
		writer := boundedResponse(ctx, padEvents)
		for _, token := range tokens[:len(tokens)-1] {
			event := "data: {\"delta\":\"" + token + "\"}\n\n"
			events += event
			if _, err := writer.Write([]byte(event)); err != nil {
				t.Error(err)
			}
		}
		last := "data: {\"delta\":\"" + tokens[len(tokens)-1] + "\"}\n\n"
		events += last
		if err := writer.finish([]byte(last)); err != nil {
			t.Error(err)
		}
	})
	want := append(slices.Repeat([]int{channel.RecordOverhead + 512}, len(tokens)), channel.RecordOverhead)
	if !slices.Equal(lengths, want) || string(content) != events {
		t.Fatalf("records of %d bytes carried %d bytes of %d", lengths, len(content), len(events))
	}
}

// A buffered reply is completed as a whole, so its records show only its padded size, and all but
// the last are full.
func TestSessionHTTPShowsOnlyThePaddedSizeOfAReply(t *testing.T) {
	records := func(size int) []int {
		document := []byte(`"` + strings.Repeat("a", size-2) + `"`)
		content, lengths := sessionRecords(t, func(ctx *requestContext) { (&Server{}).writeResponse(ctx, http.StatusOK, document) })
		if !bytes.Equal(content, document) {
			t.Fatalf("read %d bytes of %d", len(content), size)
		}
		return lengths
	}
	step := 8 << 10
	want := []int{channel.MaxRecordBytes, channel.MaxRecordBytes, channel.MaxRecordBytes, channel.MaxRecordBytes, channel.RecordOverhead + 33*step - 4*channel.MaxRecordPlaintext, channel.RecordOverhead}
	for _, size := range []int{32*step + 1, 32*step + 3_000, 33*step - 1, 33 * step} {
		if got := records(size); !slices.Equal(got, want) {
			t.Errorf("a reply of %d bytes took records of %d bytes, want %d", size, got, want)
		}
	}
	if got := records(33*step + 1); slices.Equal(got, want) {
		t.Error("the next size looks the same")
	}
}

func TestSessionHTTPStreamingReplayAndClose(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP2=%t", http2), func(t *testing.T) { testSessionHTTPStreamingReplayAndClose(t, http2) })
	}
}

func testSessionHTTPStreamingReplayAndClose(t *testing.T, http2 bool) {
	var dispatched atomic.Int64
	f := newSessionHTTPFixture(t, func(ctx *requestContext) {
		if ctx.request.Header.Get("Authorization") != "Bearer secret" || ctx.request.URL.Path != "/v1/chat/completions" {
			t.Error("lost encrypted request metadata")
		}
		body, err := io.ReadAll(ctx.request.Body)
		if err != nil {
			ctx.writer.WriteHeader(400)
			return
		}
		dispatched.Add(1)
		ctx.writer.Header().Set("Content-Type", "text/event-stream")
		ctx.writer.Header().Set("X-Secret-Diagnostic", "private")
		ctx.writer.WriteHeader(201)
		_, _ = ctx.writer.Write(body[:len(body)/2])
		_ = http.NewResponseController(ctx.writer).Flush()
		_, _ = ctx.writer.Write(body[len(body)/2:])
	}, http2)
	body := bytes.Repeat([]byte("secret body"), 15000)
	wire, decoder := f.request([]byte(`{"method":"POST","path":"/v1/chat/completions","headers":{"Authorization":"Bearer secret","Content-Type":"application/json"}}`), body)
	response := f.post(t, wire, true)
	if response.Header.Get("X-Secret-Diagnostic") != "" {
		t.Fatal("leaked inner header")
	}
	metadata, actual := readSessionResponse(t, response, decoder)
	if metadata.Status != 201 || !bytes.Equal(actual, body) {
		t.Fatal("response changed")
	}
	response = f.post(t, wire, true)
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.StatusCode != 400 || dispatched.Load() != 1 {
		t.Fatal("duplicate dispatched or created response state")
	}
	wire, decoder = f.request([]byte(`{"method":"DELETE","path":"/v1/session","headers":{}}`), nil)
	metadata, _ = readSessionResponse(t, f.post(t, wire, true), decoder)
	if metadata.Status != 204 || f.server.sessions.Diagnostics().Open != 0 {
		t.Fatal("close did not retire session")
	}
	if got := f.server.memory.reserved.Load(); got != 0 {
		t.Fatalf("retained HTTP memory: %d", got)
	}
	// The setup, and the turns of the first request and of the end. The duplicate cost none.
	if got := f.server.turns.Diagnostics().KeyExchanges.Strangers.Completed; got != 3 {
		t.Fatalf("the session made %d key exchanges", got)
	}
}

func TestSessionHTTPEarlyErrorDoesNotWaitForUpload(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP2=%t", http2), func(t *testing.T) {
			var status atomic.Int64
			f := newSessionHTTPFixture(t, func(ctx *requestContext) {
				ctx.writer.WriteHeader(int(status.Load()))
			}, http2)
			// Consecutive authenticated errors must not wait for a full ciphertext
			// buffer or the unfinished upload, and must leave the session usable.
			for _, code := range []int{http.StatusTooManyRequests, http.StatusBadGateway} {
				status.Store(int64(code))
				func() {
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()
					wire, decoder := f.request([]byte(`{"method":"POST","path":"/v1/responses","headers":{}}`), nil)
					firstEnd := channel.RequestPrefixBytes + int(binary.BigEndian.Uint32(wire[channel.RequestPrefixBytes:]))
					input, output := io.Pipe()
					defer input.Close()
					defer output.Close()
					written := make(chan error, 1)
					go func() {
						_, err := output.Write(wire[:firstEnd])
						written <- err
					}()
					request, err := http.NewRequestWithContext(ctx, http.MethodPost, f.endpoint.URL+sessionPath, input)
					if err != nil {
						t.Fatal(err)
					}
					request.Header.Set("Content-Type", sessionContentType)
					request.Header.Set(sessionNodeHeader, f.server.sessionNodeID)
					response, err := f.endpoint.Client().Do(request)
					if err != nil {
						t.Fatal("error response waited for unfinished upload", err)
					}
					metadata, _ := readSessionResponse(t, response, decoder)
					if metadata.Status != code {
						t.Fatalf("status=%d, want %d", metadata.Status, code)
					}
					if err := <-written; err != nil {
						t.Fatal(err)
					}
				}()
			}
		})
	}
}

func TestSessionHTTPCompletedUploadRejectedBeforeReadDoesNotCancelNextRequest(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%v", http2), func(t *testing.T) {
			addresses := make(chan string, 3)
			f := newSessionHTTPFixture(t, func(ctx *requestContext) {
				addresses <- ctx.request.RemoteAddr
				if ctx.request.Header.Get("Authorization") == "" {
					ctx.writer.WriteHeader(http.StatusUnauthorized)
					return
				}
				if ctx.request.Context().Err() != nil {
					ctx.writer.WriteHeader(499)
					return
				}
				if _, err := io.Copy(io.Discard, ctx.request.Body); err != nil {
					t.Error(err)
				}
				ctx.writer.WriteHeader(http.StatusNoContent)
			}, http2)
			for _, credential := range []string{"", "Bearer accepted", "Bearer accepted"} {
				metadata, err := json.Marshal(sessionRequestMetadata{Method: http.MethodPost, Path: "/v1/responses", Headers: map[string]string{"Authorization": credential}})
				if err != nil {
					t.Fatal(err)
				}
				wire, decoder := f.request(metadata, []byte(`{}`))
				response := f.post(t, wire, true)
				inner, _ := readSessionResponse(t, response, decoder)
				want := http.StatusNoContent
				if credential == "" {
					want = http.StatusUnauthorized
				}
				if inner.Status != want {
					t.Fatalf("inner status = %d, want %d", inner.Status, want)
				}
			}
			first := <-addresses
			for range 2 {
				if <-addresses != first {
					t.Fatal("a completed upload rejected before its read closed its connection")
				}
			}
		})
	}
}

func TestSessionHTTPRejectsBodyBeforeDispatch(t *testing.T) {
	var dispatched atomic.Int64
	f := newSessionHTTPFixture(t, func(ctx *requestContext) {
		if _, err := io.ReadAll(ctx.request.Body); err != nil {
			ctx.writer.WriteHeader(400)
			return
		}
		dispatched.Add(1)
		ctx.writer.WriteHeader(204)
	}, true)
	metadata := []byte(`{"method":"POST","path":"/v1/responses","headers":{}}`)
	for _, invalid := range []struct {
		recordSize int
		mutate     func([]byte) []byte
	}{
		{channel.MaxRecordPlaintext, func(wire []byte) []byte { return wire[:len(wire)-1] }},
		{channel.MaxRecordPlaintext, func(wire []byte) []byte { wire[len(wire)-1] ^= 1; return wire }},
		{channel.MaxRecordPlaintext, func(wire []byte) []byte { return append(wire, 0) }},
		// Only the final upload record may be short.
		{1, func(wire []byte) []byte { return wire }},
	} {
		wire, decoder := f.requestWithRecordSize(metadata, []byte("body"), invalid.recordSize)
		result, _ := readSessionResponse(t, f.post(t, invalid.mutate(wire), true), decoder)
		if result.Status != 400 {
			t.Fatal("accepted invalid body")
		}
	}
	if dispatched.Load() != 0 {
		t.Fatal("invalid input reached dispatch")
	}
}

// A request on a session must reach the gateway that owns it, which refuses it
// inside the session. A closed listener would leave only an unauthenticated
// proxy error, which the SDK cannot safely act on.
func TestPublicDrainRefusesSessionRequestsUntilSessionsEnd(t *testing.T) {
	for _, way := range []string{"HTTP/1.1", "HTTP/2", "another gateway"} {
		t.Run(way, func(t *testing.T) {
			t.Parallel()
			dispatched := func(*requestContext) { t.Error("draining gateway dispatched a session request") }
			var gateway *Server
			var session *sessionHTTPFixture
			var client *http.Client // whose connections lead to the draining gateway
			var ask func(wire []byte) *http.Response
			url := relayURL
			if way == "another gateway" {
				fleet := newRelayFleet(t, func(_ *relayGateway, ctx *requestContext) { dispatched(ctx) }, "owner", "other")
				owner, relayed := fleet.gateways[0].open("192.0.2.10:1"), fleet.gateways[1].client("192.0.2.10:1", true)
				gateway, session, client = fleet.gateways[0].Server, &owner.sessionHTTPFixture, fleet.gateways[0].client("192.0.2.10:1", true)
				ask = func(wire []byte) *http.Response { return owner.send(t, relayed, bytes.NewReader(wire)) }
			} else {
				session = newSessionHTTPFixture(t, dispatched, way == "HTTP/2")
				gateway, client, url = session.server, session.endpoint.Client(), session.endpoint.URL
				gateway.server = session.endpoint.Config
				ask = func(wire []byte) *http.Response { return session.post(t, wire, true) }
			}
			gateway.sessions.Seal()
			drained := make(chan struct{})
			go func() { gateway.drainPublic(); close(drained) }()
			for !gateway.requests.diagnostics().Draining {
				time.Sleep(time.Millisecond)
			}
			// The drain closes idle HTTP/1.1 connections, and a POST that meets that close fails without a retry.
			client.CloseIdleConnections()
			setup, err := sendSession(t.Context(), client, url, bytes.NewReader(sessionTestHello(t)), "")
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, setup.Body)
			setup.Body.Close()
			if setup.StatusCode != http.StatusServiceUnavailable || setup.Header.Get("Stogas-Refused") != "?1" {
				t.Fatalf("draining gateway answered setup with %d", setup.StatusCode)
			}
			time.Sleep(1500 * time.Millisecond)
			wire, decoder := session.request([]byte(`{"method":"POST","path":"/v1/responses","headers":{}}`), []byte("undispatched request body"))
			result, body := readSessionResponse(t, ask(wire), decoder)
			if result.Status != http.StatusServiceUnavailable || !result.Refused || !bytes.Contains(body, []byte("gateway_draining")) {
				t.Fatal("draining gateway did not refuse inside the session")
			}
			select {
			case <-drained:
				t.Fatal("drain closed the listener while a session remained")
			default:
			}
			wire, decoder = session.request([]byte(`{"method":"DELETE","path":"/v1/session","headers":{}}`), nil)
			if result, _ := readSessionResponse(t, ask(wire), decoder); result.Status != http.StatusNoContent {
				t.Fatal("draining prevented authenticated cleanup")
			}
			select {
			case <-drained:
			case <-time.After(5 * time.Second):
				t.Fatal("drain outlived its last session")
			}
			if _, err := sendSession(t.Context(), client, url, bytes.NewReader(sessionTestHello(t)), ""); err == nil {
				t.Fatal("a drained gateway takes connections")
			}
		})
	}
}

// A client cannot choose a gateway: a setup that names any node, even this
// one, is refused before key exchange, and a session request must carry
// exactly one Stogas-Node-ID equal to the node that made its session.
func TestSessionNodeIDReachesOnlyTheSessionOwner(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP/1.1", true: "HTTP/2"}[http2], func(t *testing.T) {
			var dispatched atomic.Int64
			f := newSessionHTTPFixture(t, func(ctx *requestContext) {
				dispatched.Add(1)
				ctx.writer.WriteHeader(http.StatusNoContent)
			}, http2)
			owner := f.server.sessionNodeID
			send := func(wire []byte, values []string) *http.Response {
				request, err := http.NewRequest(http.MethodPost, f.endpoint.URL+sessionPath, bytes.NewReader(wire))
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Content-Type", sessionContentType)
				if values != nil {
					request.Header[http.CanonicalHeaderKey(sessionNodeHeader)] = values
				}
				response, err := f.endpoint.Client().Do(request)
				if err != nil {
					t.Fatal(err)
				}
				return response
			}
			status := func(response *http.Response) int {
				_, _ = io.Copy(io.Discard, response.Body)
				response.Body.Close()
				return response.StatusCode
			}
			for _, values := range [][]string{{owner}, {""}, {"another-owner"}, {owner, owner}} {
				hello := sessionTestHello(t)
				if got := status(send(hello, values)); got != http.StatusServiceUnavailable || f.server.sessions.Diagnostics().Open != 1 {
					t.Fatalf("setup naming %q: status %d, %d sessions", values, got, f.server.sessions.Diagnostics().Open)
				}
			}
			wire, decoder := f.request([]byte(`{"method":"POST","path":"/v1/responses","headers":{}}`), nil)
			for _, values := range [][]string{
				nil,
				{""},
				{"another-owner"},
				{strings.ToUpper(owner)},
				{owner + "-2"},
				{owner, owner},
				{owner + ", " + owner},
			} {
				if got := status(send(wire, values)); got != http.StatusMisdirectedRequest {
					t.Fatalf("request naming %q: status %d, want 421", values, got)
				}
			}
			// No refused request used up the request's number or reached the application.
			if dispatched.Load() != 0 {
				t.Fatal("a misdirected request reached the application")
			}
			if result, _ := readSessionResponse(t, send(wire, []string{owner}), decoder); result.Status != http.StatusNoContent || dispatched.Load() != 1 {
				t.Fatalf("owner's request: status %d", result.Status)
			}
		})
	}
}

func TestSessionHTTPMetadataAndOuterRoutingCannotGrantAuthority(t *testing.T) {
	var dispatched atomic.Int64
	f := newSessionHTTPFixture(t, func(ctx *requestContext) {
		dispatched.Add(1)
		ctx.writer.WriteHeader(204)
	}, true)
	for _, metadata := range []string{
		`{"method":"POST","path":"https://elsewhere.example/v1/responses","headers":{}}`,
		`{"method":"POST","path":"/v1/responses?x=1","headers":{}}`,
		`{"method":"POST","path":"/v1/responses","extra":true,"headers":{}}`,
		`{"method":"POST","path":"/v1/responses","headers":{"X-Test":"ok\r\nInjected: true"}}`,
		`{"method":"POST","path":"/v1/responses","headers":{"Authorization":"one","authorization":"two"}}`,
		`{"method":"POST","path":"/v1/responses","headers":{"Content-Length":"0"}}`,
		`{"method":"POST","path":"/v1/responses","headers":{"Forwarded":"for=somebody"}}`,
		`{"method":"POST","path":"/v1/responses","headers":{"Stogas-Node-ID":"fixture-owner"}}`,
		`{"method":"GET","path":"/diagnostics/v1","headers":{}}`,
		`{"method":"GET","path":"/v1/responses","headers":{}}`,
		`{"method":"POST","path":"/v1/catalog","headers":{}}`,
		`{"method":"GET","path":"/v1/catalog?x=1","headers":{}}`,
		`{"method":"GET","path":"/v1/catalog/parts/","headers":{}}`,
		`{"method":"GET","path":"/v1/catalog/parts/` + strings.Repeat("A", 128) + `","headers":{}}`,
		`{"method":"GET","path":"/v1/catalog/parts/` + strings.Repeat("a", 126) + `/x","headers":{}}`,
		`{"method":"GET","path":"/v1/catalog/parts/` + strings.Repeat("a", 64) + `","headers":{}}`,
	} {
		wire, decoder := f.request([]byte(metadata), nil)
		result, _ := readSessionResponse(t, f.post(t, wire, true), decoder)
		if result.Status != 400 {
			t.Fatalf("accepted metadata %s", metadata)
		}
	}
	wire, decoder := f.request([]byte(`{"method":"DELETE","path":"/v1/session","headers":{}}`), nil)
	response := f.post(t, wire, false)
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.StatusCode != 421 || f.server.sessions.Diagnostics().Open != 1 {
		t.Fatal("unauthenticated routing closed a session")
	}
	// The rejected outer selector never consumed the authenticated request number.
	metadata, _ := readSessionResponse(t, f.post(t, wire, true), decoder)
	if metadata.Status != 204 || dispatched.Load() != 0 {
		t.Fatal("invalid request reached application")
	}
}

func TestSessionHTTPCarriesCatalogReadsWithoutContent(t *testing.T) {
	var paths []string
	f := newSessionHTTPFixture(t, func(ctx *requestContext) {
		paths = append(paths, ctx.request.Method+" "+ctx.request.URL.Path)
		ctx.writer.WriteHeader(204)
	}, true)
	part := "/v1/catalog/parts/" + strings.Repeat("0a", 64)
	for _, path := range []string{"/v1/catalog", part, "/v1/models"} {
		metadata := []byte(`{"method":"GET","path":"` + path + `","headers":{}}`)
		wire, decoder := f.request(metadata, nil)
		if result, _ := readSessionResponse(t, f.post(t, wire, true), decoder); result.Status != 204 {
			t.Fatalf("GET %s answered %d", path, result.Status)
		}
		wire, decoder = f.request(metadata, []byte("content"))
		if result, _ := readSessionResponse(t, f.post(t, wire, true), decoder); result.Status != 400 {
			t.Fatalf("GET %s with content answered %d", path, result.Status)
		}
	}
	if want := []string{"GET /v1/catalog", "GET " + part, "GET /v1/models"}; !slices.Equal(paths, want) {
		t.Fatalf("application saw %v", paths)
	}
}

// A session carries the gateway's own answers compressed to a client that accepts gzip, so a list of
// thousands of deployments stays small. Outside a session such an answer keeps the spaces that hide
// its size.
func TestSessionHTTPCarriesLongAnswersCompressed(t *testing.T) {
	list := make([]string, 10_000)
	for i := range list {
		list[i] = fmt.Sprintf("aws-anthropic-claude-sonnet-%d-us-east-%d", i, i%4)
	}
	text, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	f := newSessionHTTPFixture(t, func(ctx *requestContext) { (&Server{}).writeJSON(ctx, http.StatusOK, list) }, true)
	for accepts, compressed := range map[string]bool{`"Accept-Encoding":"gzip, deflate"`: true, `"accept-encoding":"br"`: false, ``: false} {
		wire, decoder := f.request([]byte(`{"method":"POST","path":"/v1/key/options","headers":{`+accepts+`}}`), []byte("{}"))
		metadata, body := readSessionResponse(t, f.post(t, wire, true), decoder)
		if (metadata.Headers["Content-Encoding"] == "gzip") != compressed || (len(body) < len(text)/5) != compressed {
			t.Fatalf("%q: %d bytes for %d with %v", accepts, len(body), len(text), metadata.Headers)
		}
		if compressed {
			body = unzipped(t, body)
		}
		if !bytes.Equal(body, text) {
			t.Fatalf("%q: the answer is not the list", accepts)
		}
	}
	outside := newTestRequest(t)
	outside.request.Header.Set("Accept-Encoding", "gzip")
	(&Server{}).writeJSON(outside, http.StatusOK, list)
	if response := testResponse(outside); response.Header().Get("Content-Encoding") != "" || !bytes.Equal(bytes.TrimRight(response.Body.Bytes(), " "), text) {
		t.Fatalf("outside a session: %v", response.Header())
	}
}

func TestSessionHTTPTransportMemoryOutlivesApplicationFinalization(t *testing.T) {
	var server *Server
	f := newSessionHTTPFixture(t, func(ctx *requestContext) {
		if _, err := io.ReadAll(ctx.request.Body); err != nil {
			t.Error(err)
			return
		}
		if got := server.memory.reserved.Load(); got != encryptedSessionRetainedBytes+requestRetainedBytes+minimumRequestWeightBytes {
			t.Errorf("duplicated initial reservation: %d", got)
		}
		ctx.memory.release()
		if got := server.memory.reserved.Load(); got != encryptedSessionRetainedBytes+requestRetainedBytes+int64(sessionAdapterRetainedBytes) {
			t.Errorf("released live encryption buffers: %d", got)
		}
		ctx.writer.WriteHeader(204)
	}, true)
	server = f.server
	wire, decoder := f.request([]byte(`{"method":"POST","path":"/v1/responses","headers":{}}`), nil)
	metadata, _ := readSessionResponse(t, f.post(t, wire, true), decoder)
	if metadata.Status != 204 || f.server.memory.reserved.Load() != encryptedSessionRetainedBytes {
		t.Fatal("transport did not release after its final write")
	}
}

func sessionTestHello(t *testing.T) []byte { return channeltest.NewSetup(ref.MLKEM1024P384).Hello }

type delayedSessionInput struct {
	io.Reader
	delayed bool
}

func (r *delayedSessionInput) Read(output []byte) (int, error) {
	if !r.delayed {
		r.delayed = true
		time.Sleep(7 * time.Second)
	}
	return r.Reader.Read(output)
}

type sessionDeadlineRecorder struct{ *httptest.ResponseRecorder }

func (*sessionDeadlineRecorder) SetReadDeadline(time.Time) error  { return nil }
func (*sessionDeadlineRecorder) SetWriteDeadline(time.Time) error { return nil }
func (*sessionDeadlineRecorder) EnableFullDuplex() error          { return nil }

// One address can open a hundred sessions a second, and each is charged for minutes. The flood may
// only displace itself: not the session of a customer, not an idle connection, and no new client.
func TestAFloodOfSessionsKeepsNobodyOut(t *testing.T) {
	const metadata = `{"method":"POST","path":"/v1/chat/completions","headers":{}}`
	var f *sessionHTTPFixture
	f = newSessionHTTPFixture(t, func(ctx *requestContext) {
		f.server.markPaid(ctx, "customer")
		ctx.writer.WriteHeader(http.StatusNoContent)
	}, true)
	send := func() {
		t.Helper()
		wire, reply := f.request([]byte(metadata), nil)
		if status, _ := readSessionResponse(t, f.post(t, wire, true), reply); status.Status != http.StatusNoContent {
			t.Fatalf("inner status %d", status.Status)
		}
	}
	send()
	const room = 300
	f.server.memory.budget = budgetToStart(f.server.memory.confidentialHeadroom + (room+1)*encryptedSessionRetainedBytes)
	peer, socket := net.Pipe()
	defer peer.Close()
	connection := &ingressTLSConn{Conn: ingress.NewTurns().Server(socket, &tls.Config{})}
	f.server.clientSockets.track(connection, ingress.Client{})

	// Sessions that open side by side compete for the memory that each of them frees.
	hello := channeltest.NewSetup(ref.MLKEM1024).Hello
	var flood sync.WaitGroup
	for range 8 {
		flood.Go(func() {
			for range room / 2 {
				if _, _, err := f.server.sessions.Open(t.Context(), ingress.Caller{}, hello); err != nil {
					t.Error(err)
				}
			}
		})
	}
	flood.Wait()
	send()
	// A new client opens its session beside the flood and sends its first request.
	setup := channeltest.NewSetup(ref.MLKEM1024P384)
	response := f.post(t, setup.Hello, false)
	wire, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("the flood kept a new client out: %d %v", response.StatusCode, err)
	}
	f.client, f.sequence = channeltest.NewClient(channeltest.Complete(t, setup, wire, []byte(sessionFixtureBoot))), 0
	send()
	sessions, memory := f.server.sessions.Diagnostics(), f.server.memory.diagnostics()
	if sessions.Rejected != 0 || memory.CapacityRefusals != 0 || sessions.Evicted < room || sessions.Open-sessions.Unpaid != 2 || f.server.clientSockets.idle.closed != 0 {
		t.Fatalf("%+v, %d connections closed", sessions, f.server.clientSockets.idle.closed)
	}
}

func TestSessionSetupAdmissionTracksRetainedCapacityBeforeHardwareWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		memory := &requestMemoryAdmission{budget: budgetToStart(minimumRequestWeightBytes + 2*encryptedSessionRetainedBytes + quoteRetainedBytes)}
		reporter := new(sessionTestAttester)
		batcher, err := attest.NewBatcher(reporter, boottest.Shared(t).Keys, memory.confidentialReservation(quoteRetainedBytes))
		if err != nil {
			t.Fatal(err)
		}
		defer batcher.Close(context.Background())
		turns := ingress.NewTurns()
		setup, err := channel.NewServerSetup(attest.Production, attest.BootEvidence{Document: []byte(`{}`), Inclusion: []byte(`{}`)}, time.Minute, batcher, turns)
		if err != nil {
			t.Fatal(err)
		}
		store, err := channel.NewStore(setup, memory.confidentialReservation(encryptedSessionRetainedBytes))
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		server := &Server{memory: memory, sessions: store, turns: turns}
		hello := sessionTestHello(t)
		open := func() *httptest.ResponseRecorder {
			request := httptest.NewRequest(http.MethodPost, sessionPath, bytes.NewReader(hello))
			request.Header.Set("Content-Type", sessionContentType)
			writer := &sessionDeadlineRecorder{httptest.NewRecorder()}
			server.sessionTransport(func(*requestContext) { t.Fatal("setup reached inference") }).ServeHTTP(writer, request)
			synctest.Wait()
			return writer.ResponseRecorder
		}
		first := open()
		if first.Code != http.StatusOK || open().Code != http.StatusOK {
			t.Fatal("available session capacity was rejected")
		}
		if open().Code != http.StatusServiceUnavailable || reporter.calls.Load() != 2 || memory.reserved.Load() != 2*encryptedSessionRetainedBytes {
			t.Fatal("full capacity spent hardware work or leaked a partial setup")
		}
		var id [32]byte
		copy(id[:], first.Body.Bytes()[6:38])
		store.Remove(id)
		if open().Code != http.StatusOK || reporter.calls.Load() != 3 {
			t.Fatal("freed capacity did not admit immediately")
		}
		store.Close()
		if memory.reserved.Load() != 0 {
			t.Fatal("session cleanup left a reservation")
		}
	})
}

// The setup header names the key exchange, which decides how many bytes the gateway reads.
func TestSessionHTTPSetupReadsTheHelloOfItsKeyExchange(t *testing.T) {
	f := newSessionHTTPFixture(t, func(*requestContext) { t.Fatal("setup reached inference") }, true)
	send := func(hello []byte) (int, []byte) {
		response := f.post(t, hello, false)
		defer response.Body.Close()
		wire, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, wire
	}
	for _, exchange := range channeltest.KeyExchanges {
		hello := channeltest.NewSetup(exchange).Hello
		status, wire := send(hello)
		if status != http.StatusOK || !bytes.HasPrefix(wire, []byte{'S', 'T', 'G', 'S', byte(exchange), 2}) || len(wire) < exchange.SetupPrefixBytes() {
			t.Fatalf("%s: status %d and %d bytes", exchange.Name(), status, len(wire))
		}
		for name, changed := range map[string][]byte{"short": hello[:len(hello)-1], "long": append(slices.Clone(hello), 0)} {
			if status, _ := send(changed); status != http.StatusBadRequest {
				t.Fatalf("%s: a hello that is one byte too %s: status %d", exchange.Name(), name, status)
			}
		}
		// Another key exchange has another size, and 0 and 4 name none.
		for number := range byte(5) {
			if number == byte(exchange) {
				continue
			}
			renamed := slices.Clone(hello)
			renamed[4] = number
			if status, _ := send(renamed); status != http.StatusBadRequest {
				t.Fatalf("a hello of %s as key exchange %d: status %d", exchange.Name(), number, status)
			}
		}
	}
}

func TestSessionHTTPSetupDeadlineIncludesUploadAndStalledQuote(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		blocked := make(chan struct{})
		reporter := &sessionTestAttester{block: blocked}
		var quoteBytes atomic.Int64
		batcher, err := attest.NewBatcher(reporter, boottest.Shared(t).Keys, func() (func(), bool) { quoteBytes.Add(1); return func() { quoteBytes.Add(-1) }, true })
		if err != nil {
			t.Fatal(err)
		}
		defer func() { close(blocked); _ = batcher.Close(context.Background()) }()
		turns := ingress.NewTurns()
		setup, err := channel.NewServerSetup(attest.Production, attest.BootEvidence{Document: []byte(`{}`), Inclusion: []byte(`{}`)}, time.Minute, batcher, turns)
		if err != nil {
			t.Fatal(err)
		}
		store, err := channel.NewStore(setup, func() (func(), bool) { return func() {}, true })
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		server := &Server{memory: newRequestMemoryAdmission(), sessions: store, turns: turns}
		hello := sessionTestHello(t)
		request := httptest.NewRequest(http.MethodPost, sessionPath, &delayedSessionInput{Reader: bytes.NewReader(hello)})
		request.Header.Set("Content-Type", sessionContentType)
		writer := &sessionDeadlineRecorder{httptest.NewRecorder()}
		started := time.Now()
		server.sessionTransport(func(*requestContext) { t.Fatal("setup reached application") }).ServeHTTP(writer, request)
		if elapsed := time.Since(started); elapsed != sessionSetupBudget {
			t.Fatalf("setup budget reset after prefix: %s", elapsed)
		}
		if writer.Code != 503 || store.Diagnostics().Open != 0 || server.memory.reserved.Load() != 0 {
			t.Fatal("expired setup kept HTTP/session state")
		}
		if reporter.calls.Load() != 1 || quoteBytes.Load() != 1 {
			t.Fatal("dispatched hardware work lost its reservation before returning")
		}
	})
}

func TestSessionHTTPBufferedMetadataReceiptsAndOuterQueryRejection(t *testing.T) {
	service, publicKey, boot := testProofService(t)
	var calls atomic.Int32
	var requestID atomic.Pointer[string]
	f := newSessionHTTPFixture(t, func(ctx *requestContext) {
		calls.Add(1)
		if ctx.encrypted == nil || ctx.request.Header.Get("Authorization") != "Bearer secret" {
			t.Error("encrypted credential context lost")
		}
		ctx.body, _ = io.ReadAll(ctx.request.Body)
		resolution := mustResolvedRequest(t, "/v1/chat/completions", string(ctx.body))
		bifrostCtx, state, cancel, err := newRequestContext(ctx, time.Now(), resolution, apiCredential{Raw: "secret"}, "")
		if err != nil {
			t.Error(err)
			ctx.writer.WriteHeader(500)
			return
		}
		defer cancel()
		if !wantsMetadata(bifrostCtx) || state.RequestID == "client-chosen" {
			t.Error("request identity or metadata selection lost")
		}
		state.FinalEvent = servedEvent(state.RequestID)
		requestID.Store(&state.RequestID)
		ctx.writer.Header().Set("Retry-After", "1")
		ctx.writer.Header().Set("X-Internal-Note", "private")
		(&Server{proofs: service}).writeInferenceJSON(ctx, bifrostCtx, state, 429, map[string]any{"error": "limited"})
	}, true)
	body := []byte(`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}]}`)
	metadata, _ := json.Marshal(sessionRequestMetadata{Method: "POST", Path: "/v1/chat/completions", Headers: map[string]string{"Authorization": "Bearer secret", "Content-Type": "application/json", "Stogas-Metadata": "v1", "X-Request-ID": "client-chosen"}})
	wire, decoder := f.request(metadata, body)
	request, err := http.NewRequest(http.MethodPost, f.endpoint.URL+sessionPath+"?unbound=true", bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", sessionContentType)
	request.Header.Set(sessionNodeHeader, f.server.sessionNodeID)
	response, err := f.endpoint.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.StatusCode != 400 || calls.Load() != 0 {
		t.Fatal("outer query reached plaintext handler")
	}
	response = f.post(t, wire, true)
	if response.StatusCode != 200 || response.Header.Get("Retry-After") != "" || response.Header.Get("X-Internal-Note") != "" {
		t.Fatal("inner status/header escaped encryption")
	}
	inner, plain := readSessionResponse(t, response, decoder)
	var result struct {
		Receipt proof.Object `json:"stogas"`
	}
	if err = json.Unmarshal(plain, &result); err != nil {
		t.Fatal(err)
	}
	if inner.Status != 429 || inner.Headers["Retry-After"] != "1" || inner.Headers["X-Request-ID"] != *requestID.Load() || inner.Headers["X-Internal-Note"] != "" {
		t.Fatal("lost inner status, retry guidance or request ID, or sent a private header", inner)
	}
	if !prooftest.VerifyReceipt(publicKey, result.Receipt, boot, body, plain) {
		t.Fatal("binary E2EE receipt does not cover original content")
	}
}
