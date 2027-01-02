package stogashttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	ref "github.com/StogasAI/stogas/go/reference"
	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/boottest"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// readConnectionProof reads the answer to a request for a proof.
func readConnectionProof(response *http.Response) (ref.SessionEvidence, error) {
	defer response.Body.Close()
	encoded, err := io.ReadAll(response.Body)
	if err != nil {
		return ref.SessionEvidence{}, err
	}
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != sessionContentType || response.Header.Get("Cache-Control") != "no-store" {
		return ref.SessionEvidence{}, fmt.Errorf("status %d with %v", response.StatusCode, response.Header)
	}
	return ref.ParseSessionEvidence(encoded)
}

// provesConnection checks, as a client does before it sends anything else, that the evidence is for
// this very connection with this boot.
func provesConnection(evidence ref.SessionEvidence, connection *tls.ConnectionState, boot [64]byte) error {
	exported, err := connection.ExportKeyingMaterial(ref.TLSExporterLabel, nil, 64)
	if err != nil {
		return err
	}
	if evidence.BootSHA512 != boot {
		return errors.New("the evidence is of another boot")
	}
	return ref.VerifyBatchProof(ref.TLSLeaf(byte(attest.Production), boot, [64]byte(exported)), evidence.Proof, [64]byte(evidence.Report[0x50:0x90]))
}

func TestAConnectionIsAttestedOnceItsClientHasTheProof(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP/1.1", true: "HTTP/2"}[http2], func(t *testing.T) {
			gateway := newRelayFleet(t, func(_ *relayGateway, ctx *requestContext) {
				_, _ = io.WriteString(ctx.writer, ctx.transport())
			}, "owner").gateways[0]
			get := func(client *http.Client, path string) *http.Response {
				response, err := client.Get(relayURL + path)
				if err != nil {
					t.Fatal(err)
				}
				return response
			}
			arrives := func(client *http.Client, want string) {
				t.Helper()
				response := get(client, "/v1/models")
				defer response.Body.Close()
				if transport, err := io.ReadAll(response.Body); err != nil || string(transport) != want {
					t.Fatalf("the request came over %q: %v", transport, err)
				}
			}
			client, other := gateway.client("192.0.2.10:1", http2), gateway.client("192.0.2.10:2", http2)
			arrives(client, policy.TransportHTTPS)
			arrives(other, policy.TransportHTTPS)
			var proven []*http.Response
			for range 2 { // A client may ask again.
				response := get(client, sessionPath)
				evidence, err := readConnectionProof(response)
				if err != nil {
					t.Fatal(err)
				}
				if err := provesConnection(evidence, response.TLS, sessionFixtureBoot); err != nil {
					t.Fatal(err)
				}
				proven = append(proven, response)
				arrives(client, policy.TransportAttestedTLS)
				// The same client's other connection has no proof yet, and this one proves nothing about it.
				stranger := get(other, "/v1/models")
				_, _ = io.Copy(io.Discard, stranger.Body)
				stranger.Body.Close()
				if provesConnection(evidence, stranger.TLS, sessionFixtureBoot) == nil {
					t.Fatal("the proof is for another connection too")
				}
				arrives(other, policy.TransportHTTPS)
			}
			for _, response := range proven {
				if (response.ProtoMajor == 2) != http2 {
					t.Fatalf("the proof came over HTTP/%d", response.ProtoMajor)
				}
			}
			// What the proof has cost goes back, and both connections stay open.
			eventually(t, "only the connections are charged", func() bool { return gateway.memory.reserved.Load() == 2*connectionRetainedBytes })
		})
	}
}

func TestOnlyAPlainGetAsksForAProof(t *testing.T) {
	gateway := newRelayFleet(t, func(_ *relayGateway, ctx *requestContext) {
		_, _ = io.WriteString(ctx.writer, ctx.transport())
	}, "owner").gateways[0]
	reporter := new(sessionTestAttester)
	gateway.connections = newSessionGateway(t, "owner", reporter).connections
	older := gateway.client("192.0.2.10:1", false)
	older.Transport.(*http.Transport).TLSClientConfig.MaxVersion = tls.VersionTLS12
	current := gateway.client("192.0.2.10:2", true)
	for _, test := range []struct {
		name, method, path string
		client             *http.Client
	}{
		{"a query", http.MethodGet, sessionPath + "?nonce=1", current},
		{"HEAD", http.MethodHead, sessionPath, current},
		{"PUT", http.MethodPut, sessionPath, current},
		{"DELETE", http.MethodDelete, sessionPath, current},
		{"POST without a session", http.MethodPost, sessionPath, current},
		{"TLS 1.2", http.MethodGet, sessionPath, older},
	} {
		request, err := http.NewRequestWithContext(t.Context(), test.method, relayURL+test.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := test.client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != http.StatusBadRequest || len(body) != 0 {
			t.Fatalf("%s: status %d with %d bytes: %v", test.name, response.StatusCode, len(body), err)
		}
	}
	// Without TLS there is no connection to prove.
	request, writer := httptest.NewRequest(http.MethodGet, sessionPath, nil), &sessionDeadlineRecorder{httptest.NewRecorder()}
	gateway.sessionTransport(func(*requestContext) { t.Error("a request for a proof reached the application") }).ServeHTTP(writer, request)
	if writer.Code != http.StatusBadRequest || reporter.calls.Load() != 0 {
		t.Fatalf("status %d after %d reports", writer.Code, reporter.calls.Load())
	}
	// None of them made its connection an attested one.
	for _, client := range []*http.Client{current, older} {
		response, err := client.Get(relayURL)
		if err != nil {
			t.Fatal(err)
		}
		transport, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if string(transport) != policy.TransportHTTPS {
			t.Fatalf("the request came over %q", transport)
		}
	}
}

// anyConnection is the state of a connection of TLS 1.3, of which both ends export the same.
func anyConnection(t *testing.T) *tls.ConnectionState {
	t.Helper()
	endpoint := httptest.NewTLSServer(http.NotFoundHandler())
	defer endpoint.Close()
	response, err := endpoint.Client().Get(endpoint.URL)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	return response.TLS
}

// askForProof sends a request for a proof past the network, and returns its answer and how long that
// took.
func askForProof(server *Server, connection *tls.ConnectionState) (*httptest.ResponseRecorder, time.Duration) {
	request := httptest.NewRequest(http.MethodGet, sessionPath, nil)
	request.TLS = connection
	writer, started := &sessionDeadlineRecorder{httptest.NewRecorder()}, time.Now()
	server.sessionTransport(func(*requestContext) { panic("a request for a proof reached the application") }).ServeHTTP(writer, request)
	return writer.ResponseRecorder, time.Since(started)
}

func TestAGatewayThatCannotProveAConnectionSaysSo(t *testing.T) {
	connection := anyConnection(t)
	refused := func(t *testing.T, answer *httptest.ResponseRecorder) {
		t.Helper()
		if answer.Code != http.StatusServiceUnavailable || answer.Header().Get("Content-Type") == sessionContentType {
			t.Fatalf("status %d with %v", answer.Code, answer.Header())
		}
	}
	type bubble struct {
		server   *Server
		reporter *sessionTestAttester
	}
	// Each server has memory for one quote beside the least that a gateway needs to take requests.
	in := func(name string, test func(t *testing.T, b bubble)) {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				memory := &requestMemoryAdmission{budget: budgetToStart(minimumRequestWeightBytes + quoteRetainedBytes)}
				reporter := new(sessionTestAttester)
				batcher, err := attest.NewBatcher(reporter, boottest.Shared(t).Keys, memory.confidentialReservation(quoteRetainedBytes))
				if err != nil {
					t.Fatal(err)
				}
				defer batcher.Close(context.Background())
				connections, err := attest.NewConnectionProver(attest.Production, sessionFixtureBoot, batcher)
				if err != nil {
					t.Fatal(err)
				}
				test(t, bubble{&Server{memory: memory, requests: newRequestDrain(), connections: connections}, reporter})
				if err := batcher.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
				if reserved := memory.reserved.Load(); reserved != 0 {
					t.Fatalf("%d bytes stay charged", reserved)
				}
			})
		})
	}
	in("one that proves none", func(t *testing.T, b bubble) {
		b.server.connections = nil
		answer, _ := askForProof(b.server, connection)
		refused(t, answer)
	})
	in("one that drains", func(t *testing.T, b bubble) {
		b.server.requests.close()
		answer, _ := askForProof(b.server, connection)
		refused(t, answer)
		if answer.Header().Get("Stogas-Refused") != "?1" || answer.Header().Get("Connection") != "close" || b.reporter.calls.Load() != 0 {
			t.Fatalf("%v after %d reports", answer.Header(), b.reporter.calls.Load())
		}
	})
	in("one whose memory is full", func(t *testing.T, b bubble) {
		free, ok := b.server.memory.confidentialReservation(int(minimumRequestWeightBytes) + quoteRetainedBytes/2)()
		if !ok {
			t.Fatal("no memory to fill")
		}
		answer, _ := askForProof(b.server, connection)
		refused(t, answer)
		if b.reporter.calls.Load() != 0 {
			t.Fatal("the hardware worked for a proof without room")
		}
		free()
		if answer, _ := askForProof(b.server, connection); answer.Code != http.StatusOK {
			t.Fatalf("status %d once there is room", answer.Code)
		}
	})
	in("one whose hardware stalls", func(t *testing.T, b bubble) {
		blocked := make(chan struct{})
		b.reporter.block = blocked
		answer, waited := askForProof(b.server, connection)
		refused(t, answer)
		if waited != sessionSetupBudget {
			t.Fatalf("waited %s", waited)
		}
		close(blocked)
	})
	in("one that a flood keeps busy", func(t *testing.T, b bubble) {
		blocked := make(chan struct{})
		b.reporter.block = blocked
		go func() {
			time.Sleep(time.Second)
			for range 20 * maxSessionStarts {
				b.server.sessionStarts.begin(t.Context(), http.NewResponseController(new(endableWriter)))
				time.Sleep(time.Millisecond / 8)
			}
		}()
		answer, waited := askForProof(b.server, connection)
		refused(t, answer)
		if waited <= time.Second || waited >= sessionSetupBudget {
			t.Fatalf("waited %s", waited)
		}
		close(blocked)
		time.Sleep(time.Minute)
	})
}

// A batch ends in one report, however many clients wait for it, and none of them gets what another has.
func TestClientsShareAReportAndNoProof(t *testing.T) {
	gateway := newRelayFleet(t, func(*relayGateway, *requestContext) {}, "owner").gateways[0]
	blocked := make(chan struct{})
	reporter := &sessionTestAttester{block: blocked}
	gateway.connections = newSessionGateway(t, "owner", reporter).connections
	const clients = 40
	type result struct {
		evidence   ref.SessionEvidence
		connection *tls.ConnectionState
		err        error
	}
	results := make(chan result, clients)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for i := range clients {
		client := gateway.client(fmt.Sprintf("192.0.2.%d:1", i+1), true)
		go func() {
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, relayURL+sessionPath, nil)
			if err != nil {
				results <- result{err: err}
				return
			}
			response, err := client.Do(request)
			if err != nil {
				results <- result{err: err}
				return
			}
			evidence, err := readConnectionProof(response)
			results <- result{evidence, response.TLS, err}
		}()
	}
	// The first report ends once every client has asked, however slowly they connect.
	asked := func() int {
		gateway.sessionStarts.mu.Lock()
		defer gateway.sessionStarts.mu.Unlock()
		return len(gateway.sessionStarts.waiting)
	}
	for asked() < clients && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	close(blocked)
	var all []result
	for range clients {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		all = append(all, r)
	}
	reports := make(map[[64]byte]int)
	for i, own := range all {
		if err := provesConnection(own.evidence, own.connection, sessionFixtureBoot); err != nil {
			t.Fatal(err)
		}
		if provesConnection(own.evidence, all[(i+1)%clients].connection, sessionFixtureBoot) == nil {
			t.Fatal("a client has the proof of another")
		}
		reports[[64]byte(own.evidence.Report[0x50:0x90])]++
	}
	if len(reports) != int(reporter.calls.Load()) || len(reports) > clients/2 {
		t.Fatalf("%d reports for %d clients", len(reports), clients)
	}
}

// receivedConn keeps what a client receives, as the network carries it.
type receivedConn struct {
	net.Conn
	bytes.Buffer
}

func (c *receivedConn) Read(data []byte) (int, error) {
	n, err := c.Conn.Read(data)
	c.Buffer.Write(data[:n])
	return n, err
}

func (c *receivedConn) Write(data []byte) (int, error) { return c.Conn.Write(data) }

// A client asks for the proof with the last message of its handshake, and TCP sends ten packets before
// it hears from the client again. So the proof comes after one round trip if it fits into those with
// everything that the gateway says before it. One packet stays free for a network whose packets are
// smaller.
func TestAProofComesAfterOneRoundTrip(t *testing.T) {
	gateway := newRelayFleet(t, func(*relayGateway, *requestContext) {}, "owner").gateways[0]
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	for _, test := range []struct {
		name    string
		groups  []tls.CurveID
		resumes bool
	}{
		{"attested TLS", []tls.CurveID{tls.SecP384r1MLKEM1024}, false},
		{"attested TLS for CNSA 2.0", []tls.CurveID{tls.MLKEM1024}, false},
		{"another client", nil, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			tickets := tls.NewLRUClientSessionCache(1)
			var received *receivedConn
			var greeting int
			transport := &http.Transport{Protocols: protocols, DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				raw, err := gateway.connect(ctx, "192.0.2.10:1")
				if err != nil {
					return nil, err
				}
				received = &receivedConn{Conn: raw}
				conn := tls.Client(received, &tls.Config{
					InsecureSkipVerify: true, ServerName: "gateway.test", CurvePreferences: test.groups, NextProtos: []string{"h2"}, ClientSessionCache: tickets,
				})
				err = conn.HandshakeContext(ctx)
				greeting = received.Len()
				return conn, err
			}}
			defer transport.CloseIdleConnections()
			response, err := (&http.Client{Transport: transport}).Get(relayURL + sessionPath)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := readConnectionProof(response); err != nil {
				t.Fatal(err)
			}
			if _, resumes := tickets.Get("gateway.test"); resumes != test.resumes {
				t.Errorf("the client has a ticket: %v", resumes)
			}
			if test.resumes {
				return
			}
			const packet = 1448 // bytes that an Ethernet packet has for TLS
			answer := received.Bytes()[greeting:]
			if records := bytes.Count(answer[:5], []byte{23, 3, 3}); records != 1 || len(answer) != 5+int(binary.BigEndian.Uint16(answer[3:])) || len(answer) > 9*packet {
				t.Errorf("%d bytes came, which begin with %x", len(answer), answer[:5])
			}
		})
	}
}
