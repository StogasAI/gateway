package exporter

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"

	"github.com/maximhq/bifrost/core/network"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
)

// Why a test record got no answer from its receiver. The classes say what the
// person who set the destination can change, and never repeat an error's text,
// which could name an address inside a network.
const (
	// TestErrorDNS is a host that did not resolve.
	TestErrorDNS = "dns"
	// TestErrorAddress is a URL that delivery refuses: a host that resolves to
	// an address that is not public, or plain HTTP outside local development.
	TestErrorAddress = "address"
	// TestErrorTLS is a failed handshake, such as a certificate that does not
	// verify for the host.
	TestErrorTLS = "tls"
	// TestErrorTimeout is a receiver that did not answer within the time of
	// one delivery attempt.
	TestErrorTimeout = "timeout"
	// TestErrorConnection is every other failure to connect or to exchange the
	// request and its answer.
	TestErrorConnection = "connection"
)

// ErrTestCapacity is the gateway's shared memory refusing the test, as it
// refuses a request.
var ErrTestCapacity = errors.New("export test memory unavailable")

// TestRecord is the record that a test sends: a request record as the gateway
// writes them, the model that its trace names, and the bodies of the request
// and response for destinations that take bodies.
type TestRecord struct {
	RequestID         string
	Event             any
	Model             string
	Request, Response []byte
}

// TestResult is the receiver's status, or the reason it gave none.
type TestResult struct {
	Status int
	Error  string
}

// Test posts the record once to each destination and waits for the answers. It
// sends what delivery would: the same client and address checks, the
// destination's headers, signature and format, and bodies for a destination
// that takes any. The record holds "test": true, which a trace carries as
// stogas.test, so a receiver can tell it from a request's. Sampling does not
// apply, since a test that a sample left out would say nothing. One attempt
// bounds what a caller can make a gateway send, and reports a receiver that
// fails only sometimes as it is. Destinations that name one receiver share one
// record and its result.
func (e *Engine) Test(ctx context.Context, destinations []exportconfig.Destination, test TestRecord) ([]TestResult, error) {
	encoded, err := json.Marshal(test.Event)
	if err != nil || len(encoded) < 2 || encoded[0] != '{' {
		return nil, errTraceRecord
	}
	marked := append(encoded[:len(encoded)-1:len(encoded)-1], `,"test":true}`...)
	receivers := make([]destination, 0, len(destinations))
	receiver := make([]int, len(destinations))
next:
	for i, d := range destinations {
		content := d.ContentReach() > 0
		for j := range receivers {
			if receivers[j].SameReceiver(d) {
				receivers[j].content = receivers[j].content || content
				receiver[i] = j
				continue next
			}
		}
		receiver[i] = len(receivers)
		receivers = append(receivers, destination{Destination: d, content: content})
	}
	held := &reservation{engine: e, lease: e.options.NewLease()}
	r := &record{requestID: test.RequestID, reservation: held}
	defer r.release()
	// Releasing the record erases every part, so it holds its own copies of
	// the caller's bodies.
	request, response := bytes.Clone(test.Request), bytes.Clone(test.Response)
	bodies := &traceBodies{request: request, response: response}
	r.payloads[formJSON].parts = [][]byte{marked}
	r.payloads[formJSONContent].parts = [][]byte{marked[:len(marked)-1], []byte(`,"request":`), request, []byte(`,"response":`), response, {'}'}}
	size := len(receivers)*deliveryStateBytes + len(marked) + len(request) + len(response)
	for _, d := range receivers {
		f := d.form()
		if f < formTrace141 || r.payloads[f].parts != nil {
			continue
		}
		v, content := f.trace()
		traced := bodies
		if !content {
			traced = nil
		}
		trace, err := traceExport(marked, nil, Trace{Model: test.Model}, traced, v)
		if err != nil {
			return nil, err
		}
		r.payloads[f].parts = [][]byte{trace}
		size += cap(trace)
	}
	if !held.grow(size) {
		return nil, ErrTestCapacity
	}
	for f := range r.payloads {
		for _, part := range r.payloads[f].parts {
			r.payloads[f].size += int64(len(part))
		}
	}
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	sent := make([]TestResult, len(receivers))
	var wait sync.WaitGroup
	for i, d := range receivers {
		wait.Go(func() { sent[i] = e.client.test(ctx, d, r) })
	}
	wait.Wait()
	results := make([]TestResult, len(destinations))
	for i := range destinations {
		results[i] = sent[receiver[i]]
		if results[i].Error == testErrorMemory {
			return nil, ErrTestCapacity
		}
	}
	return results, nil
}

// testErrorMemory is a connection that the shared memory refused, which fails
// the whole test as the gateway's and not the receiver's.
const testErrorMemory = "memory"

func (c deliveryClient) test(ctx context.Context, d destination, r *record) TestResult {
	req, _ := c.request(ctx, d, []entry{{r, d.form()}})
	if req == nil {
		return TestResult{Error: TestErrorAddress}
	}
	// A handshake can end after the attempt's time, on the connection's own goroutine.
	var handshakeFailed atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err != nil {
				handshakeFailed.Store(true)
			}
		},
	}))
	response, err := c.client.Do(req)
	if err == nil {
		response.Body.Close()
		return TestResult{Status: response.StatusCode}
	}
	var timeout net.Error
	var lookup *net.DNSError
	switch {
	case errors.Is(err, errConnectionMemory):
		return TestResult{Error: testErrorMemory}
	case ctx.Err() != nil || errors.As(err, &timeout) && timeout.Timeout():
		return TestResult{Error: TestErrorTimeout}
	case errors.As(err, &lookup):
		return TestResult{Error: TestErrorDNS}
	case handshakeFailed.Load():
		return TestResult{Error: TestErrorTLS}
	case !c.reachable(ctx, req.URL):
		return TestResult{Error: TestErrorAddress}
	}
	return TestResult{Error: TestErrorConnection}
}

// reachable reports whether delivery may connect to the URL's host: each of its
// addresses is public, or loopback in local development. The dial refuses the
// others with an error that has no type of its own, so a failed test asks again.
func (c deliveryClient) reachable(ctx context.Context, target *url.URL) bool {
	if ip, err := netip.ParseAddr(target.Hostname()); c.local && err == nil && ip.IsLoopback() {
		return true
	}
	addresses, err := net.DefaultResolver.LookupIP(ctx, "ip", target.Hostname())
	if err != nil {
		return true
	}
	for _, address := range addresses {
		if !network.IsPublicIP(address) {
			return false
		}
	}
	return true
}
