package exporter

import (
	"bytes"
	"context"
	"errors"
	"sync"

	"github.com/maximhq/bifrost/transports/stogas/accesstoken"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook/webhookclient"
)

// TestErrorCredentials is an AWS role that AWS does not let the organization
// assume. Every other reason that a test record got no answer from its receiver
// is one of webhookclient's failures.
const TestErrorCredentials = "credentials"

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

// Test sends the record once to each destination and waits for the answers. It
// sends what delivery would: the same client and address checks, the
// destination's method, URL, headers, signatures, format and compression, and
// bodies for a destination that takes any. The record holds "test": true, which a trace carries as
// stogas.test, so a receiver can tell it from a request's. Sampling does not
// apply, since a test that a sample left out would say nothing. One attempt
// bounds what a caller can make a gateway send, and reports a receiver that
// fails only sometimes as it is. Destinations that name one receiver share one
// record and its result. Its error is webhookclient.ErrMemory when the shared
// memory refuses the test.
func (e *Engine) Test(ctx context.Context, destinations []exportconfig.Destination, test TestRecord) ([]TestResult, error) {
	encoded, fields, err := encodeRecord(test.Event)
	if err != nil {
		return nil, err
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
	held := e.reserve()
	r := &record{requestID: test.RequestID, fields: fields, reservation: held}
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
		if d.Format == exportconfig.FormatNDJSON {
			oneLine(r.payloads[f].parts)
		}
		if !d.Trace() {
			continue
		}
		size += resourceBytes(d.ResourceAttributes, fields.GatewayVersion)
		if r.payloads[f].parts != nil {
			continue
		}
		v, content := f.trace()
		traced := bodies
		if !content {
			traced = nil
		}
		trace, err := traceSpans(marked, nil, Trace{Model: test.Model}, traced, v)
		if err != nil {
			return nil, err
		}
		r.payloads[f].parts = [][]byte{trace}
		size += cap(trace)
	}
	if !held.grow(size) {
		return nil, webhookclient.ErrMemory
	}
	r.seal()
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	sent := make([]TestResult, len(receivers))
	var wait sync.WaitGroup
	for i, d := range receivers {
		wait.Go(func() { sent[i] = e.test(ctx, d, r) })
	}
	wait.Wait()
	results := make([]TestResult, len(destinations))
	for i := range destinations {
		results[i] = sent[receiver[i]]
		if results[i].Error == testErrorMemory {
			return nil, webhookclient.ErrMemory
		}
	}
	return results, nil
}

// testErrorMemory is a connection or a compressed body that the shared memory
// refused, which fails the whole test as the gateway's and not the receiver's.
const testErrorMemory = "memory"

func (e *Engine) test(ctx context.Context, d destination, r *record) TestResult {
	entries := []entry{r.entry(d)}
	if d.Compression != "" {
		whole, _, err := e.pack(entries)
		if err != nil {
			return TestResult{Error: testErrorMemory}
		}
		defer whole.release()
		entries = []entry{whole.entry(destination{})}
	}
	return e.client.test(ctx, d, entries)
}

func (c deliveryClient) test(ctx context.Context, d destination, entries []entry) TestResult {
	req, _, err := c.request(ctx, d, entries)
	switch {
	case errors.Is(err, accesstoken.ErrCredential):
		return TestResult{Error: TestErrorCredentials}
	case errors.Is(err, errCredentials):
		// AWS did not answer the sign-in.
		return TestResult{Error: webhookclient.FailureConnection}
	case err != nil:
		return TestResult{Error: webhookclient.FailureAddress}
	}
	response, failure, err := c.Try(req)
	switch {
	case err != nil:
		return TestResult{Error: testErrorMemory}
	case failure != "":
		return TestResult{Error: failure}
	}
	response.Body.Close()
	return TestResult{Status: response.StatusCode}
}
