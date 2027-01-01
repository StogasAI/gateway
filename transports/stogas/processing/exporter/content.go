package exporter

import (
	"encoding/json"
	"errors"
	"slices"
	"time"
	"unsafe"

	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/replybody"
)

// Input copies the processed request before its pooled storage is released,
// with each inline attachment replaced by its description, and admits the values
// that go back into its reply. The transport has already removed policy and
// encryption credentials.
func (c *Capture) Input(body map[string]json.RawMessage, responses bool) {
	if !c.Active() {
		return
	}
	defer c.measure(time.Now())
	body, err := inputfiles.Describe(body, responses)
	if err == nil && responses {
		webhookclient.OmitToolCredentials(body)
		err = inputfiles.AsWritten(body)
	}
	if err != nil {
		c.end(failedWrite)
		return
	}
	size := 2 + c.redaction.Values.Bytes()
	for key, value := range body {
		size += len(key)*6 + len(value) + 4
	}
	if !c.grow(size) {
		return
	}
	c.request = make([]byte, 0, size)
	c.request = append(c.request, '{')
	for key, value := range body {
		if len(c.request) > 1 {
			c.request = append(c.request, ',')
		}
		name, _ := json.Marshal(key)
		c.request = append(c.request, name...)
		c.request = append(c.request, ':')
		c.request = append(c.request, value...)
	}
	c.request = append(c.request, '}')
}

// Response and Event copy public JSON before response buffers are reused, with each file replaced by its
// description. The events of a stream make the reply that the same request gets without one.
func (c *Capture) Response(body []byte) {
	if !c.Active() {
		return
	}
	defer c.measure(time.Now())
	body, err := inputfiles.DescribeReply(body)
	if err != nil {
		c.end(failedWrite)
		return
	}
	if !c.grow(len(body)) {
		return
	}
	clear(c.response)
	c.response = make([]byte, len(body))
	copy(c.response, body)
}
func (c *Capture) Event(body []byte) {
	if !c.Active() || c.failed {
		return
	}
	defer c.measure(time.Now())
	if c.stream == nil {
		c.stream = replybody.NewStream(c.redaction.Format, false)
	}
	grown, err := c.stream.Add(body)
	if err != nil {
		c.end(failedWrite)
		return
	}
	c.streamed += grown
	c.grow(grown)
}

// Error copies the error that a caller gets in place of a response, and ErrorEvent the one that ends a
// stream, which has no event after it. Either way, the record keeps a reply that came before the error.
func (c *Capture) Error(body []byte) {
	if c.Active() && c.response != nil {
		failed, err := replybody.Failed(c.response, c.redaction.Format, body)
		if err != nil {
			c.end(failedWrite)
			return
		}
		body = failed
	}
	if c.Response(body); c.Active() {
		c.failed = true
	}
}
func (c *Capture) ErrorEvent(body []byte) {
	if c.Event(body); c.Active() {
		c.failed = true
	}
}

// Refused drops a reply that a redaction refused, of which the caller gets only the error.
func (c *Capture) Refused() {
	if !c.held() {
		return
	}
	clear(c.response)
	c.response, c.stream, c.streamed = nil, nil, 0
}

// join writes the reply of a stream that has ended, which takes no more than its parts.
func (c *Capture) join() {
	if c.stream == nil || !c.grow(c.streamed) {
		return
	}
	c.response, c.unfinished = c.stream.End()
	c.stream = nil
}

// Metadata retains the exact signed object independently of response framing.
func (c *Capture) Metadata(body []byte) {
	if !c.grow(len(body)) {
		return
	}
	clear(c.metadata)
	c.metadata = append([]byte(nil), body...)
}

// withheldContent goes with a record whose content could not be redacted, so that a receiver of content knows
// why it has none.
const withheldContent = `,"content_error":"redaction_failed"`

// redact redacts the content as the request's policies and the destinations of the part say. Content that
// its redactions cannot read, because it needs too much of their work or is nested too deeply, stays out of
// the record. Its error is that of pause.
func (c *Capture) redact(pause func() error) error {
	reader := slices.IndexFunc(c.destinations, func(d destination) bool { return d.content })
	if reader < 0 {
		return nil
	}
	policy, request, values, err := c.redaction.Policy, c.redaction.Kept, c.redaction.Values, error(nil)
	// A delivery that waits for its receiver keeps neither the values nor a matcher.
	c.redaction.Values = nil
	if own := c.destinations[reader].Redaction; own != nil {
		var matcher *redaction.Policy
		if matcher, err = own.Matcher(); err == nil {
			policy, err = redaction.CombinePolicies([]*redaction.Policy{policy, matcher})
		}
		request = true
		for i := range c.destinations {
			c.destinations[i].Redaction = nil
		}
	}
	if err == nil && !policy.Enabled() && values == nil {
		return nil
	}
	captured := [...][]byte{c.request, c.response}
	defer func() {
		// The redaction leaves a part as it is or makes another in its place.
		for i, held := range [...][]byte{c.request, c.response} {
			if unsafe.SliceData(held) != unsafe.SliceData(captured[i]) {
				clear(captured[i])
			}
		}
	}()
	scratch, before := c.engine.reserve(c.organization), c.contentBytes()
	defer scratch.release()
	reserve := func(bytes int) error {
		if !scratch.grow(bytes) {
			return errMemory
		}
		return nil
	}
	var stopped error
	if err == nil {
		// The changed content is made beside the captured one.
		err = reserve(before)
	}
	if err == nil {
		exchange := redaction.Exchange{
			Request: c.request, Response: c.response, Unfinished: c.unfinished,
			Format: c.redaction.Format, JSONOutput: c.redaction.JSONOutput, Values: values,
		}
		err = exchange.Redact(policy, request, reserve, func() error { stopped = pause(); return stopped })
		c.request, c.response = exchange.Request, exchange.Response
	}
	switch {
	case stopped != nil:
		return stopped
	case errors.Is(err, errMemory):
		c.end(failedCapacity)
	case err != nil:
		c.request, c.response, c.withheld = nil, nil, true
	default:
		c.grow(c.contentBytes() - before)
	}
	return nil
}
