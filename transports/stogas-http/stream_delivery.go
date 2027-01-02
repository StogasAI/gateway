package stogashttp

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proofhttp"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening"
	"github.com/maximhq/bifrost/transports/stogas/replybody"
	"github.com/tidwall/sjson"
)

const (
	maxInferenceStreamResponseBytes = 64 << 20
	responseKeepaliveInterval       = 15 * time.Second
	keepaliveComment                = "STOGAS PROCESSING"
)

// streamDelivery gives the client the stream of a run. One goroutine owns it (serve): it reads the
// provider's chunks and hands the client's events to reader, which the request's handler writes. It
// outlives the client, because most providers report what a stream costs only at its end.
type streamDelivery struct {
	server *Server
	run    *providerRun
	state  *stogas.State
	// request is the context of the request, and call that of the provider call whose stream is read.
	request, call *schemas.BifrostContext
	memory        *requestMemoryLease
	// pending brings the call that is still starting, and is nil without one. stream brings the chunks
	// of the call that started.
	pending <-chan providerStreamStart
	stream  chan *schemas.BifrostStreamChunk

	// chat marks a Chat Completions stream, whose events have no names and which ends with [DONE].
	// usage says that its client asked for the usage.
	chat, usage bool
	// bridge converts the chunks of a bridged request to the interface that its client called.
	bridge *stogas.BridgedStream
	// reply changes the texts of the reply as redactions say, and whole joins its events for the services that
	// check it, until they have or nobody waits for it any more. Each is nil without work.
	reply *stogas.ReplyRedaction
	whole *replybody.Stream
	// wholeBytes is what whole takes, and check asks the services about it: once it is complete, or also about
	// each part of it when parts is set.
	wholeBytes int
	check      *stogas.ResponseScreening
	parts      *streamParts
	// holds says that chunks wait: until no later one can change their texts, and until the services have
	// allowed them. held are those that wait, heldBytes their size, and ready the number that only the services
	// still hold back.
	holds      bool
	held       []heldChunk
	heldBytes  int
	heldMemory *requestMemoryLease
	ready      int

	reader *sseStreamReader
	proof  *proofhttp.Stream
	// sentBytes counts what the stream has taken of the response limit.
	sentBytes int
	// opened is the response that a Responses stream has told its client of.
	opened openedResponse

	wait            *responseDeadline
	waitContext     context.Context
	stopObservation func()
	// connected says that the client still gets events. left and late then tell when it leaves and when
	// its wait ends, and idle when nothing has been sent for the time of a keepalive.
	connected  bool
	left, late <-chan struct{}
	idle       <-chan time.Time
	keepalive  *time.Timer
	// usageOnly says that a failure on the gateway's side has ended the delivery and the export, and
	// that the rest of the stream is read for its usage alone.
	usageOnly bool
	// over says that no call runs any more and none follows.
	over bool
}

// heldChunk is a provider chunk of a held reply with the client's chunks for it, and the bytes
// that it is charged while it is held. events are those of a stream that goes out in parts, until the reply
// that the services check has them. redacted is when the reply's redactions let go of it.
type heldChunk struct {
	provider *schemas.BifrostStreamChunk
	client   []*schemas.BifrostStreamChunk
	events   [][]byte
	bytes    int
	redacted time.Time
}

const (
	// The questions about a stream in parts follow each other after a second at first, so that text comes about as
	// smoothly as people read it, then after an eighth of the time that the stream has taken, and after ten seconds
	// at last. Each is about all that has come, so those about a reply of a minute hold about nine times its text.
	minPartInterval = time.Second
	maxPartInterval = 10 * time.Second
	partIntervals   = 8
)

// streamParts is the check of a stream that goes to its client in parts. One question to each service is open at a
// time, about all that has come until then. So each text is judged with what stands before it, and a service that is
// slow gets fewer and longer parts. The questions start with the first token, and start over with the first answer,
// because the client waits for each of the two.
type streamParts struct {
	begun stogas.Beginnings
	// first and last are when the first and the latest question since then started, and due tells when the next one
	// may, once something waits for it. first is zero while the first question is still to come, and waiting says
	// that nothing has begun.
	first, last time.Time
	due         <-chan time.Time
	waiting     bool
	// answered brings the answer to the open question, which is about the first asked of the held chunks, and stop
	// ends that question. Both are nil without one.
	answered chan error
	stop     context.CancelFunc
	asked    int
}

// wait is how long the next question still waits.
func (p *streamParts) wait(now time.Time) time.Duration {
	if p.first.IsZero() {
		return 0
	}
	return min(max(p.last.Sub(p.first)/partIntervals, minPartInterval), maxPartInterval) - now.Sub(p.last)
}

// startSSEStream delivers the run's stream, and returns what the handler writes, or nil when it has
// answered the client or the client has left. A pending call is still starting: until one starts, the
// delivery makes the retries and fallback calls that the run allows while the caller waits.
func (s *Server) startSSEStream(ctx *requestContext, run *providerRun, started providerStreamStart, pending <-chan providerStreamStart, open providerCall[stogas.ProviderStream], completion func()) *sseStreamReader {
	handedOver := false
	defer func() {
		if !handedOver {
			completion()
		}
	}()
	state, memory := run.state, ctx.memory
	d := &streamDelivery{
		server: s, run: run, state: state, request: run.request, call: run.request, memory: memory, pending: pending,
		chat: state.Resolution.Route == catalog.RouteChat, usage: clientRequestedChatStreamUsage(state),
		heldMemory: memory.newRetainedLease(downstreamDeliveryMemory),
		reader:     newSSEStreamReader(memory.newRetainedLease(downstreamDeliveryMemory), time.Duration(ctx.pacing.IntervalMilliseconds)*time.Millisecond),
		wait:       ctx.responseWait, waitContext: ctx.responseWait.deliveryContext(run.request), stopObservation: ctx.stopClientObservation,
	}
	if d.reader.pacing > 0 {
		state.Paced = d.reader.paced
	}
	d.reader.ending = func() {
		// A stream can end before its call does, which then goes on for its usage.
		if d.over {
			stogas.EndState(s.runtime.Billing(), state)
		}
	}
	if pending == nil {
		d.call = started.ctx
		run.commit()
	}
	failure := d.connect(ctx)
	connected := d.connected
	handedOver = true
	go func() {
		defer completion()
		d.serve(started, open)
	}()
	if failure != nil {
		s.writeFailure(ctx, state, failure)
	}
	if !connected {
		return nil
	}
	ctx.writer.Header().Set("Content-Type", "text/event-stream")
	ctx.writer.Header().Set("Cache-Control", "no-cache")
	ctx.writer.Header().Set("X-Accel-Buffering", "no")
	return d.reader
}

// connect finds out whether the client can still get the stream, and returns the failure that it gets
// instead of one.
func (d *streamDelivery) connect(ctx *requestContext) (failure *schemas.BifrostError) {
	timedOut := d.wait.timedOut()
	d.connected = !timedOut && ctx.request.Context().Err() == nil
	if timedOut {
		failure = requestTimeoutError()
	} else if d.connected {
		var err error
		if d.proof, err = d.server.newStreamProof(ctx, d.call, d.state); err != nil {
			failure, d.connected = responseProofFailure(), false
		}
	}
	if failure != nil {
		retainResponseFailure(d.state, failure)
	}
	if !d.connected {
		ctx.finishClientWait()
		_ = d.reader.Close()
	}
	return failure
}

// serve reads the stream to its end and settles the request.
func (d *streamDelivery) serve(started providerStreamStart, open providerCall[stogas.ProviderStream]) {
	defer d.proof.Close()
	defer func() { d.server.finalizeState(d.run, d.call, d.memory) }()
	defer d.heldMemory.release()
	defer func() { finishProviderStream(d.run.cancel, d.pending, d.stream) }()
	defer d.dropParts()
	// Finish downstream delivery independently of provider teardown. Provider
	// admission and retained state remain charged until teardown completes.
	defer d.endDelivery()

	d.keepalive = time.NewTimer(responseKeepaliveInterval)
	defer d.keepalive.Stop()
	if d.connected {
		d.left, d.late, d.idle = d.reader.closed(), d.wait.done(), d.keepalive.C
		if d.pending != nil {
			d.reader.sendUnreserved(d.waitContext, sseStreamEvent{data: frameSSEComment(keepaliveComment)})
		}
	}
	if d.pending == nil && d.begin(started) {
		return
	}
	d.read(open)
}

// read takes the calls that start and the chunks of the one that streams, until the stream ends.
func (d *streamDelivery) read(open providerCall[stogas.ProviderStream]) {
	expired, stopped := d.request.Done(), false
	for {
		// A call whose output no client receives stops once stopping it bills what it has
		// produced (stogas.State.RunningUsage).
		if !d.connected && !stopped && d.pending == nil && d.state.RunningUsage() {
			stopped = true
			d.call.Cancel()
		}
		var due <-chan time.Time
		var answered <-chan error
		if d.parts != nil {
			due, answered = d.parts.due, d.parts.answered
		}
		select {
		case <-expired:
			expired = nil
			d.endLifetime()
		case <-d.late:
			d.endWait()
		case <-d.left:
			d.state.MarkClientStopped()
			d.disconnect()
		case <-d.idle:
			d.keepAlive()
		case <-due:
			d.parts.due = nil
			d.askPart()
		case err := <-answered:
			d.partAnswered(err)
		case started := <-d.pending:
			if d.callReturned(started, open) {
				return
			}
		case chunk, ok := <-d.stream:
			if !ok {
				if !stopped {
					d.endStream()
					return
				}
				chunk = stogas.StoppedCallChunk(d.call)
			}
			if d.take(chunk) {
				return
			}
		}
	}
}

// callReturned takes a call that streams, or makes the next one after a call that failed. It reports whether
// the client's stream ends with it.
func (d *streamDelivery) callReturned(started providerStreamStart, open providerCall[stogas.ProviderStream]) (ended bool) {
	d.pending = nil
	switch {
	case started.panic != nil:
		d.run.failed(started.failure, started.ctx)
	case !started.called:
		d.run.stopped()
	case started.failure != nil:
		if delay, again := d.run.next(started.failure, started.ctx); again {
			d.pending = startProviderCall(d.run, delay, open)
			return false
		}
	default:
		d.run.commit()
		return d.begin(started)
	}
	d.over = true
	last, attempt := d.run.end()
	switch {
	case last != nil:
		d.call = attempt
		d.endRun(d.run.report(d.memory, last))
	case cancelledLocally(d.run.local):
		// A departed caller needs no failure.
		d.wait.stop()
	default:
		d.endRun(d.run.response())
	}
	return true
}

// begin takes the start of the stream of a call, whose pair says what becomes of its chunks. It reports whether
// the client's stream ends with it.
func (d *streamDelivery) begin(started providerStreamStart) (ended bool) {
	d.call, d.stream = started.ctx, started.response.Chunks
	d.bridge, d.reply = stogas.NewBridgedStream(d.state), stogas.NewReplyRedaction(d.state, replyGrowth(d.memory))
	if !d.connected {
		d.run.dropScreened()
	} else if screened := d.run.pair.screened; screened != nil {
		d.whole, d.check = d.state.JoinScreened(screened), d.state.NewResponseScreening(screened)
		// What a redaction can refuse at the end is held until then.
		if d.state.Resolution.ScreeningConfig.StreamsInParts() && !d.reply.Refuses() {
			d.parts = &streamParts{waiting: true}
		}
	}
	d.holds = d.reply != nil || d.whole != nil
	return slices.ContainsFunc(started.response.Started, d.take)
}

// take gives the client what one of the provider's chunks becomes, and reports whether the
// stream ends with it.
func (d *streamDelivery) take(chunk *schemas.BifrostStreamChunk) (ended bool) {
	if chunk == nil {
		return false
	}
	if err := d.state.Adapter.IngestChunk(d.state, chunk); err != nil {
		d.over = true
		d.failProvider(err)
		return true
	}
	terminal := stogas.ProviderStreamTerminal(d.state)
	d.over = terminal || chunk.BifrostError != nil
	d.wait.observe(d.state.LastOutputAt)
	if d.wait.timedOut() && d.connected {
		d.endWait()
	}
	switch {
	case d.usageOnly:
		return terminal || chunk.BifrostError != nil
	case chunk.BifrostError != nil:
		d.state.Attempts.EndLast()
		d.sendFailure(chunk.BifrostError)
		return true
	}
	chunks, err := clientStreamChunks(d.bridge, chunk)
	if err != nil {
		d.over = true
		d.failProvider(err)
		return true
	}
	if !d.holds {
		d.deliver(chunk, chunks, terminal)
		return terminal
	}
	if failure := d.hold(chunk, chunks); failure != nil {
		d.fail(failure)
		return terminal
	}
	ready, err := d.reply.Add(chunks)
	d.sendHeld(ready, err, terminal, terminal)
	return terminal
}

// endStream ends the client's stream after the provider ended its own without a last chunk.
func (d *streamDelivery) endStream() {
	d.over = true
	if d.usageOnly {
		return
	}
	if d.holds {
		d.sendHeld(0, nil, true, false)
	}
	if !d.usageOnly {
		d.finish(nil)
	}
}

// hold keeps a provider chunk of a reply that a redaction changes or services check, with the chunks that the
// client gets for it. The chunk counts toward the response limit and the request's memory while it is held. A
// reply that a redaction can refuse is checked here, before the client gets any of it.
func (d *streamDelivery) hold(provider *schemas.BifrostStreamChunk, chunks []*schemas.BifrostStreamChunk) *schemas.BifrostError {
	held := heldChunk{provider: provider, client: chunks}
	for _, event := range clientStreamEvents(d.state, chunks, d.usage) {
		encoded, err := marshalPayload(event.payload)
		if err != nil {
			return responseEncodingFailure()
		}
		size := len(encoded)
		// The export and the services take the events here, before the redaction puts values back in them.
		d.state.Export.Event(encoded)
		var failure *schemas.BifrostError
		switch {
		case d.parts == nil:
			if failure = d.join(encoded); failure == nil {
				err = d.reply.Check(event.responses, encoded)
			}
			clear(encoded)
		case d.run.reserveScreened(size) != nil:
			failure = streamMemoryCapacityError()
		default:
			held.events = append(held.events, encoded)
		}
		switch {
		case failure != nil:
			return failure
		case err != nil:
			return replyRedactionFailure(d.state, err)
		case inferenceStreamResponseLimitExceeded(d.sentBytes+d.heldBytes, size):
			return stogas.UpstreamProtocolError(stogas.ErrProviderResponseTooLarge)
		case !d.heldMemory.grow(size * int(replyByteCost)):
			return streamMemoryCapacityError()
		}
		d.heldBytes += size
		held.bytes += size
	}
	d.held = append(d.held, held)
	return nil
}

// join adds an event to the reply that services check.
func (d *streamDelivery) join(event []byte) *schemas.BifrostError {
	if d.whole == nil {
		return nil
	}
	grown, err := d.whole.Add(event)
	if err != nil {
		return responseEncodingFailure()
	}
	if d.run.reserveScreened(grown) != nil {
		return streamMemoryCapacityError()
	}
	d.wholeBytes += grown
	return nil
}

// sendHeld sends the held chunks that the reply's redaction has changed, of which Add reported ready, or its
// error, once the services that check the reply have allowed them. ended says that the stream has no more chunks, and
// terminal that the newest chunk ends the provider's stream.
func (d *streamDelivery) sendHeld(ready int, err error, ended, terminal bool) {
	if err == nil && ended {
		var rest int
		rest, err = d.reply.End()
		ready += rest
	}
	if err != nil {
		d.fail(replyRedactionFailure(d.state, err))
		return
	}
	if d.reply != nil {
		now := time.Now()
		for index := d.ready; index < d.ready+ready; index++ {
			d.held[index].redacted = now
		}
	}
	if d.parts != nil {
		if failure := d.joinReady(ready); failure != nil {
			d.fail(failure)
			return
		}
	}
	d.ready += ready
	switch {
	case d.whole == nil || ended && d.allowed():
		d.release(d.ready, terminal)
	case !ended:
		d.askPart()
	}
}

// release sends the first of the held chunks.
func (d *streamDelivery) release(count int, terminal bool) {
	released := d.held[:count]
	d.held, d.ready = d.held[count:], d.ready-count
	for index, chunk := range released {
		d.state.RedactedAt = chunk.redacted
		d.deliver(chunk.provider, chunk.client, terminal && index == len(released)-1)
		// The frames count now, and the stream goes on without the chunk.
		released[index] = heldChunk{}
		d.heldMemory.shrink(chunk.bytes * int(replyByteCost))
		d.heldBytes -= chunk.bytes
	}
}

// joinReady adds the events of the next count chunks, whose texts have become final, to the reply that the services
// check. A part of a stream never holds a text that a redaction can still change, because its service would judge half
// a value.
func (d *streamDelivery) joinReady(count int) *schemas.BifrostError {
	for index := d.ready; index < d.ready+count; index++ {
		held := &d.held[index]
		for _, event := range held.events {
			failure := d.join(event)
			clear(event)
			if failure != nil {
				return failure
			}
		}
		held.events = nil
		_ = d.run.reserveScreened(-held.bytes)
		if d.parts.begun.In(d.state, held.client) {
			d.parts.first, d.parts.waiting = time.Time{}, false
		}
	}
	return nil
}

// askPart asks the services about the reply so far, unless they still answer the last question or the next one is not
// due.
func (d *streamDelivery) askPart() {
	parts, now := d.parts, time.Now()
	if parts == nil || parts.waiting || parts.answered != nil || d.ready == 0 {
		return
	}
	if wait := parts.wait(now); wait > 0 {
		if parts.due == nil {
			parts.due = time.After(wait)
		}
		return
	}
	if d.run.reserveScreened(d.wholeBytes) != nil {
		d.fail(streamMemoryCapacityError())
		return
	}
	reply, unfinished := d.whole.SoFar()
	asking, stop := context.WithCancel(d.request)
	answered, held := make(chan error, 1), d.wholeBytes
	parts.last, parts.due, parts.answered, parts.stop, parts.asked = now, nil, answered, stop, d.ready
	if parts.first.IsZero() {
		parts.first = now
	}
	go func() { answered <- d.run.screenPart(asking, d.check, reply, unfinished, held) }()
}

// partAnswered takes the answer to the open question, and asks the next one when it is due. A part that nobody could
// judge waits for that one, and the question about the whole reply decides at last.
func (d *streamDelivery) partAnswered(err error) {
	d.parts.stop()
	d.parts.answered, d.parts.stop = nil, nil
	if err == nil {
		d.release(d.parts.asked, false)
	} else if refusal := (screening.Refusal{}); errors.As(err, &refusal) && refusal.Answered {
		d.fail(responseScreeningFailure(d.state, err))
	}
	d.askPart()
}

// dropParts ends the open question and the check in parts, once nothing uses the question any more.
func (d *streamDelivery) dropParts() {
	parts := d.parts
	d.parts = nil
	if parts != nil && parts.answered != nil {
		parts.stop()
		<-parts.answered
	}
}

// allowed asks the services that check responses about the reply, which has ended, and reports whether the client
// may have it. One that may not gets the failure instead. Until the services have answered, the client gets
// keepalives, and one that leaves, or whose wait ends, gets nothing of the reply.
func (d *streamDelivery) allowed() bool {
	d.dropParts()
	// Only the request's total time limits the wait from here on, because the provider has answered.
	d.state.Attempts.EndLast()
	d.wait.endOutput()
	if err := stogas.ValidateCompletedExecution(d.state); err != nil {
		// The reply broke off, so its client gets that failure alone, and nothing that no service has checked.
		d.failProvider(err)
		d.readUsage()
		return false
	}
	// The reply is written beside the parts that it is made of.
	if d.run.reserveScreened(d.wholeBytes) != nil {
		d.fail(streamMemoryCapacityError())
		return false
	}
	reply, _ := d.whole.End()
	d.whole = nil
	if reply == nil {
		return true
	}
	asking, cancel := context.WithCancel(d.request)
	defer cancel()
	answered := make(chan error, 1)
	go func() { answered <- d.run.screenResponse(asking, d.check, reply) }()
	defer clear(reply)
	for {
		select {
		case refused := <-answered:
			switch {
			case refused == nil:
				return true
			case endsWait(refused):
				d.lose()
			default:
				d.fail(responseScreeningFailure(d.state, refused))
			}
			return false
		case <-d.idle:
			d.keepAlive()
			continue
		case <-d.left:
		case <-d.late:
		case <-d.request.Done():
		}
		cancel()
		<-answered
		d.lose()
		return false
	}
}

// deliver sends the events of one provider chunk. terminal marks the chunk that ends the
// provider's stream, with which the response ends.
func (d *streamDelivery) deliver(provider *schemas.BifrostStreamChunk, chunks []*schemas.BifrostStreamChunk, terminal bool) {
	if d.usageOnly {
		return
	}
	events := clientStreamEvents(d.state, chunks, d.usage)
	delivered, begins := false, [2]bool{}
	begins[0], begins[1] = d.state.Begins(provider)
	for index, event := range events {
		encoded, failure := d.encode(event)
		if failure != nil {
			d.fail(failure)
			return
		}
		if encoded == nil {
			continue
		}
		frame := frameSSEEvent(d.eventName(event), encoded)
		clear(encoded)
		if inferenceStreamResponseLimitExceeded(d.sentBytes, len(frame)) {
			clear(frame)
			d.failProvider(stogas.ErrProviderResponseTooLarge)
			d.readUsage()
			return
		}
		d.sentBytes += len(frame)
		if terminal && index == len(events)-1 && !d.chat && d.proof != nil {
			// The terminal event leaves with the signed record, so the record takes
			// the output that the client first gets in this event before it is made.
			d.state.ObserveStreamOutput(provider, delivered || d.connected)
			d.finish(frame)
			return
		}
		if d.send(sseStreamEvent{data: frame, begins: begins, last: endsStream(event)}) {
			delivered = true
			d.opened.told(event.responses)
		}
		if d.usageOnly {
			return
		}
	}
	d.state.ObserveStreamOutput(provider, delivered)
	if terminal {
		d.finish(nil)
	}
}

// encode returns the JSON of an event as the client gets it, or nil for one that only the export gets.
func (d *streamDelivery) encode(event streamEvent) ([]byte, *schemas.BifrostError) {
	encoded, err := marshalPayload(event.payload)
	switch {
	case err != nil:
		return nil, responseEncodingFailure()
	case !d.holds:
		d.state.Export.Event(encoded)
	default:
		changed, err := d.reply.Event(event.responses, encoded)
		if err != nil {
			clear(encoded)
			return nil, replyRedactionFailure(d.state, err)
		}
		encoded = changed
	}
	if event.exportOnly {
		clear(encoded)
		return nil, nil
	}
	if !event.withoutUsage {
		return encoded, nil
	}
	// Taken from the bytes that reply redaction changed, which the payload is not,
	// with null usage as in the client's other chunks.
	client, err := sjson.SetRawBytes(encoded, "usage", []byte("null"))
	clear(encoded)
	if err != nil {
		return nil, responseEncodingFailure()
	}
	return client, nil
}

// eventName is the name that the client's interface gives an event.
func (d *streamDelivery) eventName(event streamEvent) string {
	if d.chat {
		return ""
	}
	return event.name
}

// send hands an event to the client, whose bytes it owns from then on, and reports whether the client takes it.
// An event that it does not take ends the delivery, for the reason that the client could not.
func (d *streamDelivery) send(event sseStreamEvent) bool {
	if !d.connected {
		clear(event.data)
		return false
	}
	// Read before the delivery reader gets the bytes, which it clears once they are written.
	// Failed delivery cannot produce normal completion.
	if d.proof != nil {
		d.proof.SentEvent(event.data)
	}
	sent, full := d.reader.sendEvent(d.waitContext, event)
	switch {
	case sent:
		d.keepalive.Reset(responseKeepaliveInterval)
	case full:
		clear(event.data)
		d.fail(streamMemoryCapacityError())
	default:
		d.lose()
	}
	return sent
}

// lose ends the delivery to a client that takes no more of the stream, for the reason that it does not.
func (d *streamDelivery) lose() {
	switch {
	case d.wait.timedOut():
		d.endWait()
	case d.request.Err() != nil:
		d.endLifetime()
	default:
		d.state.MarkClientStopped()
		d.disconnect()
	}
}

// keepAlive tells a client that has got nothing for a while that its request still runs.
func (d *streamDelivery) keepAlive() {
	if sent, _ := d.reader.send(d.waitContext, frameSSEComment(keepaliveComment)); sent {
		d.keepalive.Reset(responseKeepaliveInterval)
		return
	}
	d.idle = nil
}

// finish ends a stream that the provider completed. terminal is the event that ends it on Responses and
// Messages with a signed record, and otherwise nil.
func (d *streamDelivery) finish(terminal []byte) {
	defer func() { clear(terminal) }()
	d.wait.stop()
	if d.wait.timedOut() && d.connected {
		d.endWait()
	}
	if d.request.Err() == context.DeadlineExceeded {
		d.endLifetime()
	}
	d.state.Attempts.EndLast()
	if d.state.BifrostError == nil {
		if err := stogas.ValidateCompletedExecution(d.state); err != nil {
			d.failProvider(err)
			return
		}
	}
	if !d.connected {
		return
	}
	stogas.PrepareFinalState(d.state)
	if failure := d.state.ResponseError(); failure != nil {
		d.sendFailure(failure)
		return
	}
	if d.proof != nil {
		signed, ok := d.sign(terminal)
		switch {
		case !ok:
			failure := responseProofFailure()
			retainResponseFailure(d.state, failure)
			d.sendError(failure)
			return
		case signed == nil:
		case d.chat:
			if !d.send(sseStreamEvent{data: signed}) {
				return
			}
		default:
			clear(terminal)
			terminal = signed
		}
	}
	if d.chat {
		d.reader.sendDone(d.waitContext)
	} else if len(terminal) > 0 {
		last := terminal
		terminal = nil
		d.send(sseStreamEvent{data: last, last: true})
	}
}

// sign ends the stream's proof. The stogas object travels in the stream's own events, where every client of the
// API reads it: it returns one more chunk to send before [DONE], or the terminal event with the object in it, or
// nil for a request that asked for none.
func (d *streamDelivery) sign(terminal []byte) (signed []byte, ok bool) {
	if len(terminal) > 0 {
		d.proof.SentEvent(terminal)
	}
	if d.chat {
		d.proof.SentEvent(frameSSEDone())
	}
	d.proof.SetMetadata(stogas.FinalMetadata(d.state))
	output, err := d.server.proofs.FinishStream(d.request, d.proof)
	if err != nil || output == nil || (wantsMetadata(d.request) && len(output.JSON) == 0) {
		return nil, false
	}
	recordCommitments(d.state, output)
	switch {
	case output.JSON == nil:
		return nil, true
	case d.chat:
		signed, err = d.proof.ReceiptChunk(output.JSON)
	default:
		signed, err = proofhttp.TerminalEvent(terminal, output.JSON)
	}
	return signed, err == nil
}

// failProvider ends the stream with a reply that the gateway cannot read.
func (d *streamDelivery) failProvider(err error) {
	d.state.Attempts.EndLast()
	d.state.BifrostError = stogas.UpstreamProtocolError(err)
	d.sendFailure(d.state.BifrostError)
}

// fail ends the client's stream with a failure of the gateway's own processing, and reads the rest of the
// provider's for its usage. A request whose client an earlier failure answered, such as its timeout, keeps that
// failure.
func (d *streamDelivery) fail(failure *schemas.BifrostError) {
	d.state.Attempts.EndLast()
	if d.state.ProcessingError == nil {
		retainResponseFailure(d.state, failure)
	}
	d.sendFailure(failure)
	d.readUsage()
}

// readUsage ends delivery and the export after a failure on the gateway's side, which the client has been told
// of. Stopping the provider now would lose the usage that most providers report only at the end of the stream, so
// the stream goes on for that usage alone, unless stopping the call bills what it produced
// (stogas.State.RunningUsage).
func (d *streamDelivery) readUsage() {
	d.usageOnly = true
	d.disconnect()
}

// sendFailure ends the stream with a failure of its reply. Export events keep the provider's output and the
// failure that ended it. Caller timeouts and receipt failures end only delivery, and the request's record keeps
// them.
func (d *streamDelivery) sendFailure(failure *schemas.BifrostError) {
	d.wait.stop()
	exportStreamError(d.state, d.opened, failureResponse(d.state, providerResponseMemoryError(d.memory, d.state, failure)))
	if d.wait.timedOut() && d.connected {
		failure = requestTimeoutError()
		retainResponseFailure(d.state, failure)
	}
	d.sendError(failure)
}

// sendError ends the client's stream with the event of a failure.
func (d *streamDelivery) sendError(failure *schemas.BifrostError) {
	failure = providerResponseMemoryError(d.memory, d.state, failure)
	if d.connected {
		d.sendErrorResponse(failureResponse(d.state, failure))
	}
}

func (d *streamDelivery) sendErrorResponse(response errorResponse) {
	first, rest := streamErrorFrames(d.state, d.opened, response)
	_ = d.reader.sendError(d.request, first, rest)
}

// endRun ends the stream of a run that no provider served with the failure that the run reports.
func (d *streamDelivery) endRun(response errorResponse) {
	d.wait.stop()
	exportStreamError(d.state, d.opened, response)
	switch {
	case !d.connected:
	case d.wait.timedOut():
		failure := requestTimeoutError()
		retainResponseFailure(d.state, failure)
		d.sendError(failure)
	default:
		d.sendErrorResponse(response)
	}
}

// endWait ends the client's stream because its wait is over. The provider's goes on.
func (d *streamDelivery) endWait() {
	d.wait.stop()
	failure := requestTimeoutError()
	retainResponseFailure(d.state, failure)
	d.sendError(failure)
	d.disconnect()
}

// endLifetime ends a stream that outlived every request's lifetime.
func (d *streamDelivery) endLifetime() {
	d.state.BifrostError = requestTimeoutError()
	d.sendFailure(d.state.BifrostError)
	d.disconnect()
}

// disconnect ends the delivery, while the provider's stream goes on. Nobody is left to check the reply for.
func (d *streamDelivery) disconnect() {
	d.dropParts()
	d.connected, d.whole = false, nil
	if d.pending == nil {
		d.run.dropScreened()
	}
	d.left, d.late, d.idle = nil, nil, nil
	d.endDelivery()
}

// endDelivery ends the gateway's own time: delivery has the last bytes, or the client is gone.
func (d *streamDelivery) endDelivery() {
	d.state.MarkResponseReady()
	d.wait.stop()
	if d.stopObservation != nil {
		d.stopObservation()
	}
	d.reader.done()
}

func inferenceStreamResponseLimitExceeded(current, next int) bool {
	return current < 0 || next < 0 || current > maxInferenceStreamResponseBytes-next
}
