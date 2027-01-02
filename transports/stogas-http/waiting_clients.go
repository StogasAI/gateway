package stogashttp

import (
	"cmp"
	"container/list"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// A client that stops reading keeps its request's handler, headers and HTTP/2
// stream for the whole write deadline; a client that stops sending also keeps
// its body reservation for the whole read deadline. Memory pressure ends such
// requests unless they deliver paid inference output: organization limits
// bound that output, and its client has paid for it. Uploads are never paid.
type waitingClients struct {
	mu      sync.Mutex
	writes  list.List
	uploads []*publicResponse
	ended   uint64
}

// A client counts as one that stopped reading once a write has waited for it
// this long. Others are always under way for a moment, those of customers too,
// and a flood of connections frees memory thousands of times a second.
const stalledWrite = time.Second

// maxWaitingWrites unpaid responses wait for their clients at once. Beyond that,
// each further one ends the one that has waited longest, if that is stalled. A
// client could otherwise fill the memory with answers that it does not read.
const maxWaitingWrites = 1024

// A new request counts as having received about one round trip of data, so it
// is not taken for a stalled upload before its first bytes arrive.
const uploadCredit = 16 << 10

// publicResponse holds a public request's memory charge until its handler
// returns and records each unpaid write or body read while it may wait on the
// client.
type publicResponse struct {
	http.ResponseWriter
	control *http.ResponseController
	waiting *waitingClients
	memory  *requestMemoryAdmission
	// While the request waits on its body, ctx.memory holds the body
	// reservation, and nothing else changes it.
	ctx       *requestContext
	write     *list.Element // guarded by waiting.mu
	writing   time.Time     // since when, if it does; guarded by waiting.mu
	upload    int           // index in waiting.uploads or -1; guarded by waiting.mu
	body      io.Closer     // of the request, if it has one
	size      int64         // of body, or -1 if the client does not say
	uploaded  atomic.Bool   // once all of it is read
	received  atomic.Int64
	paid      atomic.Bool // or held
	released  atomic.Bool
	unflushed bool
	refused   bool // once the network had no time for some of it
}

type publicBody struct {
	io.ReadCloser
	response *publicResponse
}

// maxUnreadUpload is how much of an upload over HTTP/1.1 net/http reads after the
// response, so that the client can send its next request on the connection.
// Beyond that it closes the connection, which takes what the client still sends
// but no other request. nginx waits as long as unreadUploadTimeout for what it
// discards (lingering_timeout).
const (
	maxUnreadUpload     = 256 << 10
	unreadUploadTimeout = 5 * time.Second
)

// publicRequests charges each public request until its handler returns and
// keeps memory pressure from closing its socket meanwhile.
func (s *Server) publicRequests(next requestHandler) requestHandler {
	if s.memory == nil {
		s.memory = newRequestMemoryAdmission()
	}
	return func(ctx *requestContext) {
		conn := ingressConn(ctx.request.Context())
		s.clientSockets.busy(conn)
		if conn != nil && conn.Begin() != nil {
			panic(http.ErrAbortHandler) // the connection has closed
		}
		response := &publicResponse{ResponseWriter: ctx.writer, control: http.NewResponseController(ctx.writer), waiting: &s.waitingClients, memory: s.memory, ctx: ctx, upload: -1}
		ctx.writer, ctx.response = response, response
		if ctx.request.Body != http.NoBody {
			response.body, response.size = ctx.request.Body, ctx.request.ContentLength
			ctx.request.Body = &publicBody{ReadCloser: ctx.request.Body, response: response}
			if ctx.request.Method != http.MethodPost {
				response.dropUpload() // which no handler reads
			}
		}
		if ctx.request.ProtoMajor < 2 {
			_ = response.control.SetWriteDeadline(time.Time{}) // which the previous response set
			defer response.endHTTP1()
		}
		if !s.memory.reserveWithin(requestLifetimeMemory, requestRetainedBytes, s.memory.startBudgetBytes()) {
			response.released.Store(true)
			s.writeLocalError(ctx, errRequestMemoryCapacity)
			return
		}
		defer response.release()
		if s.requests.serves() {
			ctx.writer.Header().Set("Connection", "close") // HTTP/2 sends GOAWAY instead, and finishes its other streams
		}
		defer func() {
			if response.paid.Swap(true) {
				s.clientSockets.release(conn)
			} else if conn != nil {
				conn.Unpaid()
			}
		}()
		next(ctx)
		if response.refused {
			panic(http.ErrAbortHandler) // or the client would take what has come for all of it
		}
		if response.unflushed {
			// Deliver buffered bytes while the request is charged and its write
			// can still be ended.
			_ = response.FlushError()
		}
	}
}

// markHeld keeps memory pressure from ending the response once a billing hold
// of an organization covers its output, and its socket from closing before that.
// An organization that has paid for a request before is known as a customer at
// once. Any other one is only when its first request settles, because a hold for
// a request that then fails is free.
//
// An encrypted answer begins now. Before the hold its first record would wait for
// the network among what strangers get, and hold up the request of a new client.
func (s *Server) markHeld(ctx *requestContext, organization string) {
	ctx.held = true
	conn := ingressConn(ctx.request.Context())
	if ctx.response != nil && !ctx.response.paid.Swap(true) {
		s.clientSockets.hold(conn)
	}
	if conn != nil && conn.Knows(organization) {
		s.markCustomer(ctx, organization)
	}
	if answer, encrypted := ctx.writer.(*sessionResponse); encrypted {
		_ = answer.acknowledge() // a client that has left ends the request by itself
	}
}

// markCustomer has the gateway work on what the client sends as for a customer
// from now on, and end its connection and its encrypted session after those of
// strangers, because its organization has paid for this request or an earlier one.
func (s *Server) markCustomer(ctx *requestContext, organization string) {
	if ctx.encrypted != nil {
		ctx.encrypted.Paid(organization)
	}
	if conn := ingressConn(ctx.request.Context()); conn != nil {
		conn.Serves(organization)
		s.clientSockets.regroup(conn)
	}
}

// markPaid does so once an organization has paid for the request, which may be
// over. What its connection sends next comes before what the same customer sends
// on others, on which the gateway has worked in vain.
func (s *Server) markPaid(ctx *requestContext, organization string) {
	s.markCustomer(ctx, organization)
	if conn := ingressConn(ctx.request.Context()); conn != nil {
		conn.Paid()
	}
}

// uploading is whether some of the request may still come.
func (r *publicResponse) uploading() bool { return r.body != nil && !r.uploaded.Load() }

func (r *publicResponse) WriteHeader(status int) {
	if status >= http.StatusBadRequest {
		r.passUpload()
	}
	r.ResponseWriter.WriteHeader(status)
}

// passUpload lets an error go out without waiting for what is left of the upload, because nobody
// reads it after that.
func (r *publicResponse) passUpload() {
	if r.uploading() && r.ctx.request.ProtoMajor < 2 {
		_ = r.control.EnableFullDuplex()
		if r.size-r.received.Load() > maxUnreadUpload {
			r.Header().Set("Connection", "close")
		}
	}
	r.dropUpload()
}

// dropUpload frees what has come of an upload that nobody will read. Over HTTP/2
// the stream would keep it until the response ends, which a client that stops
// reading can delay.
func (r *publicResponse) dropUpload() {
	if r.uploading() && r.ctx.request.ProtoMajor >= 2 {
		_ = r.body.Close()
	}
}

// endHTTP1 bounds what net/http does after the handler returns: it sends the
// rest of the response, and then reads what is left of the upload.
func (r *publicResponse) endHTTP1() {
	_ = r.control.SetWriteDeadline(time.Now().Add(downstreamWriteIdleTimeout))
	if r.uploading() {
		_ = r.control.SetReadDeadline(time.Now().Add(unreadUploadTimeout))
	}
}

func (r *publicResponse) Write(data []byte) (int, error) {
	if conn := ingressConn(r.ctx.request.Context()); conn != nil && !r.paid.Load() {
		if err := conn.Answer(r.ctx.request.Context(), len(data)); err != nil {
			r.refused = true
			return 0, err
		}
	}
	defer r.doneWrite(r.waitWrite())
	n, err := r.ResponseWriter.Write(data)
	if n > 0 {
		r.unflushed = true
	}
	return n, err
}

func (r *publicResponse) FlushError() error {
	defer r.doneWrite(r.waitWrite())
	r.unflushed = false
	return r.control.Flush()
}

func (r *publicResponse) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// A paid response is never ended, and an ended one has no charge left to free.
func (r *publicResponse) waitWrite() bool {
	if r.paid.Load() || r.released.Load() {
		return false
	}
	r.waiting.mu.Lock()
	defer r.waiting.mu.Unlock()
	r.write, r.writing = r.waiting.writes.PushBack(r), time.Now()
	if r.waiting.writes.Len() > maxWaitingWrites {
		r.waiting.endWrite()
	}
	return true
}

func (r *publicResponse) doneWrite(waited bool) {
	if !waited {
		return
	}
	r.waiting.mu.Lock()
	if r.write != nil {
		r.waiting.writes.Remove(r.write)
		r.write = nil
	}
	r.waiting.mu.Unlock()
}

func (b *publicBody) Read(data []byte) (int, error) {
	waited := b.response.waitUpload()
	n, err := b.ReadCloser.Read(data)
	b.response.received.Add(int64(n))
	if err == io.EOF {
		b.response.uploaded.Store(true)
	}
	if b.response.doneUpload(waited) {
		return 0, errRequestMemoryCapacity
	}
	return n, err
}

func (r *publicResponse) waitUpload() bool {
	if r.paid.Load() || r.released.Load() {
		return false
	}
	r.waiting.mu.Lock()
	r.upload = len(r.waiting.uploads)
	r.waiting.uploads = append(r.waiting.uploads, r)
	r.waiting.mu.Unlock()
	return true
}

// doneUpload reports whether memory pressure ended the upload during the read.
func (r *publicResponse) doneUpload(waited bool) bool {
	if !waited {
		return false
	}
	r.waiting.mu.Lock()
	defer r.waiting.mu.Unlock()
	if r.upload < 0 {
		return true
	}
	r.waiting.removeUpload(r)
	return false
}

func (w *waitingClients) removeUpload(r *publicResponse) {
	last := len(w.uploads) - 1
	w.uploads[r.upload] = w.uploads[last]
	w.uploads[r.upload].upload = r.upload
	w.uploads[last] = nil
	w.uploads = w.uploads[:last]
	r.upload = -1
}

func (r *publicResponse) release() int64 {
	if !r.released.CompareAndSwap(false, true) {
		return 0
	}
	r.memory.release(requestLifetimeMemory, requestRetainedBytes)
	return requestRetainedBytes
}

// reclaimWrite ends the unpaid write that has waited longest on its client, if
// it is stalled, and returns the request charge it released.
func (w *waitingClients) reclaimWrite() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.endWrite()
}

// endWrite runs under mu.
func (w *waitingClients) endWrite() int64 {
	item := w.writes.Front()
	if item == nil || time.Since(item.Value.(*publicResponse).writing) < stalledWrite {
		return 0
	}
	response := w.writes.Remove(item).(*publicResponse)
	response.write = nil
	w.ended++
	// The handler cannot leave this write before doneWrite takes the lock, so
	// the deadline ends this response and not a later one on the same stream.
	_ = response.control.SetWriteDeadline(time.Now())
	return response.release()
}

// reclaimUpload ends the waiting upload that has received the least per second
// since its request started and returns the request and body charges it
// released. A client that sends just enough to look busy must keep sending
// faster than the uploads it would displace.
func (w *waitingClients) reclaimUpload() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.uploads) == 0 {
		return 0
	}
	now := time.Now()
	rate := func(upload *publicResponse) float64 {
		return float64(upload.received.Load()+uploadCredit) / float64(now.Sub(upload.ctx.startedAt))
	}
	slowest := chooseFrom(w.uploads, rate, cmp.Compare[float64])
	w.removeUpload(slowest)
	w.ended++
	// The handler cannot leave this read before doneUpload takes the lock, so
	// the deadline ends this upload and not a later request on the socket.
	_ = slowest.control.SetReadDeadline(now)
	return slowest.release() + slowest.ctx.memory.reclaim()
}
