package stogashttp

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
)

// screen asks the services of the pair's policies that check requests whether its provider may get
// this one, for as long as the caller waits.
func (r *providerRun) screen(resolution *catalog.ResolvedRequest) error {
	if !resolution.ScreeningConfig.Performs(screeningconfig.CheckRequest) {
		return nil
	}
	var questions screening.Questions
	err := r.work(func() (err error) {
		questions, err = r.state.PrepareScreening(r.share.pause)
		return err
	})
	if err == nil {
		ctx, cancel := context.WithTimeout(r.client.request.Context(), r.client.responseWait.remaining())
		defer cancel()
		asked := time.Now()
		err = r.ask(ctx, questions)
		r.state.Screened(screeningconfig.CheckRequest, asked)
	}
	if err == nil {
		return nil
	}
	if ended := r.waitError(); ended != nil {
		return ended
	}
	if refusal := (screening.Refusal{}); errors.As(err, &refusal) {
		return screeningAnswer(resolution, refusal, screeningconfig.CheckRequest)
	}
	return err
}

// screeningAnswer is what the client gets when a service refuses what it checks, or gives no answer
// although its policy requires one.
func screeningAnswer(resolution *catalog.ResolvedRequest, refusal screening.Refusal, check string) catalog.APIError {
	public := catalog.APIError{StatusCode: http.StatusBadRequest, Code: "screening_blocked", Type: catalog.ErrorTypeInvalidRequest,
		Message: "A screening service blocked this " + check + ".", RefusedBy: resolution.RefusedBy(refusal.Service)}
	switch {
	case !refusal.Answered:
		public.StatusCode, public.Code, public.Type = http.StatusServiceUnavailable, "screening_unavailable", "service_unavailable"
		public.Message = "A required screening service did not respond. Try again."
		if check == screeningconfig.CheckResponse {
			public.Message = "A required screening service did not respond, so the response was blocked. It is still billed. Check the service before you retry."
		}
	case refusal.Reason != "":
		public.Message = "A screening service blocked this " + check + ": " + refusal.Reason
	}
	return public
}

// ask waits for the answers to questions, and holds the memory that they take meanwhile.
func (r *providerRun) ask(ctx context.Context, questions screening.Questions) error {
	if len(questions) == 0 {
		return nil
	}
	bytes := int64(len(questions) * screening.QuestionBytes)
	if err := r.client.memory.update(func(h *requestHolding) { h.screened += bytes }); err != nil {
		return err
	}
	defer func() { _ = r.client.memory.update(func(h *requestHolding) { h.screened -= bytes }) }()
	return r.state.Screen(ctx, r.server.screening, questions)
}

// keepScreened copies the request for the services that check its response, which get both. The pair
// lets go of its input before it calls its provider.
func (r *providerRun) keepScreened(pair *providerPair, resolution *catalog.ResolvedRequest) error {
	if !resolution.ScreeningConfig.Performs(screeningconfig.CheckResponse) {
		return nil
	}
	return r.work(func() (err error) {
		if pair.screened, err = r.state.KeepScreened(); err != nil {
			return err
		}
		return r.client.memory.update(func(h *requestHolding) { h.held += heldByteCost * int64(pair.screened.Bytes()) })
	})
}

// reserveScreened charges the request for bytes that the check of its response takes, or takes the charge back for a
// negative number.
func (r *providerRun) reserveScreened(bytes int) error {
	return r.client.memory.update(func(h *requestHolding) { h.screened += heldByteCost * int64(bytes) })
}

// dropScreened lets go of all that the check of the response takes, once it has ended or nobody waits
// for the response.
func (r *providerRun) dropScreened() {
	if r.pair != nil && r.pair.screened != nil {
		r.pair.screened = nil
		_ = r.client.memory.update(func(h *requestHolding) { h.screened = 0 })
		r.hold()
	}
}

// screenResponse asks the services of the pair that check responses whether the client may get its provider's.
func (r *providerRun) screenResponse(ctx context.Context, check *stogas.ResponseScreening, reply []byte) error {
	defer r.dropScreened()
	var questions screening.Questions
	if err := r.work(func() (err error) {
		defer r.state.Screened(screeningconfig.CheckResponse, time.Now())
		questions, err = check.Prepare(reply, r.reserveScreened, r.share.pause)
		return err
	}); err != nil {
		return err
	}
	defer r.state.Screened(screeningconfig.CheckResponse, time.Now())
	return r.ask(ctx, questions)
}

// screenPart asks the same about the part of a stream that has come until now. held is what the request was charged
// for reply. The provider goes on meanwhile, so the time counts as its own.
func (r *providerRun) screenPart(ctx context.Context, check *stogas.ResponseScreening, reply []byte, unfinished []string, held int) error {
	defer func() { _ = r.reserveScreened(-held) }()
	defer clear(reply)
	reserve := func(bytes int) error {
		err := r.reserveScreened(bytes)
		if err == nil {
			held += bytes
		}
		return err
	}
	var questions screening.Questions
	if err := r.work(func() (err error) {
		questions, err = check.PreparePart(reply, unfinished, reserve, r.share.pause)
		return err
	}); err != nil {
		return err
	}
	return r.ask(ctx, questions)
}

// responseScreeningFailure is what the client gets instead of a response that its services refused or
// could not be asked about. The provider served the request, so its usage is billed.
func responseScreeningFailure(state *stogas.State, err error) *schemas.BifrostError {
	if refusal := (screening.Refusal{}); errors.As(err, &refusal) {
		public := screeningAnswer(state.Resolution, refusal, screeningconfig.CheckResponse)
		return outcome.Raise(outcome.Error{Outcome: outcome.Unknown, Answer: outcome.Answer{
			Status: public.StatusCode, Type: public.Type, Code: public.Code, Message: public.Message,
		}}.Because(public.RefusedBy))
	}
	if errors.Is(err, errRequestMemoryCapacity) || errors.Is(err, webhookclient.ErrCapacity) {
		return streamMemoryCapacityError()
	}
	return stogas.ReplyRedactionError(state.Resolution, err)
}

// allowsReply asks the services that check responses about a whole reply, while the client waits for it.
// When it reports false, a client that is still there has its answer.
func (s *Server) allowsReply(ctx *requestContext, run *providerRun, reply []byte) bool {
	// The provider has answered, so only the request's total time limits the wait from here on.
	ctx.responseWait.endOutput()
	asking, cancel := context.WithCancel(ctx.request.Context())
	defer cancel()
	answered, check := make(chan error, 1), run.state.NewResponseScreening(run.pair.screened)
	go func() { answered <- run.screenResponse(asking, check, reply) }()
	var keepalive <-chan time.Time
	if _, encrypted := ctx.writer.(*sessionResponse); encrypted {
		ticker := time.NewTicker(responseKeepaliveInterval)
		defer ticker.Stop()
		keepalive = ticker.C
	}
	refused, pending := awaitResult(ctx, run.state.MarkClientStopped, answered, keepalive)
	if pending != nil {
		cancel()
		<-pending
	}
	ctx.finishClientWait()
	var failure *schemas.BifrostError
	switch {
	case pending == nil && refused == nil:
		return true
	case pending == nil && !endsWait(refused):
		failure = responseScreeningFailure(run.state, refused)
		captureExportError(run.state, failure)
	case ctx.responseWait.timedOut():
		// The export keeps the reply alone, as it does for any client that gave up.
		failure = requestTimeoutError()
	default:
		return false
	}
	retainResponseFailure(run.state, failure)
	s.writeFailure(ctx, run.state, failure)
	return false
}
