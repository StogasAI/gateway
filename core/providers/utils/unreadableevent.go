package utils

import (
	"context"

	"github.com/maximhq/bifrost/core/schemas"
)

// SendUnreadableEvent ends a stream with an error where an event does not decode, as a whole reply that does not
// decode is one. Without the event, the client would take a reply with a hole for a complete one.
func SendUnreadableEvent(ctx *schemas.BifrostContext, postHookRunner schemas.PostHookRunner, err error, responseChan chan *schemas.BifrostStreamChunk, logger schemas.Logger, postHookSpanFinalizer func(context.Context)) {
	ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, true)
	ProcessAndSendBifrostError(ctx, postHookRunner, NewBifrostOperationError(schemas.ErrProviderResponseUnmarshal, err), responseChan, logger, postHookSpanFinalizer)
}
