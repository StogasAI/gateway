package utils

import (
	"context"

	"github.com/maximhq/bifrost/core/schemas"
)

type preparedRequestBodyKey struct{}

// SetPreparedRequestBody makes the providers send body as it is instead of converting the typed
// request, for a caller that has converted the request itself. The raw request body of a client is
// something else: the Anthropic builders still rewrite that one. An empty body clears it. The
// caller must not change body afterwards.
func SetPreparedRequestBody(ctx *schemas.BifrostContext, body []byte) {
	if len(body) == 0 {
		ctx.ClearValue(preparedRequestBodyKey{})
		return
	}
	ctx.SetValue(preparedRequestBodyKey{}, body)
}

// PreparedRequestBody returns the body that SetPreparedRequestBody installed.
func PreparedRequestBody(ctx context.Context) ([]byte, bool) {
	body, ok := ctx.Value(preparedRequestBodyKey{}).([]byte)
	return body, ok
}
