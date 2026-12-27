package anthropic

import (
	"context"

	"github.com/maximhq/bifrost/core/schemas"
)

type callerComputerToolKeyType struct{}

var callerComputerToolKey = callerComputerToolKeyType{}

// noteComputerTool keeps whether a request declares Anthropic's own computer tool. Its calls and those of a caller's
// function named computer look the same in a reply and in a conversation, but the function's arguments have members that
// a computer action has no place for.
func noteComputerTool(ctx *schemas.BifrostContext, declared bool) {
	if ctx != nil {
		// Set for every request, because a context can be reused from an earlier one.
		ctx.SetValue(callerComputerToolKey, !declared)
	}
}

// isComputerCall reports whether a tool_use block of this name calls Anthropic's computer tool.
func isComputerCall(ctx context.Context, name *string) bool {
	if name == nil || *name != string(AnthropicToolNameComputer) {
		return false
	}
	if bc, ok := ctx.(*schemas.BifrostContext); ctx == nil || ok && bc == nil {
		return true
	}
	callers, _ := ctx.Value(callerComputerToolKey).(bool)
	return !callers
}
