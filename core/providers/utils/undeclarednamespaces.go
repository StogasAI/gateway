package utils

import (
	"slices"

	"github.com/maximhq/bifrost/core/schemas"
)

// FlattenUndeclaredNamespaceCalls finishes what FlattenResponsesNamespaceTools does for an interface without
// namespaces: an earlier call to a function that the request no longer declares takes its flat name too, under
// which the model made it, and no call or output keeps a namespace. One keeps its own name where the flat name
// belongs to a declared function of another namespace. The request that comes back is a copy where an item changes.
func FlattenUndeclaredNamespaceCalls(ctx *schemas.BifrostContext, req *schemas.BifrostResponsesRequest) *schemas.BifrostResponsesRequest {
	if req == nil || !slices.ContainsFunc(req.Input, namesNamespace) {
		return req
	}
	limit := ResolveToolNameLimit(ctx, schemas.ResolveBaseProvider(ctx, req.Provider), req.Model)
	flat := *req
	flat.Input = slices.Clone(req.Input)
	for index, item := range flat.Input {
		if !namesNamespace(item) {
			continue
		}
		call := *item.ResponsesToolMessage
		if namespace := *call.Namespace; call.Name != nil && namespace != "" && namespace != DefaultToolNamespace {
			alias := NamespaceToolAlias(namespace, *call.Name, limit)
			if _, declared := req.NamespaceToolAliases[alias]; !declared {
				call.Name = &alias
			}
		}
		call.Namespace = nil
		flat.Input[index].ResponsesToolMessage = &call
	}
	return &flat
}

// namesNamespace reports whether an input item is a call of a client's tool, or its output, that names a namespace.
func namesNamespace(item schemas.ResponsesMessage) bool {
	if item.Type == nil || item.ResponsesToolMessage == nil || item.ResponsesToolMessage.Namespace == nil {
		return false
	}
	switch *item.Type {
	case schemas.ResponsesMessageTypeFunctionCall, schemas.ResponsesMessageTypeCustomToolCall,
		schemas.ResponsesMessageTypeFunctionCallOutput, schemas.ResponsesMessageTypeCustomToolCallOutput:
		return true
	}
	return false
}
