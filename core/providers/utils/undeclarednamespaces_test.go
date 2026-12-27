package utils

import (
	"context"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// A call that an earlier turn made to a function of a namespace keeps the flat name that the model knows it by when
// the request no longer declares the function, and the caller's own request keeps its form.
func TestUndeclaredNamespaceCallsGetTheirFlatNames(t *testing.T) {
	const function, custom = schemas.ResponsesMessageTypeFunctionCall, schemas.ResponsesMessageTypeCustomToolCall
	cases := []struct {
		what            string
		kind            schemas.ResponsesMessageType
		namespace, name string
		want            string
		wantUndeclared  string
	}{
		{"a declared function", function, "a:b", "x", "a_b__x", "a_b__x"},
		{"a function of another namespace with the same flat name", function, "a.b", "x", "x", "a_b__x"},
		{"an undeclared function", function, "crm", "find", "crm__find", "crm__find"},
		{"the output of its call", schemas.ResponsesMessageTypeFunctionCallOutput, "crm", "find", "crm__find", "crm__find"},
		{"an undeclared custom tool", custom, "crm", "run", "crm__run", "crm__run"},
		{"a top-level function in OpenAI's own namespace", function, DefaultToolNamespace, "wait", "wait", "wait"},
		{"an empty namespace", function, "", "wait", "wait", "wait"},
	}
	for _, declared := range []bool{true, false} {
		request := &schemas.BifrostResponsesRequest{Provider: schemas.Anthropic, Model: "claude-opus-5-6", Params: &schemas.ResponsesParameters{}}
		if declared {
			request.Params.Tools = []schemas.ResponsesTool{namespaceTool("a:b", namespaceFunctionTool("x"))}
		}
		for _, test := range cases {
			request.Input = append(request.Input, schemas.ResponsesMessage{Type: new(test.kind), ResponsesToolMessage: &schemas.ResponsesToolMessage{
				CallID: new("call_1"), Name: new(test.name), Namespace: new(test.namespace),
			}})
		}
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		flat, bifrostErr := FlattenResponsesNamespaceTools(ctx, request)
		if bifrostErr != nil {
			t.Fatal(bifrostErr.Error.Message)
		}
		flat = FlattenUndeclaredNamespaceCalls(ctx, flat)
		for index, test := range cases {
			want := test.want
			if !declared {
				want = test.wantUndeclared
			}
			if got := flat.Input[index].ResponsesToolMessage; *got.Name != want || got.Namespace != nil {
				t.Errorf("declared %t: %s goes out as %q, want %q without a namespace", declared, test.what, *got.Name, want)
			}
			if wrote := request.Input[index].ResponsesToolMessage; *wrote.Name != test.name || wrote.Namespace == nil || *wrote.Namespace != test.namespace {
				t.Errorf("declared %t: %s changed in the caller's request", declared, test.what)
			}
		}
	}
	plain := &schemas.BifrostResponsesRequest{Input: []schemas.ResponsesMessage{{
		Type: new(function), ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: new("call_1"), Name: new("wait")},
	}}}
	if FlattenUndeclaredNamespaceCalls(nil, plain) != plain || FlattenUndeclaredNamespaceCalls(nil, nil) != nil {
		t.Error("a request without a namespaced call is copied")
	}
}
