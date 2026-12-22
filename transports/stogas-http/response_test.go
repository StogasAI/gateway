package stogashttp

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
)

func TestPublicResponsesStreamPreservesWireShapeWithoutCoreMetadata(t *testing.T) {
	for _, logprobs := range [][]schemas.ResponsesOutputMessageContentTextLogProb{nil, {}} {
		response := &schemas.BifrostResponsesStreamResponse{
			Type:           schemas.ResponsesStreamResponseTypeCompleted,
			SequenceNumber: 7,
			OutputIndex:    schemas.Ptr(0),
			LogProbs:       logprobs,
			ExtraFields:    schemas.BifrostResponseExtraFields{RawRequest: "private-stream-request"},
			Response: &schemas.BifrostResponsesResponse{
				ID:          schemas.Ptr("resp_1"),
				ExtraFields: schemas.BifrostResponseExtraFields{RawResponse: "private-response"},
				Usage:       &schemas.ResponsesResponseUsage{InputTokens: 3, OutputTokens: 5, TotalTokens: 8},
			},
		}
		wire, err := marshalPayload(publicResponsePayload(response, ""))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(wire, []byte("extra_fields")) || bytes.Contains(wire, []byte("private-")) {
			t.Fatalf("core metadata reached the public stream: %s", wire)
		}
		object := publicPayloadObject(t, publicResponsePayload(response, ""))
		if object["sequence_number"] != float64(7) || object["output_index"] != float64(0) {
			t.Fatalf("event indices changed: %s", wire)
		}
		if _, present := object["logprobs"]; present != (logprobs != nil) {
			t.Fatalf("event logprobs omission changed: %s", wire)
		}
		nested := object["response"].(map[string]any)
		if nested["id"] != "resp_1" || nested["usage"].(map[string]any)["total_tokens"] != float64(8) {
			t.Fatalf("response identity or usage changed: %s", wire)
		}
		if response.ExtraFields.RawRequest != "private-stream-request" || response.Response.ExtraFields.RawResponse != "private-response" {
			t.Fatal("public serialization mutated internal metadata")
		}
	}
}

func TestPublicResponsesResponseKeepsCoreWireShapeWithoutCoreMetadata(t *testing.T) {
	toolUsage := &schemas.ToolUsage{WebSearch: &schemas.WebSearchToolUsage{NumRequests: 2}}
	response := &schemas.BifrostResponsesResponse{
		ID:          schemas.Ptr("resp_1"),
		Object:      "response",
		ExtraFields: schemas.BifrostResponseExtraFields{RawResponse: "private-response"},
		Usage:       &schemas.ResponsesResponseUsage{InputTokens: 3, OutputTokens: 5, TotalTokens: 8, ToolUsage: toolUsage},
	}
	wire, err := marshalPayload(publicResponsePayload(response, ""))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wire, []byte("extra_fields")) || bytes.Contains(wire, []byte("private-")) {
		t.Fatalf("core metadata reached the public response: %s", wire)
	}
	object := publicPayloadObject(t, publicResponsePayload(response, ""))
	usage := object["usage"].(map[string]any)
	if object["id"] != "resp_1" || usage["total_tokens"] != float64(8) {
		t.Fatalf("response identity or usage changed: %s", wire)
	}
	// Core's marshaler, as OpenAI does, sends tool usage once at the top level and output as [].
	if _, nested := usage["tool_usage"]; nested || object["tool_usage"] == nil {
		t.Fatalf("tool usage is not top-level: %s", wire)
	}
	if output, ok := object["output"].([]any); !ok || len(output) != 0 {
		t.Fatalf("absent output is not an empty array: %s", wire)
	}
	if response.ExtraFields.RawResponse != "private-response" || response.Usage.ToolUsage != toolUsage {
		t.Fatal("public serialization mutated the response")
	}
	var absent *schemas.BifrostResponsesResponse
	if wire, err := marshalPayload(publicResponsePayload(absent, "")); err != nil || string(wire) != "null" {
		t.Fatalf("absent response = %s, %v", wire, err)
	}
}

func TestPublicResponsesDeltaPreservesUserContentAndOmittedFields(t *testing.T) {
	// The same key is valid inside model output; only core metadata is private.
	delta := `{"extra_fields":{"response":{"extra_fields":"customer content"}}}`
	response := &schemas.BifrostResponsesStreamResponse{
		Type:        schemas.ResponsesStreamResponseTypeOutputTextDelta,
		OutputIndex: schemas.Ptr(0), ContentIndex: schemas.Ptr(0),
		ItemID: schemas.Ptr("msg_1"), Delta: &delta,
		ExtraFields: schemas.BifrostResponseExtraFields{RawRequest: "private request"},
	}
	object := publicPayloadObject(t, publicResponsePayload(response, ""))
	if object["delta"] != delta || object["item_id"] != "msg_1" || object["content_index"] != float64(0) || object["output_index"] != float64(0) {
		t.Fatalf("delta content or zero indices changed: %#v", object)
	}
	for _, field := range []string{"extra_fields", "response", "item", "part", "logprobs"} {
		if _, exists := object[field]; exists {
			t.Errorf("delta contains inapplicable field %q", field)
		}
	}
	var absent *schemas.BifrostResponsesStreamResponse
	wire, err := marshalPayload(publicResponsePayload(absent, ""))
	if err != nil || string(wire) != "null" {
		t.Fatalf("absent response = %s, %v", wire, err)
	}
}

func TestPublicResponsesNameTheCatalogModelThatServed(t *testing.T) {
	chat := &schemas.BifrostChatResponse{ID: "chatcmpl_1", Object: "chat.completion", Model: "gpt-5.6-sol-2026-07-09"}
	responses := &schemas.BifrostResponsesResponse{ID: schemas.Ptr("resp_1"), Object: "response", Model: "probe-sol"}
	event := &schemas.BifrostResponsesStreamResponse{
		Type:     schemas.ResponsesStreamResponseTypeCreated,
		Response: &schemas.BifrostResponsesResponse{ID: schemas.Ptr("resp_1"), Model: "probe-sol"},
	}
	for name, payload := range map[string]any{"chat": chat, "responses": responses} {
		if model := publicPayloadObject(t, publicResponsePayload(payload, "gpt-5.6-sol"))["model"]; model != "gpt-5.6-sol" {
			t.Errorf("%s model = %v, want gpt-5.6-sol", name, model)
		}
		if model := publicPayloadObject(t, publicResponsePayload(payload, ""))["model"]; model == "gpt-5.6-sol" {
			t.Errorf("%s without a catalog model lost the provider's name", name)
		}
	}
	nested := publicPayloadObject(t, publicResponsePayload(event, "gpt-5.6-sol"))["response"].(map[string]any)
	if nested["model"] != "gpt-5.6-sol" || nested["id"] != "resp_1" {
		t.Fatalf("event response = %#v", nested)
	}
	if chat.Model != "gpt-5.6-sol-2026-07-09" || responses.Model != "probe-sol" || event.Response.Model != "probe-sol" {
		t.Fatal("naming the served model mutated the provider's response, which validation compares across chunks")
	}

	// An event without a response object gains none.
	delta := "hi"
	text := &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, Delta: &delta}
	if _, present := publicPayloadObject(t, publicResponsePayload(text, "gpt-5.6-sol"))["response"]; present {
		t.Fatal("delta event gained a response object")
	}
	var absent *schemas.BifrostResponsesResponse
	if wire, err := marshalPayload(publicResponsePayload(absent, "gpt-5.6-sol")); err != nil || string(wire) != "null" {
		t.Fatalf("absent response = %s, %v", wire, err)
	}
}

// Core completes a response with OpenAI's defaults field by field. Each field that a response can have
// still reaches the client, except core's own notes and what the gateway asks no provider for.
func TestEveryFieldOfAResponseReachesTheClient(t *testing.T) {
	leftOut := map[string]bool{
		"ExtraFields": true, "ProviderExtraFields": true, "ProviderJob": true, "ToolContext": true,
		"Diagnostics": true, "SafeguardResults": true, "InputTransformations": true,
		"ToolUsage": true, // Usage.ToolUsage repeats it, and the client gets that one in its place.
	}
	// Core would complete the empty values of these.
	whole := map[string]any{
		"ServiceTier": new(schemas.BifrostServiceTierPriority),
		"Text":        &schemas.ResponsesTextConfig{Format: &schemas.ResponsesTextConfigFormat{Type: "text"}, Verbosity: new("low")},
		"Usage": &schemas.ResponsesResponseUsage{InputTokens: 3, ToolUsage: &schemas.ToolUsage{},
			InputTokensDetails: &schemas.ResponsesResponseInputTokens{}, OutputTokensDetails: &schemas.ResponsesResponseOutputTokens{}},
	}
	kind := reflect.TypeFor[schemas.BifrostResponsesResponse]()
	for index := range kind.NumField() {
		name := kind.Field(index).Name
		if leftOut[name] {
			continue
		}
		response := &schemas.BifrostResponsesResponse{}
		value := reflect.ValueOf(response).Elem().Field(index)
		switch stated, ok := whole[name]; {
		case ok:
			value.Set(reflect.ValueOf(stated))
		case value.Kind() == reflect.Pointer:
			value.Set(reflect.New(value.Type().Elem()))
		case value.Kind() == reflect.Slice:
			value.Set(reflect.MakeSlice(value.Type(), 1, 1))
		case value.Kind() == reflect.String:
			value.SetString("stated")
		case value.Kind() == reflect.Int:
			value.SetInt(1)
		default:
			t.Fatalf("%s needs a value here", name)
		}
		for form, shown := range map[string]*schemas.BifrostResponsesResponse{
			"whole":    unaryResponsePayload(&schemas.BifrostResponse{ResponsesResponse: response}, "").(publicResponsesResponse).response,
			"streamed": responsesStreamPayload(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCompleted, Response: response}, "").(publicResponsesStreamResponse).response.Response,
		} {
			if got := reflect.ValueOf(shown).Elem().Field(index); !reflect.DeepEqual(got.Interface(), value.Interface()) {
				t.Errorf("%s of a %s response = %#v", name, form, got)
			}
		}
	}
}

func TestEveryFieldOfAnEventReachesTheClient(t *testing.T) {
	leftOut := map[string]bool{
		"ExtraFields": true, "SafeguardResults": true,
		"SearchResults": true, "Videos": true, "Citations": true, // Perplexity's
	}
	kind := reflect.TypeFor[schemas.BifrostResponsesStreamResponse]()
	for index := range kind.NumField() {
		name := kind.Field(index).Name
		if leftOut[name] {
			continue
		}
		event := &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDone}
		value := reflect.ValueOf(event).Elem().Field(index)
		switch value.Kind() {
		case reflect.Pointer:
			value.Set(reflect.New(value.Type().Elem()))
		case reflect.Slice:
			value.Set(reflect.MakeSlice(value.Type(), 1, 1))
		case reflect.Int:
			value.SetInt(1)
		}
		if name == "Response" {
			// Core completes the empty values of a response, which the test above walks.
			event.Response.ID = new("resp_1")
			if got := responsesStreamPayload(event, "").(publicResponsesStreamResponse).response.Response; got == nil || *got.ID != "resp_1" {
				t.Errorf("%s of an event = %#v", name, got)
			}
			continue
		}
		shown := responsesStreamPayload(event, "").(publicResponsesStreamResponse).response
		if got := reflect.ValueOf(shown).Elem().Field(index); value.IsZero() || !reflect.DeepEqual(got.Interface(), value.Interface()) {
			t.Errorf("%s of an event = %#v", name, got)
		}
	}
}

// OpenAI's format requires both counts of a Chat Completions usage and states the reasoning tokens
// of a reply that has none, and core leaves each of them out when it is 0.
func TestChatUsageStatesItsZeros(t *testing.T) {
	for reported, want := range map[string]string{
		`{"prompt_tokens":8,"completion_tokens":0,"total_tokens":8,"completion_tokens_details":{"reasoning_tokens":0,"audio_tokens":0}}`: `{"prompt_tokens":8,"completion_tokens":0,"total_tokens":8,"completion_tokens_details":{"reasoning_tokens":0}}`,
		`{"prompt_tokens":8,"completion_tokens":5,"total_tokens":13,"completion_tokens_details":{"reasoning_tokens":3}}`:                 `{"prompt_tokens":8,"completion_tokens":5,"total_tokens":13,"completion_tokens_details":{"reasoning_tokens":3}}`,
		`{"prompt_tokens":8,"completion_tokens":5,"total_tokens":13}`:                                                                    `{"prompt_tokens":8,"completion_tokens":5,"total_tokens":13}`,
		`null`: `null`,
	} {
		var reply schemas.BifrostChatResponse
		var stated any
		if err := errors.Join(sonic.UnmarshalString(`{"usage":`+reported+`}`, &reply), sonic.UnmarshalString(want, &stated)); err != nil {
			t.Fatal(err)
		}
		if usage := publicPayloadObject(t, publicResponsePayload(&reply, "gpt-5.6-sol"))["usage"]; !reflect.DeepEqual(usage, stated) {
			t.Errorf("%s reached the client as %v", reported, usage)
		}
	}
}

// OpenAI states no usage before a response ends, and Claude states it at the start.
func TestAStartedResponseHasNoUsage(t *testing.T) {
	event := &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCreated,
		Response: &schemas.BifrostResponsesResponse{Usage: &schemas.ResponsesResponseUsage{InputTokens: 3}}}
	response := publicPayloadObject(t, responsesStreamPayload(event, ""))["response"].(map[string]any)
	if usage, stated := response["usage"]; !stated || usage != nil {
		t.Fatalf("usage = %v", usage)
	}
}
