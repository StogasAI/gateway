package stogashttp

import (
	"strconv"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
)

// The last event of a Responses stream repeats the whole reply, so it can be the first that finds the
// gateway's memory full. The client then gets an error, because a stream that only ends looks like a
// lost connection, and the request is recorded as failed.
func TestTheLastEventOfAStreamCanFindNoMemory(t *testing.T) {
	const body = `{"model":"provider:openai gpt-5.5","input":"hi","stream":true}`
	service, _, _ := testProofService(t)
	for _, signed := range []bool{false, true} {
		t.Run("signed="+strconv.FormatBool(signed), func(t *testing.T) {
			memory := &requestMemoryAdmission{budget: budgetToStart(minimumRequestWeightBytes)}
			lease, ok := memory.acquire(0)
			if !ok {
				t.Fatal("the request was not admitted")
			}
			others := memory.budget - memory.reserved.Load()
			memory.reserved.Add(others)

			ctx := newTestRequest(t)
			ctx.memory = lease
			testRequestBody(ctx, body)
			request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
			if signed {
				request.SetValue(stogasMetadataKey, true)
			}
			state := &stogas.State{
				Resolution: mustResolvedRequest(t, "/v1/responses", body), Adapter: stogas.DefaultAdapter{},
				RequestID: "018f4f70-7c88-7b9a-baf8-31a93d2cf616", NodeID: strings.Repeat("6", 64), FinalEvent: servedEvent(""),
			}
			stream, finished := make(chan *schemas.BifrostStreamChunk), make(chan struct{})
			reader := startTestStream(&Server{proofs: service, memory: memory}, ctx, request, state, stream, cancel, func() {
				lease.release()
				close(finished)
			})
			defer reader.Close()
			go func() {
				defer close(stream)
				status := schemas.ResponsesResponseStatusCompleted
				stream <- &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
					Type: schemas.ResponsesStreamResponseTypeCompleted,
					Response: &schemas.BifrostResponsesResponse{
						ID: new("resp_large"), Object: "response", Status: &status,
						Output: []schemas.ResponsesMessage{{
							Type: new(schemas.ResponsesMessageTypeMessage), Role: new(schemas.ResponsesInputMessageRoleAssistant),
							Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{{
								Type: schemas.ResponsesOutputMessageContentTypeText, Text: new(strings.Repeat("a", int(minimumRequestWeightBytes))),
							}}},
						}},
						Usage: &schemas.ResponsesResponseUsage{InputTokens: 1, OutputTokens: 1, TotalTokens: 2},
					},
				}}
			}()

			got := readResponseBodyStream(t, reader)
			if !strings.HasPrefix(got, "event: error\n") || !strings.Contains(got, `"code":"gateway_capacity_exceeded"`) ||
				!strings.Contains(got, "event: response.failed\n") || strings.Contains(got, "response.completed") || strings.Contains(got, `"stogas"`) {
				t.Errorf("the client got %.600q", got)
			}
			<-finished
			if failure := state.ResponseError(); failure == nil || failure.Error == nil || failure.Error.Code == nil || *failure.Error.Code != "gateway_capacity_exceeded" {
				t.Errorf("the request is recorded with %+v", failure)
			}
			if held := memory.reserved.Load(); held != others {
				t.Errorf("the request left %d bytes reserved", held-others)
			}
		})
	}
}
