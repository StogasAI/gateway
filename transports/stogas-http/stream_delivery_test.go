package stogashttp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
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
			state := stogas.NewState(mustResolvedRequest(t, "/v1/responses", body), "")
			state.RequestID = "018f4f70-7c88-7b9a-baf8-31a93d2cf616"
			state.NodeID = strings.Repeat("6", 64)
			state.FinalEvent = servedEvent("")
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

// A provider can send the JSON of an event in several lines, which core joins with their line breaks. Its client gets one
// line of data for each event, because a second one would end the event early for its reader.
func TestAnEventWithLineBreaksStaysOneLine(t *testing.T) {
	catalogtest.UseFallback(t)
	for name, test := range checkedStreams {
		recorded := readExchange(t, test.capture, test.exchange)
		body := test.body
		if body == "" {
			body = recordedRequest(t, recorded, test.deployment)
		}
		for _, lineEnd := range []string{"\n", "\r\n"} {
			broken := recorded
			broken.Response.Events = nil
			for _, event := range recorded.Response.Events {
				var lines bytes.Buffer
				if err := json.Indent(&lines, event, "", " "); err != nil {
					t.Fatal(err)
				}
				broken.Response.Events = append(broken.Response.Events, bytes.ReplaceAll(lines.Bytes(), []byte("\n"), []byte(lineEnd)))
			}
			t.Run(fmt.Sprintf("%s %q", name, lineEnd), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					got, _ := replayStream(t, preparedState(t, test.path, body), recordedChunks(t, broken, test.path), time.Minute)
					events := 0
					for line := range strings.Lines(got) {
						data, isData := strings.CutPrefix(line, "data: ")
						switch {
						case isData && (json.Valid([]byte(data)) || data == "[DONE]\n"):
							events++
						case isData || line != "\n" && !strings.HasPrefix(line, "event: ") && !strings.HasPrefix(line, ":"):
							t.Fatalf("the client got the line %.200q", line)
						}
					}
					if events < 2 {
						t.Errorf("the client got %d events", events)
					}
				})
			})
		}
	}
}
