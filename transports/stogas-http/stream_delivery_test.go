package stogashttp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
)

// The client of a stream can send its next request as soon as it has the last event, and no limit may
// count this one then. One whose provider goes on still counts
// (TestStreamKeepsTheTimeoutWhenTheHeldReplyIsRefusedLater).
func TestARequestEndsBeforeItsStream(t *testing.T) {
	completed := &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
		Type: schemas.ResponsesStreamResponseTypeCompleted,
		Response: &schemas.BifrostResponsesResponse{
			ID: new("resp_1"), Object: "response", Status: new(schemas.ResponsesResponseStatusCompleted),
			Usage: &schemas.ResponsesResponseUsage{InputTokens: 1, OutputTokens: 1, TotalTokens: 2},
		},
	}}
	failure := &schemas.BifrostStreamChunk{BifrostError: testBifrostError(502, "The model stopped", "server_error", "")}
	for name, test := range map[string]struct {
		redactions []redaction.Options
		chunks     []*schemas.BifrostStreamChunk
		ends       string
	}{
		"a Chat Completions reply": {chunks: []*schemas.BifrostStreamChunk{heldReplyChunk("Hi", true), heldReplyUsage()}, ends: "data: [DONE]"},
		"a Responses reply":        {chunks: []*schemas.BifrostStreamChunk{completed}, ends: "event: response.completed"},
		"a provider's failure":     {chunks: []*schemas.BifrostStreamChunk{heldReplyChunk("Hi", false), failure}, ends: "The model stopped"},
		"a reply that breaks off":  {chunks: []*schemas.BifrostStreamChunk{heldReplyChunk("Hi", false)}, ends: `"error"`},
		"a reply that is refused": {
			redactions: []redaction.Options{refusePhones}, ends: "redaction_blocked",
			chunks: []*schemas.BifrostStreamChunk{heldReplyChunk("Call +44 20 7123 4567", true), heldReplyUsage()},
		},
	} {
		t.Run(name, func(t *testing.T) {
			state := heldReplyState(t, test.redactions...)
			if test.chunks[0] == completed {
				state = preparedState(t, "/v1/responses", `{"model":"provider:openai gpt-5.5","input":"Hi","stream":true}`)
			}
			request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
			stream, finished := make(chan *schemas.BifrostStreamChunk, len(test.chunks)), make(chan struct{})
			for _, chunk := range test.chunks {
				stream <- chunk
			}
			close(stream)
			body := readResponseBodyStream(t, startTestStream(&Server{}, newTestRequest(t), request, state, stream, cancel, func() { close(finished) }))
			if !strings.Contains(body, test.ends) || !state.Ended {
				t.Errorf("the request had ended: %t, and its stream should end with %s: %q", state.Ended, test.ends, body)
			}
			<-finished
		})
	}
}

// endingWriter notes whether the request had ended when its response began to leave.
type endingWriter struct {
	*testResponseWriter
	state *stogas.State
	ended []bool
}

func (w *endingWriter) WriteHeader(status int) {
	w.ended = append(w.ended, w.state.Ended)
	w.testResponseWriter.WriteHeader(status)
}

func TestARequestEndsBeforeItsReplyUnlessItsCallGoesOn(t *testing.T) {
	for name, test := range map[string]struct {
		takes   time.Duration
		failure *schemas.BifrostError
		status  int
	}{
		"a reply":                     {status: http.StatusOK},
		"a failed call":               {failure: testBifrostError(400, "The model stopped", "invalid_request_error", ""), status: http.StatusBadRequest},
		"a client that stops waiting": {takes: time.Hour, status: http.StatusGatewayTimeout},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				state := preparedState(t, "/v1/chat/completions", `{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"Hi"}]}`)
				state.Authorization, state.BillingFinalized = &billing.Authorization{}, true
				ctx := newTestRequest(t)
				writer := &endingWriter{testResponseWriter: ctx.writer.(*testResponseWriter), state: state}
				ctx.writer, ctx.responseWait = writer, newResponseDeadline(time.Now(), time.Minute)
				request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
				server := &Server{requests: newRequestDrain()}
				server.requests.begin()
				goesOn := server.serveReply(ctx, testRun(server, ctx, request, state, cancel), func(*schemas.BifrostContext, *schemas.BifrostRequest) (*schemas.BifrostResponse, *schemas.BifrostError) {
					time.Sleep(test.takes)
					if test.failure != nil {
						return nil, test.failure
					}
					return &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
						ID: "chatcmpl_1", Object: "chat.completion", Model: "gpt-5.6-sol",
						Choices: []schemas.BifrostResponseChoice{{
							FinishReason: new("stop"),
							ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{
								Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentStr: new("Hi")},
							}},
						}},
						Usage: &schemas.BifrostLLMUsage{PromptTokens: 7, CompletionTokens: 3, TotalTokens: 10},
					}}, nil
				})
				if late := test.takes > 0; goesOn != late || !slices.Equal(writer.ended, []bool{!late}) || writer.Code != test.status {
					t.Errorf("status %d, the call goes on: %t, and the request had ended: %v (%s)", writer.Code, goesOn, writer.ended, writer.Body)
				}
				if goesOn {
					<-server.requests.close()
				}
			})
		})
	}
}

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
			if !state.Ended {
				t.Error("the client had the last event before the request ended")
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
