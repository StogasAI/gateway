package stogashttp

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook/webhookclient/webhooktest"
)

// Exports wait in memory for their receivers, which can take a minute. They get only what nobody else
// needs: beyond three quarters of the guest a new one takes the place of an older one, a request of the
// same organization takes theirs before it is refused, and a request that needs the last of the memory
// takes any. They end nothing themselves.
func TestExportsGiveWayToRequests(t *testing.T) {
	const export = 4 << 20 // of content, which costs twice as much
	synctest.Test(t, func(t *testing.T) {
		s := &Server{memory: &requestMemoryAdmission{budget: 128 << 20}}
		s.exports = exporter.New(context.Background(), exporter.Options{
			NewLease: s.memory.newExportLease,
			Receivers: webhookclient.Options{Local: true, Gateway: webhooktest.Gateway{
				Connect: func(ctx context.Context, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() },
			}},
		})
		s.memory.reclaimExports = s.reclaimExports
		s.memory.reclaim = func(int64) bool {
			t.Error("an export ends something else")
			return false
		}
		config := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: "http://receiver.example/"}}}
		finish := func(organization string, size int) {
			c := s.exports.Start(config, organization, "id", "", exporter.Trace{})
			c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"` + strings.Repeat("x", size) + `"`)}, true)
			c.Finish("id", "success", map[string]string{"request_id": "id"})
			synctest.Wait()
		}
		held := func() string {
			s.memory.share.mu.Lock()
			defer s.memory.share.mu.Unlock()
			mebibytes := func(organization string) int64 {
				if o := s.memory.share.owners[organization]; o != nil {
					return (o.held.Load() + 1<<19) >> 20
				}
				return 0
			}
			return fmt.Sprintf("busy %d, other %d", mebibytes("busy"), mebibytes("other"))
		}
		check := func(step, want string, dropped uint64) {
			t.Helper()
			// An export that ends gives its memory back at once and is counted a moment later.
			synctest.Wait()
			if got := held(); got != want || s.exports.Diagnostics().Dropped != dropped {
				t.Fatalf("%s: %s MiB with %d exports dropped, want %s with %d: %+v %d", step, got, s.exports.Diagnostics().Dropped, want, dropped, s.exports.Diagnostics(), s.memory.reserved.Load())
			}
		}
		request := func(organization string, mebibytes int64) (*requestMemoryLease, error) {
			lease := s.memory.newLeaseFor(organization, requestLifetimeMemory)
			return lease, lease.charge(mebibytes << 20)
		}

		for range 11 {
			finish("busy", export)
		}
		check("three quarters", "busy 88, other 0", 0)
		for range 3 {
			finish("busy", export)
		}
		check("beyond them", "busy 88, other 0", 3)
		finish("other", export)
		check("another organization", "busy 80, other 8", 4)

		small, err := request("other", 16)
		if err != nil {
			t.Fatal(err)
		}
		check("a request within the last quarter", "busy 80, other 24", 4)
		large, err := request("busy", 32)
		if err != nil {
			t.Fatalf("a request that the exports of its organization keep out: %v", err)
		}
		synctest.Wait()
		if d := s.exports.Diagnostics(); d.Dropped <= 4 || s.memory.reserved.Load() > s.memory.startBudgetBytes() {
			t.Fatalf("%s with %d exports dropped", held(), d.Dropped)
		}

		// A request that runs may need the last of the memory, which ends exports of any organization.
		s.memory.reclaim = s.reclaimIdleMemory
		if !large.grow(int(s.memory.budgetBytes() - large.weight - small.weight)) {
			t.Fatal("exports keep a request that runs from its memory")
		}
		check("a full guest", "busy 112, other 16", 15)
		s.memory.reclaim = nil
		finish("other", export)
		check("an export without room", "busy 112, other 16", 16)
		if s.memory.diagnostics().ExportReservedBytes != 0 {
			t.Fatalf("exports hold %d bytes", s.memory.diagnostics().ExportReservedBytes)
		}

		large.release()
		small.release()
		finish("other", export)
		check("room again", "busy 0, other 8", 16)
		s.exports.Reclaim("", 1<<30)
		synctest.Wait()
		s.exports.Close()
		if d := s.memory.diagnostics(); d.ReservedBytes != 0 || d.Share.Organizations != 0 {
			t.Fatalf("the end leaves %+v", d)
		}
	})
}

// An export says what the provider got and wrote, with a placeholder for every value that a redaction hides,
// also for one that the client gets back. A refused reply leaves only its error.
func TestExportsHoldNoValueThatARedactionHides(t *testing.T) {
	const phone, email = "+44 20 7123 4567", "ana@contoso.com"
	receiver := make(chan []byte, 1)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		receiver <- body
	}))
	defer collector.Close()
	engine := exporter.New(context.Background(), exporter.Options{
		Receivers: webhookclient.Options{Local: true, Gateway: webhooktest.Gateway{}},
		NewLease:  (&requestMemoryAdmission{budget: 128 << 20}).newExportLease,
	})
	defer engine.Close()
	// start is the state of a request whose record the collector gets.
	start := func(t *testing.T, redactions ...redaction.Options) *stogas.State {
		t.Helper()
		state := heldReplyState(t, redactions...)
		state.RequestID, state.FinalEvent = "req", &billing.RequestEvent{RequestID: "req"}
		config := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: collector.URL}}}
		state.Export = engine.Start(config, "organization", "req", "", exporter.Trace{}).Redacted(state.ExportRedaction())
		state.Export.Input(state.Resolution.RawBody(), false)
		return state
	}
	// exported is the prompt of the next record, and the texts and the code of the error of its reply.
	exported := func(t *testing.T) (prompt, reply string) {
		t.Helper()
		type message struct {
			Content string `json:"content"`
		}
		type part struct {
			Choices []struct {
				Message, Delta message
			}
			Error struct{ Code, Type string }
		}
		var record struct {
			Request  struct{ Messages []message }
			Response part
			Events   []part
		}
		select {
		case body := <-receiver:
			if err := json.Unmarshal(body, &record); err != nil {
				t.Fatal(err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no record arrived: %+v", engine.Diagnostics())
		}
		for _, part := range append(record.Events, record.Response) {
			for _, choice := range part.Choices {
				reply += choice.Message.Content + choice.Delta.Content
			}
			reply += cmp.Or(part.Error.Code, part.Error.Type)
		}
		return record.Request.Messages[0].Content, reply
	}
	for name, test := range map[string]struct {
		redactions             []redaction.Options
		client, prompt, answer string
	}{
		"values that the client gets back": {[]redaction.Options{restoreEmails}, "Dial " + phone + " or " + email, "I am <EMAIL_ADDRESS_1>", "Dial " + phone + " or <EMAIL_ADDRESS_1>"},
		"and values replaced for good":     {[]redaction.Options{restoreEmails, replacePhones}, "Dial <PHONE_NUMBER> or " + email, "I am <EMAIL_ADDRESS_1>", "Dial <PHONE_NUMBER> or <EMAIL_ADDRESS_1>"},
		"values that are only counted":     {[]redaction.Options{recordPhones}, "Dial " + phone + " or <EMAIL_ADDRESS_1>", "I am " + email, "Dial " + phone + " or <EMAIL_ADDRESS_1>"},
	} {
		for _, fails := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s in a stream that fails %t", name, fails), func(t *testing.T) {
				state := start(t, test.redactions...)
				request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
				defer cancel()
				stream := make(chan *schemas.BifrostStreamChunk, 3)
				stream <- heldReplyChunk("Dial +44 20 ", false)
				stream <- heldReplyChunk("7123 4567 or <EMAIL_ADDRESS_1>", true)
				client, answer := test.client, test.answer
				if fails {
					stream <- &schemas.BifrostStreamChunk{BifrostError: &schemas.BifrostError{StatusCode: new(http.StatusBadGateway), Error: &schemas.ErrorField{Message: "upstream closed the stream"}}}
					answer += "upstream_server_error"
				} else {
					stream <- heldReplyUsage()
				}
				close(stream)
				reader := startTestStream(&Server{}, newTestRequest(t), request, state, stream, cancel, nil)
				defer reader.Close()
				body := readResponseBodyStream(t, reader)
				if got := body[:max(0, strings.LastIndex(body, "\n\ndata: {\"error\""))]; !fails {
					if got := strings.Join(heldReplyContents(t, body), ""); got != client {
						t.Errorf("the client got %q, want %q", got, client)
					}
				} else if !strings.Contains(body, "upstream_server_error") || strings.Contains(got, email) != strings.Contains(client, email) {
					t.Errorf("the client got %q", body)
				}
				if prompt, reply := exported(t); prompt != test.prompt || reply != answer {
					t.Errorf("the export has %q and %q, want %q and %q", prompt, reply, test.prompt, answer)
				}
			})
		}
	}
	t.Run("a refused reply", func(t *testing.T) {
		state := start(t, refusePhones)
		memory, _ := (&requestMemoryAdmission{budget: 128 << 20}).acquire(0)
		defer memory.release()
		_, failure := unaryReplyPayload(state, memory, &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
			ID: "chatcmpl_refused", Object: "chat.completion", Model: "gpt-5.6-sol",
			Choices: []schemas.BifrostResponseChoice{{FinishReason: new("stop"), ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{
				Message: &schemas.ChatMessage{Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentStr: new("Dial " + phone)}},
			}}},
		}})
		if failure == nil {
			t.Fatal("the reply passed")
		}
		captureExportError(state, failure)
		state.Export.Finish("req", "failed", &billing.RequestEvent{RequestID: "req"})
		if prompt, reply := exported(t); prompt != "I am "+email || reply != "redaction_refused" {
			t.Errorf("the export has %q and %q", prompt, reply)
		}
	})
}
