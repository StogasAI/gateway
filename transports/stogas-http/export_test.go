package stogashttp

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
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
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient/webhooktest"
)

// A record counts for its organization while its request runs, and nothing refuses it then, because the request was
// admitted with much more. Once finished it waits with all others in a part of the guest of a fixed size, and counts
// for nobody. So services that are down take nothing from requests, of their own organization either.
func TestExportsTakeNothingFromRequests(t *testing.T) {
	const mebibyte = 1 << 20
	synctest.Test(t, func(t *testing.T) {
		s := &Server{memory: &requestMemoryAdmission{budget: 128 * mebibyte, reclaim: func(int64) bool {
			t.Error("an export ends something else")
			return false
		}}}
		down := webhooktest.Gateway{Connect: func(ctx context.Context, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }}
		s.exports = exporter.New(context.Background(), exporter.Options{
			NewLease: s.memory.newExportLease, Room: s.memory.exportRoom(),
			Receivers: webhookclient.Options{Local: true, Gateway: down}, Trials: down,
		})
		defer s.exports.Close()
		config := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: "http://receiver.example/"}}}
		random := rand.NewChaCha8([32]byte{})
		start := func(organization string, size int) *exporter.Capture {
			text := make([]byte, size/2)
			random.Read(text)
			c := s.exports.Start(config, organization, "id", "", exporter.Trace{})
			c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"` + hex.EncodeToString(text) + `"`)}, true)
			return c
		}
		finish := func(c *exporter.Capture) {
			c.Finish("id", "success", map[string]string{"request_id": "id"})
			synctest.Wait()
		}
		held := func(organization string) int64 {
			s.memory.share.mu.Lock()
			defer s.memory.share.mu.Unlock()
			if o := s.memory.share.owners[organization]; o != nil {
				return o.held.Load()
			}
			return 0
		}
		request := func(organization string, mebibytes int64) (*requestMemoryLease, error) {
			lease := s.memory.newLeaseFor(organization, requestLifetimeMemory)
			err := lease.charge(mebibytes * mebibyte)
			if err != nil {
				lease.release()
			}
			return lease, err
		}

		running := start("down", 4*mebibyte)
		if got := held("down"); got < 8*mebibyte || got > 9*mebibyte {
			t.Fatalf("a record of 4 MiB counts as %d bytes while its request runs", got)
		}
		// Hundreds of organizations whose services are down fill the eighth that all records share.
		for i := range 400 {
			finish(start(fmt.Sprint("down ", i), 64<<10))
		}
		d := s.memory.diagnostics()
		if waits := d.ExportReservedBytes - held("down"); waits < 15*mebibyte || waits > 16*mebibyte || d.Share.Organizations != 1 {
			t.Fatalf("records that wait cost %d bytes of %d, and %d organizations hold something", waits, d.BudgetBytes, d.Share.Organizations)
		}
		if d := s.exports.Diagnostics(); d.Dropped == 0 || d.PendingDeliveries == 0 || d.Dropped+uint64(d.PendingDeliveries) != 400 {
			t.Fatalf("diagnostics %+v", d)
		}

		// Beyond three quarters of the guest, one of them still gets what any other organization gets.
		busy, err := request("busy", 70)
		if err != nil {
			t.Fatal(err)
		}
		for _, organization := range []string{"down 0", "up"} {
			lease, err := request(organization, 20)
			if err != nil {
				t.Fatalf("%s: %v", organization, err)
			}
			if _, err := request(organization, 4); err == nil {
				t.Fatalf("%s holds more than its part", organization)
			}
			lease.release()
		}

		// A full guest refuses requests, and still no record of a request that runs.
		rest := s.memory.newLease(scratchMemory)
		if !rest.grow(int(s.memory.budgetBytes() - s.memory.reserved.Load())) {
			t.Fatal("no room for the rest")
		}
		late := start("late", mebibyte)
		if got := held("late"); got < 2*mebibyte {
			t.Fatalf("a record of a full guest counts as %d bytes", got)
		}
		finish(late)
		finish(running)
		if held("late") != 0 || held("down") != 0 {
			t.Fatal("finished records count for their organizations")
		}
		busy.release()
		rest.release()
		time.Sleep(3 * time.Minute)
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
	memory := &requestMemoryAdmission{budget: 128 << 20}
	engine := exporter.New(context.Background(), exporter.Options{
		Receivers: webhookclient.Options{Local: true, Gateway: webhooktest.Gateway{}}, Trials: webhooktest.Gateway{},
		NewLease: memory.newExportLease, Room: memory.exportRoom(),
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
		var record struct {
			Request  struct{ Messages []message }
			Response struct {
				Choices []struct{ Message message }
				Error   struct{ Code, Type string }
			}
		}
		select {
		case body := <-receiver:
			if err := json.Unmarshal(body, &record); err != nil {
				t.Fatal(err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no record arrived: %+v", engine.Diagnostics())
		}
		for _, choice := range record.Response.Choices {
			reply += choice.Message.Content
		}
		return record.Request.Messages[0].Content, reply + cmp.Or(record.Response.Error.Code, record.Response.Error.Type)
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
		_, _, failure := unaryReplyPayload(state, memory, &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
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
		if prompt, reply := exported(t); prompt != "I am "+email || reply != "redaction_blocked" {
			t.Errorf("the export has %q and %q", prompt, reply)
		}
	})
}
