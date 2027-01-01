package exporter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient/webhooktest"
)

// Two organizations can name the same receiver, down to the role that signs for it. Each request then
// holds the records of one of them, under the credentials that AWS gives that one for the role. Otherwise
// an organization could write into the storage of another, or have its records refused.
func TestOrganizationsShareNoRequest(t *testing.T) {
	type request struct {
		key string
		ids []string
	}
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var got []request
		server, options := memoryReceiver(func(_ http.ResponseWriter, r *http.Request) {
			_, credential, _ := strings.Cut(r.Header.Get("Authorization"), "Credential=")
			key, _, _ := strings.Cut(credential, "/")
			body, _ := io.ReadAll(r.Body)
			sent := request{key: key}
			for line := range bytes.Lines(body) {
				var record struct {
					ID string `json:"request_id"`
				}
				if json.Unmarshal(line, &record) != nil {
					t.Error("a line is no record")
				}
				sent.ids = append(sent.ids, record.ID)
			}
			mu.Lock()
			defer mu.Unlock()
			got = append(got, sent)
		})
		options.RoleCredentials = func(_ context.Context, organization, _, _ string) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "KEY-OF-" + organization, SecretAccessKey: "secret", SessionToken: "token"}, nil
		}
		e := New(context.Background(), options)
		config := &exportconfig.Config{Destinations: []exportconfig.Destination{{
			URL: "http://receiver.example/records", Format: exportconfig.FormatNDJSON,
			SigV4: &exportconfig.SigV4{Region: "eu-central-1", Service: "execute-api", RoleARN: "arn:aws:iam::123456789012:role/export"},
		}}}
		for i := range 6 {
			organization := []string{"first", "second", "third"}[i%3]
			id := fmt.Sprint(organization, "-", i)
			e.Start(config, organization, id, "", Trace{}).Finish(id, "success", testRecord(id))
			synctest.Wait()
		}
		time.Sleep(time.Second)
		e.Close()
		server.Close()
		slices.SortFunc(got, func(a, b request) int { return strings.Compare(a.key, b.key) })
		if fmt.Sprint(got) != "[{KEY-OF-first [first-0 first-3]} {KEY-OF-second [second-1 second-4]} {KEY-OF-third [third-2 third-5]}]" {
			t.Fatalf("requests %v", got)
		}
		if d := e.Diagnostics(); d.Delivered != 6 || d.ReservedBytes != 0 {
			t.Fatalf("diagnostics %+v", d)
		}
	})
}

// A receiver that answers nothing holds up the records of the organization that sends it the most, and
// those of no other.
func TestABusyOrganizationHoldsUpNoOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, options := memoryReceiver(func(_ http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if bytes.Contains(body, []byte("busy")) {
				<-r.Context().Done()
			}
		})
		e := New(context.Background(), options)
		config := testConfig("http://receiver.example/")
		for i := range 2 * destinationAttempts {
			id := fmt.Sprint("busy-", i)
			e.Start(config, "busy", id, "", Trace{}).Finish(id, "success", testRecord(id))
		}
		synctest.Wait()
		started := time.Now()
		e.Start(config, "other", "id", "", Trace{}).Finish("id", "success", testRecord("id"))
		synctest.Wait()
		if d := e.Diagnostics(); d.Delivered != 1 || time.Since(started) != 0 {
			t.Fatalf("the record of the other organization waits: %+v", d)
		}
		e.cancel()
		e.Close()
		server.Close()
	})
}

// Memory comes back from the oldest records of the organization that asks for it, or else of the one
// whose records hold the most at that moment.
func TestReclaimTakesFromTheLargestOrganization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, options := memoryReceiver(func(_ http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
		})
		e := New(context.Background(), options)
		finish := func(organization string, size int) {
			c := e.Start(testConfig("http://receiver.example/"), organization, "id", "", Trace{})
			c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"` + strings.Repeat("x", size) + `"`)}, true)
			c.Finish("id", "success", testRecord("id"))
			synctest.Wait()
		}
		finish("small", 1<<10)
		for range 3 {
			finish("large", 1<<20)
		}
		finish("medium", 2<<20)
		counts := func() string {
			return fmt.Sprint(waiting(e, "small"), waiting(e, "medium"), waiting(e, "large"))
		}
		for _, step := range []struct {
			organization string
			needed       int64
			left         string
		}{
			{"", 1, "1 1 2"},         // the largest one's oldest
			{"", 1, "1 1 1"},         // still the largest, by the bytes beside each record's
			{"", 1, "1 0 1"},         // another one is the largest now
			{"small", 1, "0 0 1"},    // the one that asks, however little it has
			{"small", 1, "0 0 1"},    // it has none left
			{"", 100 << 20, "0 0 0"}, // all there is
			{"", 1, "0 0 0"},         // and nothing after that
			{"unknown", 1, "0 0 0"},
		} {
			before := e.Diagnostics().ReservedBytes
			freed := e.Reclaim(step.organization, step.needed)
			if counts() != step.left || freed != before-e.Diagnostics().ReservedBytes {
				t.Fatalf("after %+v there are %s, %d bytes freed of %d", step, counts(), freed, before)
			}
		}
		synctest.Wait()
		if d := e.Diagnostics(); d.Dropped != 5 || d.Failed != 0 || d.PendingDeliveries != 0 {
			t.Fatalf("diagnostics %+v", d)
		}
		e.Close()
		server.Close()
	})
}

// roomFor refuses what the gateway has no room for.
type roomFor struct {
	webhooktest.Gateway
	send, work func() error
}

func (g roomFor) Send(ctx context.Context, organization string, bytes int64, refusable bool) error {
	if err := g.send(); err != nil {
		return err
	}
	return g.Gateway.Send(ctx, organization, bytes, refusable)
}

func (g roomFor) Work(ctx context.Context, organization string, bytes int, do func(webhookclient.Place) error) error {
	if err := g.work(); err != nil {
		return err
	}
	return g.Gateway.Work(ctx, organization, bytes, do)
}

// A gateway without room keeps the record and tries again. What it cannot send in the record's time
// counts as dropped, and not as a failure of the receiver.
func TestRecordsWaitForRoomInTheGateway(t *testing.T) {
	none := func() error { return fmt.Errorf("%w: busy", webhookclient.ErrCapacity) }
	some := func() error { return nil }
	for name, tc := range map[string]struct {
		send, work func(since time.Time) error
		want       Diagnostics
	}{
		"no room for a while": {
			send: func(since time.Time) error {
				if time.Since(since) < 20*time.Second {
					return none()
				}
				return nil
			},
			work: func(time.Time) error { return some() },
			want: Diagnostics{Delivered: 1, Retried: 3},
		},
		"never room to send": {
			send: func(time.Time) error { return none() }, work: func(time.Time) error { return some() },
			want: Diagnostics{Dropped: 1},
		},
		"no room for the record": {
			send: func(time.Time) error { return some() }, work: func(time.Time) error { return none() },
			want: Diagnostics{Dropped: 1},
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server, options := memoryReceiver(func(_ http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) })
				started := time.Now()
				options.Receivers.Gateway = roomFor{
					Gateway: options.Receivers.Gateway.(webhooktest.Gateway),
					send:    func() error { return tc.send(started) }, work: func() error { return tc.work(started) },
				}
				e := New(context.Background(), options)
				e.Start(testConfig("http://receiver.example/"), "organization", "id", "", Trace{}).Finish("id", "success", testRecord("id"))
				time.Sleep(2 * deliveryWindow)
				e.Close()
				server.Close()
				got := e.Diagnostics()
				if tc.want.Retried == 0 {
					got.Retried = 0 // as many as fit the window
				}
				if tc.want.Delivered == 1 && (got.Retried < 2 || got.Retried > 5) {
					t.Fatalf("%d tries again within 20 seconds", got.Retried)
				} else if tc.want.Delivered == 1 {
					got.Retried = tc.want.Retried
				}
				if got != tc.want {
					t.Fatalf("diagnostics %+v, want %+v", got, tc.want)
				}
			})
		})
	}
}
