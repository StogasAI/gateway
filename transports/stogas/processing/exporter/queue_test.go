package exporter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient/webhooktest"
)

// An organization alone gets a fifth of the room, and each one after it a fifth of what the others leave. So
// there is always something for the next one, however many have their part. Those whose receivers are not up share
// half of it, and the other half stays for the others.
func TestTheRoomIsShared(t *testing.T) {
	const piece, limit = 64, 1 << 22
	r := newRoom(limit)
	fill := func(organization string, trial bool) (bytes int) {
		for r.fits(organization, piece, trial) {
			r.taken += piece
			r.held[organization] += piece
			if trial {
				r.trials += piece
			}
			bytes += piece
		}
		return bytes
	}
	empty := func(organization string) {
		r.taken -= r.held[organization]
		delete(r.held, organization)
	}
	near := func(name string, got int, want float64) {
		t.Helper()
		if float64(got) < want-piece || float64(got) > want+piece {
			t.Fatalf("%s got %d bytes, want %.0f", name, got, want)
		}
	}
	left := float64(limit)
	for i := range 20 {
		part := fill(fmt.Sprint(i), false)
		near(fmt.Sprint("organization ", i), part, left/5)
		left -= float64(part)
	}
	// What one of them leaves goes to all of them.
	empty("0")
	if got := fill("19", false); got == 0 || r.taken > limit {
		t.Fatalf("the last one got %d bytes more of %d", got, limit-r.taken)
	}
	// However full the room is, one whose receiver is new gets its part of the rest.
	near("one whose receiver is new", fill("new", true), float64(limit-r.taken+r.held["new"])/5)

	r = newRoom(limit)
	for i := range 1000 {
		fill(fmt.Sprint("fails ", i), true)
		if i == 0 {
			near("one that is alone and whose receiver fails", r.taken, limit/2/5)
		}
	}
	if r.taken < limit/2*95/100 || r.taken > limit/2 {
		t.Fatalf("a thousand whose receivers fail take %d bytes of %d", r.taken, limit)
	}
	near("one whose receiver answers beside them", fill("answers", false), float64(limit-r.taken+r.held["answers"])/5)
	if got := fill("one more", true); got != 0 {
		t.Fatalf("one more whose receiver fails got %d bytes", got)
	}
}

// export finishes a record of an organization whose request holds a text of a size.
func export(e *Engine, config *exportconfig.Config, organization, id string, size int) {
	c := e.Start(config, organization, id, "", Trace{Model: "gpt-5.6-sol"})
	c.Input(map[string]json.RawMessage{"messages": json.RawMessage(`[{"role":"user","content":"` + noise(size) + `"}]`)}, false)
	event := traceEvent()
	event.RequestID = id
	c.Finish(id, "success", event)
}

// noise is a text that does not compress.
func noise(size int) string {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	text := make([]byte, size)
	for i := range text {
		text[i] = letters[rand.IntN(len(letters))]
	}
	return string(text)
}

// Nothing takes a record away that waits. One without room is dropped, and once some have left there is room again.
func TestARecordWithoutRoomIsDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var open atomic.Bool
		var mu sync.Mutex
		got := map[string][]string{}
		server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			if !open.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			got[r.URL.Path] = append(got[r.URL.Path], r.Header.Get("Idempotency-Key"))
		})
		options.Room = 10 << 20
		options, held := options.counted()
		reported := reportsOf(&options)
		e := New(context.Background(), options)
		defer server.Close()
		defer e.Close()
		config := &exportconfig.Config{Destinations: []exportconfig.Destination{
			{URL: "http://receiver.example/a"}, {URL: "http://receiver.example/b", Format: exportconfig.FormatNDJSON}, {URL: "http://receiver.example/c", Format: exportconfig.FormatOTLPGenAI01},
		}}
		// Each takes a little more than 100 KB, half of it as JSON and half as a trace, so nine fit a fifth of the half
		// for receivers that fail.
		for i := range 12 {
			export(e, config, "first", fmt.Sprint("first-", i), 50<<10)
			synctest.Wait()
		}
		if d := e.Diagnostics(); d.Dropped != 9 || d.PendingDeliveries != 27 || d.WaitingBytes < 1000<<10 || d.WaitingBytes > 1100<<10 {
			t.Fatalf("after twelve records: %+v", d)
		}
		// Another organization still finds room, and takes none of the first one's.
		export(e, config, "second", "second-0", 50<<10)
		synctest.Wait()
		if d := e.Diagnostics(); d.Dropped != 9 || d.PendingDeliveries != 30 {
			t.Fatalf("after another organization's: %+v", d)
		}
		open.Store(true)
		time.Sleep(retryDelay * 3 / 2)
		if d := e.Diagnostics(); d.Delivered != 30 || d.WaitingBytes != 0 || d.ReservedBytes != 0 || len(held.held) != 0 {
			t.Fatalf("once the receiver is back: %+v, %v", d, held.held)
		}
		export(e, config, "first", "first-again", 50<<10)
		time.Sleep(time.Second)
		e.Close()
		if d := e.Diagnostics(); d.Delivered != 33 || d.Dropped != 9 {
			t.Errorf("at the end: %+v", d)
		}
		slices.Sort(got["/a"])
		if want := []string{"first-0", "first-1", "first-2", "first-3", "first-4", "first-5", "first-6", "first-7", "first-8", "first-again", "second-0"}; !slices.Equal(got["/a"], want) {
			t.Errorf("got %v", got["/a"])
		}
		if failed := reported.failures(); !slices.Equal(failed, []Failure{{Organization: "first", Reason: "gateway_capacity", Records: 9}}) {
			t.Errorf("reported %+v", failed)
		}
	})
}

// An organization's receiver that is down costs its other receivers no record, however much waits for it.
func TestAReceiverThatIsDownCostsTheOthersNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const records = 40
		var open atomic.Bool
		var mu sync.Mutex
		got := map[string]bool{} // by the receiver that is up
		server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			if r.URL.Path == "/down" {
				if !open.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
				}
				return
			}
			mu.Lock()
			defer mu.Unlock()
			got[r.Header.Get("Idempotency-Key")] = true
		})
		options.Room = 10 << 20
		e := New(context.Background(), options)
		defer server.Close()
		defer e.Close()
		config := &exportconfig.Config{Destinations: []exportconfig.Destination{
			{URL: "http://receiver.example/down", Format: exportconfig.FormatOTLPGenAI01}, {URL: "http://receiver.example/up"},
		}}
		var waiting int64
		for i := range records {
			export(e, config, "organization", fmt.Sprint(i), 50<<10)
			synctest.Wait()
			d := e.Diagnostics()
			if d.Delivered != uint64(i+1) || d.Dropped != uint64(int64(i+1)-d.PendingDeliveries) || e.room.trials != int(d.WaitingBytes) {
				t.Fatalf("after %d records: %+v, %d for trials", i+1, d, e.room.trials)
			}
			waiting = d.PendingDeliveries
		}
		if waiting == 0 || waiting > records/2 {
			t.Fatalf("%d records wait for the receiver that is down", waiting)
		}
		open.Store(true)
		time.Sleep(retryDelay * 3 / 2)
		if d := e.Diagnostics(); d.Delivered != uint64(records+waiting) || d.PendingDeliveries != 0 || d.WaitingBytes != 0 || e.room.trials != 0 {
			t.Fatalf("once it is back: %+v, %d for trials", d, e.room.trials)
		}
		if len(got) != records {
			t.Fatalf("the receiver that is up got %d of %d records", len(got), records)
		}
	})
}

// What a request's export holds while it runs counts for its organization, and neither that nor a full room
// refuses it. Once it waits for its receivers it counts for nobody, so a receiver that is down takes nothing from
// the organization's next requests.
func TestWhatWaitsCountsForNobody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		options, held := testOptions().counted()
		options.through(webhooktest.Gateway{Connect: silent})
		options.Room = 1 << 10
		e := New(context.Background(), options)
		c := e.Start(testConfig("http://receiver.example/"), "organization", "id", "", Trace{})
		c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"` + noise(1<<20) + `"`)}, true)
		if got := held.held["organization"]; got < 1<<20 || held.held[""] != 0 {
			t.Fatalf("a request that runs holds %v", held.held)
		}
		c.Discard()
		e.Close()

		options.Room = 1 << 30
		e = New(context.Background(), options)
		export(e, testConfig("http://receiver.example/"), "organization", "id", 1<<20)
		synctest.Wait()
		if d := e.Diagnostics(); held.held["organization"] != 0 || held.held[""] < 700<<10 || int64(held.held[""]) != d.WaitingBytes || d.WaitingBytes != d.ReservedBytes {
			t.Fatalf("a record that waits holds %v: %+v", held.held, d)
		}
		e.Close()
		if len(held.held) != 0 {
			t.Fatalf("the end leaves %v", held.held)
		}
	})
}

// silent reaches an address that does not answer.
func silent(ctx context.Context, _ string) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// live is what the program holds in memory now, without what the next garbage collection frees.
func live() int64 {
	runtime.GC()
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return int64(stats.HeapAlloc + stats.StackInuse)
}

// The room counts at least what a record takes while it waits, for any number of destinations, and what an attempt
// takes on top of it.
func TestWaitingRecordsCostWhatTheyTake(t *testing.T) {
	for name, tc := range map[string]struct {
		destinations, records int
		format                string
		size                  int
	}{
		"small records":                 {1, 20_000, "", 100},
		"small records as lines":        {1, 20_000, exportconfig.FormatNDJSON, 100},
		"small records as traces":       {1, 10_000, exportconfig.FormatOTLPGenAI141, 100},
		"small ones for eight":          {8, 3_000, "", 100},
		"small lines for eight":         {8, 3_000, exportconfig.FormatNDJSON, 100},
		"records of a few blocks":       {1, 300, "", 200 << 10},
		"records of a little more than": {1, 2_000, "", blockBytes},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				options := testOptions()
				options.through(webhooktest.Gateway{Connect: silent})
				e := New(context.Background(), options)
				config := &exportconfig.Config{}
				for i := range tc.destinations {
					config.Destinations = append(config.Destinations, exportconfig.Destination{URL: fmt.Sprint("http://receiver.example/", i), Format: tc.format})
				}
				fill := func(records int) (took, counted int64) {
					before, had := live(), e.Diagnostics().WaitingBytes
					for i := range records {
						c := e.Start(config, "organization", "id", "", Trace{})
						c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"` + noise(tc.size) + `"`)}, true)
						event := traceEvent()
						event.RequestID = fmt.Sprint(i)
						c.Finish(event.RequestID, "success", event)
						// The work on a record is over before the next one comes, so that only what waits is measured.
						if i%100 == 99 {
							synctest.Wait()
						}
					}
					synctest.Wait()
					return live() - before, e.Diagnostics().WaitingBytes - had
				}
				// The first ones start as many attempts as there may be.
				took, counted := fill(destinationAttempts + 8)
				if took > counted {
					t.Errorf("attempts take %d bytes, and count as %d", took, counted)
				}
				t.Logf("each of %d attempts takes %d bytes, and counts as %d", tc.destinations*destinationAttempts, took/int64(tc.destinations*destinationAttempts), counted/int64(tc.destinations*destinationAttempts))
				took, counted = fill(tc.records)
				if took > counted || counted > 4*took {
					t.Errorf("a record takes %d bytes, and counts as %d", took/int64(tc.records), counted/int64(tc.records))
				}
				t.Logf("a record takes %d bytes, and counts as %d", took/int64(tc.records), counted/int64(tc.records))
				e.cancel()
				e.Close()
				runtime.KeepAlive(e)
			})
		})
	}
}

// What a receiver reads is what the record was before it waited, whatever its parts and however the connection
// takes it, whole and as a gzip member.
func TestTextsComeOutAsTheyWentIn(t *testing.T) {
	sizes := []int{0, 1, 2, 100, blockBytes - 1, blockBytes, blockBytes + 1, 2*blockBytes - 1, 2 * blockBytes, 3*blockBytes + 7}
	going := func() error { return nil }
	for range 300 {
		var entries []entry
		var want []byte
		for range 1 + rand.IntN(4) {
			var parts [][]byte
			en := entry{record: &record{}, form: form(rand.IntN(int(forms)))}
			if rand.IntN(2) == 0 {
				en.before = []byte(noise(rand.IntN(300)))
			}
			want = append(want, en.before...)
			for range rand.IntN(5) {
				size := sizes[rand.IntN(len(sizes))]
				part := []byte(strings.Repeat("a", size))
				if rand.IntN(2) == 0 {
					part = []byte(noise(size))
				}
				parts, want = append(parts, part), append(want, part...)
			}
			if rand.IntN(2) == 0 {
				en.after = lineEnd
			}
			want = append(want, en.after...)
			text, err := pack(parts, going)
			if err != nil || text.size != int64(len(bytes.Join(parts, nil))) || text.held() < len(bytes.Join(text.blocks, nil)) {
				t.Fatalf("packed %d bytes as %d: %v", len(bytes.Join(parts, nil)), text.size, err)
			}
			en.record.texts[en.form] = text
			entries = append(entries, en)
		}
		for name, reader := range map[string]func(io.Reader) io.Reader{"half": iotest.HalfReader, "late end": iotest.DataErrReader, "as it is": func(r io.Reader) io.Reader { return r }} {
			if got, err := io.ReadAll(reader(&outgoing{entries: entries})); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("read %s, %d bytes of %d differ: %v", name, len(got), len(want), err)
			}
		}
		member, err := compress(&outgoing{entries: entries}, 0, going)
		if err != nil || !bytes.Equal(gunzip(t, member), want) {
			t.Fatalf("a member of %d bytes differs: %v", len(want), err)
		}
	}
	// A large record lets others go first between its blocks.
	stopped := errors.New("stopped")
	for blocks := range 4 {
		pauses := 0
		if _, err := pack([][]byte{make([]byte, 4*blockBytes)}, func() error {
			if pauses++; pauses > blocks {
				return stopped
			}
			return nil
		}); !errors.Is(err, stopped) || pauses != blocks+1 {
			t.Errorf("a pause that ends the work after %d blocks: %v", pauses-1, err)
		}
	}
}

// slowGateway holds up what its functions do, as a gateway whose network or processors are busy.
type slowGateway struct {
	webhookclient.Gateway
	send, work func(ctx context.Context) error
}

func (g slowGateway) Send(ctx context.Context, organization string, bytes int64, refusable bool) error {
	if g.send != nil {
		if err := g.send(ctx); err != nil {
			return err
		}
	}
	return g.Gateway.Send(ctx, organization, bytes, refusable)
}

func (g slowGateway) Work(ctx context.Context, organization string, bytes int, do func(webhookclient.Place) error) error {
	if g.work != nil {
		if err := g.work(ctx); err != nil {
			return err
		}
	}
	return g.Gateway.Work(ctx, organization, bytes, do)
}

// A record has five minutes, whatever takes them: its receiver, or the gateway itself, whose network and processors can
// be busy. What the receiver answered says more about a record that did not arrive than that the gateway was busy.
func TestTheTimeOfARecordEnds(t *testing.T) {
	// A receiver that is down gets its last attempt at least this long after the first, because no wait is longer.
	const back = deliveryWindow - maxRetryDelay*3/2 - time.Second
	// until waits until some time after the start.
	until := func(started time.Time, after time.Duration) func(context.Context) error {
		return func(ctx context.Context) error {
			select {
			case <-time.After(after - time.Since(started)):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	for name, tc := range map[string]struct {
		records    int
		free       time.Duration // the network, from the start until which attempts go out at once
		busy       time.Duration // the network after that, since the start
		working    time.Duration // the processors, since the start
		answers    time.Duration // since the start
		reason     string        // why none was delivered, or empty if all were
		last, most time.Duration // when the last request came at the earliest, and at the latest
	}{
		"no time on the network for a while":               {records: 1, busy: time.Minute, last: time.Minute, most: time.Minute},
		"no processor for a while":                         {records: 1, working: time.Minute, last: time.Minute, most: time.Minute},
		"more records than attempts":                       {records: 3 * destinationAttempts, busy: time.Minute, last: time.Minute, most: time.Minute},
		"no time on the network for long":                  {records: 3 * destinationAttempts, busy: 2 * deliveryWindow, reason: "gateway_capacity"},
		"no processor for long":                            {records: 1, working: 2 * deliveryWindow, reason: "gateway_capacity"},
		"a receiver that comes back":                       {records: 2, answers: back, last: back, most: deliveryWindow},
		"one that is down":                                 {records: 2, answers: time.Hour, reason: "status", last: back, most: deliveryWindow},
		"one that was down before the network had no time": {records: 1, free: time.Second, busy: 2 * deliveryWindow, answers: time.Hour, reason: "status"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var seen attempts
				started := time.Now()
				server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
					io.Copy(io.Discard, r.Body)
					if seen.add(); time.Since(started) < tc.answers {
						w.WriteHeader(http.StatusServiceUnavailable)
					}
				})
				reported := reportsOf(&options)
				var worked atomic.Int32
				options.through(slowGateway{Gateway: options.Receivers.Gateway, send: func(ctx context.Context) error {
					if time.Since(started) < tc.free {
						return nil
					}
					return until(started, tc.busy)(ctx)
				}, work: func(ctx context.Context) error {
					if int(worked.Add(1)) <= tc.records {
						return nil // the work on a record before it waits
					}
					return until(started, tc.working)(ctx)
				}})
				e := New(context.Background(), options)
				for i := range tc.records {
					e.Start(testConfig("http://receiver.example/"), "organization", "id", "", Trace{}).Finish(fmt.Sprint(i), "success", testRecord("id"))
				}
				time.Sleep(deliveryWindow + time.Second)
				if d := e.Diagnostics(); d.PendingDeliveries != 0 || d.ReservedBytes != 0 || d.Delivered+d.Failed+d.Dropped != uint64(tc.records) {
					t.Errorf("after five minutes %+v", d)
				}
				e.Close()
				server.Close()
				records := int64(0)
				for _, failure := range reported.failures() {
					if records += failure.Records; failure.Reason != tc.reason {
						t.Errorf("reported %+v, want %q", failure, tc.reason)
					}
				}
				if want := int64(tc.records); tc.reason != "" && records != want || tc.reason == "" && records != 0 {
					t.Errorf("%d of %d records failed", records, want)
				}
				if times := seen.get(); tc.most == 0 {
					return
				} else if last := times[len(times)-1].Sub(started); last < tc.last || last > tc.most {
					t.Errorf("the last request came after %v", last)
				}
			})
		})
	}
}

// Until a receiver answers, one request at a time tries it, each after a longer wait. So one that is down costs the
// others few connections and little time on the network. Its first answer lets all records go.
func TestAReceiverThatIsDownGetsFewRequests(t *testing.T) {
	for name, tc := range map[string]struct {
		answered bool // before it was down
		first    int  // requests at once, before the gateway knows
	}{"a new one": {false, 1}, "one that has answered before": {true, destinationAttempts}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const down, answer = deliveryWindow / 2, time.Second
				type request struct{ began, ended time.Duration }
				var mu sync.Mutex
				var requests []request
				var started time.Time
				server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
					io.Copy(io.Discard, r.Body)
					if r.Header.Get("Idempotency-Key") == "before" {
						return
					}
					began := time.Since(started)
					time.Sleep(answer)
					if began < down {
						w.WriteHeader(http.StatusServiceUnavailable)
					}
					mu.Lock()
					defer mu.Unlock()
					requests = append(requests, request{began, time.Since(started)})
				})
				e := New(context.Background(), options)
				records := uint64(3 * destinationAttempts)
				if tc.answered {
					export(e, testConfig("http://receiver.example/"), "organization", "before", 10)
					time.Sleep(time.Hour)
				}
				started = time.Now()
				for i := range records {
					export(e, testConfig("http://receiver.example/"), "organization", fmt.Sprint(i), 10)
				}
				if tc.answered {
					records++
				}
				time.Sleep(2 * deliveryWindow)
				e.Close()
				server.Close()
				if d := e.Diagnostics(); d.Delivered != records || d.Failed != 0 {
					t.Errorf("diagnostics %+v", d)
				}
				for i, r := range requests[:tc.first] {
					if r.began != 0 {
						t.Fatalf("request %d of the first ones began after %v", i, r.began)
					}
				}
				tries, back := 0, time.Duration(0)
				for i, r := range requests[tc.first:] {
					if r.began >= down && back == 0 {
						back = r.ended
					}
					if back > 0 && r.began >= back {
						break
					}
					tries++
					wait, want := r.began-requests[tc.first+i-1].ended, float64(retryDelay)*math.Pow(1.5, float64(i-1))
					want = min(want, float64(maxRetryDelay))
					if i == 0 {
						want = 0
					}
					if float64(wait) < want/2 || float64(wait) > want*3/2 {
						t.Errorf("try %d came %v after the one before, want about %v", i, wait, time.Duration(want))
					}
				}
				if tries < 5 || tries > 12 {
					t.Errorf("%d tries in %v", tries, down)
				}
				at := 0
				for _, r := range requests {
					if r.began == back {
						at++
					}
				}
				if last := requests[len(requests)-1].ended; at != destinationAttempts || last > back+maxRetryDelay*3/2+answer {
					t.Errorf("once it is back after %v, %d requests go at once, and the last one ends after %v", back, at, last)
				}
			})
		})
	}
}

// A receiver that never answers gets one request at a time for as long as records come, because the end of a record's
// time is no answer.
func TestSilenceIsNoAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var calls [][2]time.Time // when each began and ended
		server, options := memoryReceiver(func(_ http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			began := time.Now()
			<-r.Context().Done()
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, [2]time.Time{began, time.Now()})
		})
		e := New(context.Background(), options)
		const records = 1000
		for i := range records {
			export(e, testConfig("http://receiver.example/"), "organization", fmt.Sprint(i), 10)
			time.Sleep(time.Second)
		}
		time.Sleep(deliveryWindow + time.Second)
		if d := e.Diagnostics(); d.Failed != records || d.PendingDeliveries != 0 {
			t.Errorf("diagnostics %+v", d)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(calls) == 0 || len(calls) > records/20 {
			t.Errorf("%d requests", len(calls))
		}
		slices.SortFunc(calls, func(a, b [2]time.Time) int { return a[0].Compare(b[0]) })
		for i := 1; i < len(calls); i++ {
			if early := calls[i-1][1].Sub(calls[i][0]); early > 0 {
				t.Errorf("request %d began %v before the one before it had ended", i, early)
			}
		}
		e.Close()
		server.Close()
		time.Sleep(time.Second)
	})
}

// Receivers that have answered get their records through a part of the network that the others do not hold up, also when
// nothing waited for them in between.
func TestReceiversThatAnswerHaveTheirOwnWay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var status atomic.Int32
		server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.WriteHeader(int(status.Load()))
		})
		answer, others := &network{Gateway: options.Trials}, &network{Gateway: options.Trials}
		options.Receivers.Gateway, options.Trials = answer, others
		e := New(context.Background(), options)
		step := func(name string, answers int32, up bool) {
			t.Helper()
			status.Store(answers)
			was, tried := answer.bytes.Load(), others.bytes.Load()
			export(e, testConfig("http://receiver.example/"), "organization", name, 10)
			synctest.Wait()
			if got := answer.bytes.Load() > was; got != up || others.bytes.Load() > tried == up {
				t.Errorf("%s: goes with those that answer: %v, want %v", name, got, up)
			}
			time.Sleep(time.Hour)
		}
		step("a new one", 200, false)
		step("one that answered", 200, true)
		step("one that answers no more", 503, true)
		step("one that did not answer", 401, false)
		step("one that refuses", 401, true)
		step("another refusal", 200, true)
		e.Close()
		server.Close()
	})
}

// A failure beside successes says nothing about the receiver. So a record that it never takes waits alone, longer
// each time, and the others go out as they come.
func TestARecordThatFailsHoldsUpNoOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const answer = 100 * time.Millisecond
		var mu sync.Mutex
		tries, arrived := 0, map[string]time.Time{}
		server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			time.Sleep(answer)
			mu.Lock()
			defer mu.Unlock()
			if id := r.Header.Get("Idempotency-Key"); id != "never" {
				arrived[id] = time.Now()
				return
			}
			tries++
			w.WriteHeader(http.StatusServiceUnavailable)
		})
		e := New(context.Background(), options)
		export(e, testConfig("http://receiver.example/"), "organization", "never", 10)
		const every = 500 * time.Millisecond
		finished := map[string]time.Time{}
		for i := range int(deliveryWindow / every) {
			id := fmt.Sprint(i)
			finished[id] = time.Now()
			export(e, testConfig("http://receiver.example/"), "organization", id, 10)
			time.Sleep(every)
		}
		time.Sleep(time.Minute)
		e.Close()
		server.Close()
		for id, at := range finished {
			if took := arrived[id].Sub(at); arrived[id].IsZero() || took > 2*answer {
				t.Errorf("record %s took %v", id, took)
			}
		}
		if d := e.Diagnostics(); d.Delivered != uint64(len(finished)) || d.Failed != 1 || tries < 8 || tries > 25 {
			t.Errorf("%d tries: %+v", tries, d)
		}
	})
}

// A receiver that takes only so much at once gets everything, though it refuses most of what comes at first.
func TestAReceiverWithALimitGetsEverything(t *testing.T) {
	for name, after := range map[string]string{"without a wait": "", "that asks for one": "3"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var running atomic.Int32
				server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
					io.Copy(io.Discard, r.Body)
					defer running.Add(-1)
					if running.Add(1) > 5 {
						w.Header().Set("Retry-After", after)
						w.WriteHeader(http.StatusTooManyRequests)
						return
					}
					time.Sleep(100 * time.Millisecond)
				})
				e := New(context.Background(), options)
				const records = 1000
				for i := range records {
					export(e, testConfig("http://receiver.example/"), "organization", fmt.Sprint(i), 10)
				}
				time.Sleep(2 * deliveryWindow)
				e.Close()
				server.Close()
				if d := e.Diagnostics(); d.Delivered != records || d.Failed != 0 {
					t.Errorf("diagnostics %+v", d)
				}
			})
		})
	}
}

// Attempts take room too. An organization gets as many at once as fit its part, and one in any case.
func TestAttemptsFitTheRoom(t *testing.T) {
	for _, tc := range []struct{ room, low, high int }{{1 << 30, 99, 99}, {8 << 20, 50, 80}, {4 << 20, 25, 40}, {1 << 20, 5, 12}, {64 << 10, 1, 1}} {
		t.Run(fmt.Sprint(tc.room), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var mu sync.Mutex
				var running, most int
				server, options := memoryReceiver(func(_ http.ResponseWriter, r *http.Request) {
					io.Copy(io.Discard, r.Body)
					mu.Lock()
					running++
					most = max(most, running)
					mu.Unlock()
					time.Sleep(time.Second)
					mu.Lock()
					running--
					mu.Unlock()
				})
				options.Room = tc.room
				e := New(context.Background(), options)
				for i := range 100 {
					export(e, testConfig("http://receiver.example/"), "organization", fmt.Sprint(i), 10)
				}
				synctest.Wait()
				accepted := 100 - e.Diagnostics().Dropped
				time.Sleep(3 * time.Minute)
				mu.Lock()
				if most < tc.low || most > tc.high {
					t.Errorf("%d requests at once", most)
				}
				mu.Unlock()
				if d := e.Diagnostics(); d.Delivered != accepted || accepted == 0 || d.PendingDeliveries != 0 || d.WaitingBytes != 0 {
					t.Errorf("%d accepted: %+v", accepted, d)
				}
				e.Close()
				server.Close()
			})
		})
	}
}

// A refusal that stays tells that the receiver answers. So a wrong credential makes its records fail as soon as the
// first one has, and none of them comes again.
func TestALastingRefusalHoldsUpNoRecord(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			time.Sleep(time.Second)
			w.WriteHeader(http.StatusUnauthorized)
		})
		e := New(context.Background(), options)
		const records = 4 * destinationAttempts
		for i := range records {
			e.Start(testConfig("http://receiver.example/"), "organization", "id", "", Trace{}).Finish(fmt.Sprint(i), "success", testRecord("id"))
		}
		time.Sleep(5*time.Second + time.Millisecond)
		if d := e.Diagnostics(); d.Failed != records || d.PendingDeliveries != 0 || d.Retried != 0 {
			t.Errorf("diagnostics %+v", d)
		}
		e.Close()
		server.Close()
	})
}

// A receiver knows a batch that it already has by the Idempotency-Key. So each attempt sends the same records
// under the same key, and those that came since go in a request of their own.
func TestABatchKeepsItsRecords(t *testing.T) {
	for _, compression := range []string{exportconfig.CompressionNone, exportconfig.CompressionGzip} {
		t.Run(compression, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				type request struct {
					key  string
					body []byte
				}
				var mu sync.Mutex
				var got []request
				server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(r.Body)
					if compression == exportconfig.CompressionGzip {
						body = gunzip(t, body)
					}
					mu.Lock()
					defer mu.Unlock()
					if got = append(got, request{r.Header.Get("Idempotency-Key"), body}); len(got) < 3 {
						w.WriteHeader(http.StatusServiceUnavailable)
					}
				})
				e := New(context.Background(), options)
				config := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: "http://receiver.example/", Format: exportconfig.FormatNDJSON, Compression: compression}}}
				finish := func(ids ...string) {
					for _, id := range ids {
						e.Start(config, "organization", id, "", Trace{}).Finish(id, "success", testRecord(id))
						synctest.Wait()
					}
				}
				finish("a", "b", "c")
				time.Sleep(time.Second)
				finish("d", "e")
				time.Sleep(2 * deliveryWindow)
				e.Close()
				server.Close()
				keys := map[string][]byte{}
				for i, r := range got {
					if first, again := keys[r.key]; again && !bytes.Equal(first, r.body) {
						t.Errorf("request %d repeats %s with %s instead of %s", i, r.key, r.body, first)
					}
					keys[r.key] = r.body
				}
				if len(keys) != 2 || len(lines(t, keys["a"])) != 3 || len(lines(t, keys["d"])) != 2 || len(got) < 4 {
					t.Errorf("%d requests: %v", len(got), slices.Sorted(maps.Keys(keys)))
				}
				if d := e.Diagnostics(); d.Delivered != 5 || d.Failed != 0 {
					t.Errorf("diagnostics %+v", d)
				}
			})
		})
	}
}

// A gateway that stops sends everything that waits once more, at once, and ends five seconds later at the latest.
func TestClosingSendsWhatWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var closing atomic.Bool
		server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			switch {
			case strings.HasPrefix(r.URL.Path, "/hangs"):
				<-r.Context().Done()
			case !closing.Load() && strings.HasPrefix(r.URL.Path, "/fails"):
				w.WriteHeader(http.StatusServiceUnavailable)
			case strings.HasPrefix(r.URL.Path, "/slow"):
				time.Sleep(time.Second)
			}
		})
		reported := reportsOf(&options)
		options, held := options.counted()
		e := New(context.Background(), options)
		finish := func(path, format string, records int) {
			for i := range records {
				config := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: "http://receiver.example" + path, Format: format}}}
				e.Start(config, "organization", "id", "", Trace{}).Finish(fmt.Sprint(path, i), "success", testRecord("id"))
			}
			synctest.Wait()
		}
		finish("/fails", "", 2*destinationAttempts) // all but one wait for another attempt, or for their first one
		finish("/hangs", "", 10)
		finish("/slow", "", 3*destinationAttempts)           // two thirds wait behind the others
		finish("/lines", exportconfig.FormatNDJSON, 5)       // waits for more records
		finish("/fails/lines", exportconfig.FormatNDJSON, 5) // waits for more records, and has not failed yet
		closing.Store(true)
		started := time.Now()
		e.Close()
		server.Close()
		if took := time.Since(started); took != shutdownDrain {
			t.Errorf("closing took %v", took)
		}
		const delivered = 5*destinationAttempts + 10
		if d := e.Diagnostics(); d.Delivered != delivered || d.Failed != 10 || d.PendingDeliveries != 0 || d.ReservedBytes != 0 || len(held.held) != 0 {
			t.Errorf("diagnostics %+v, %v", d, held.held)
		}
		if got := reported.failures(); !slices.Equal(got, []Failure{{Organization: "organization", Reason: "gateway_stopped", Records: 10}}) {
			t.Errorf("reported %+v", got)
		}
		if export(e, testConfig("http://receiver.example/late"), "organization", "late", 10); e.Diagnostics().Failed != 11 {
			t.Error("a record after the end counts nowhere")
		}
	})
}

// network counts the time that the network gives a receiver's requests, in bytes.
type network struct {
	webhookclient.Gateway
	bytes atomic.Int64
}

func (g *network) Send(ctx context.Context, organization string, bytes int64, refusable bool) error {
	g.bytes.Add(bytes)
	return g.Gateway.Send(ctx, organization, bytes, refusable)
}

func (g *network) Unsent(_ string, bytes int64) {
	if bytes > 0 {
		g.bytes.Add(-bytes)
	}
}

// Deliveries take the network's time for what leaves, and give back the rest: all of it when no connection begins,
// what a receiver leaves unread, and what gzip makes smaller than the packed text.
func TestDeliveriesPayForWhatLeaves(t *testing.T) {
	const size = 1 << 20
	for name, tc := range map[string]struct {
		format, compression string
		handler             func(w http.ResponseWriter, r *http.Request) (read int64)
		connect             func(context.Context, string) (net.Conn, error)
		// unread is how much more than the receiver read may have left.
		unread int64
	}{
		"a record":            {handler: func(_ http.ResponseWriter, r *http.Request) int64 { n, _ := io.Copy(io.Discard, r.Body); return n }},
		"a compressed record": {compression: exportconfig.CompressionGzip, handler: func(_ http.ResponseWriter, r *http.Request) int64 { n, _ := io.Copy(io.Discard, r.Body); return n }},
		"a trace":             {format: exportconfig.FormatOTLPGenAI141, handler: func(_ http.ResponseWriter, r *http.Request) int64 { n, _ := io.Copy(io.Discard, r.Body); return n }},
		"a receiver that is unavailable for its minute": {handler: func(w http.ResponseWriter, r *http.Request) int64 {
			n, _ := io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusServiceUnavailable)
			return n
		}},
		"an early answer": {unread: 128 << 10, handler: func(w http.ResponseWriter, r *http.Request) int64 {
			n, _ := io.CopyN(io.Discard, r.Body, size/4)
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusUnauthorized)
			return n
		}},
		"no connection": {connect: func(context.Context, string) (net.Conn, error) { return nil, errors.New("refused") }},
		"no answer":     {connect: silent},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var read atomic.Int64
				server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) { read.Add(tc.handler(w, r)) })
				gateway := options.Receivers.Gateway.(webhooktest.Gateway)
				if tc.connect != nil {
					gateway.Connect = tc.connect
				}
				counted := &network{Gateway: gateway}
				options.through(counted)
				e := New(context.Background(), options)
				config := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: "http://receiver.example/", Format: tc.format, Compression: tc.compression}}}
				export(e, config, "organization", "id", size)
				time.Sleep(2 * deliveryWindow)
				e.Close()
				server.Close()
				if d := e.Diagnostics(); d.Delivered+d.Failed != 1 || d.ReservedBytes != 0 {
					t.Errorf("diagnostics %+v", d)
				}
				if got, want := counted.bytes.Load(), read.Load(); got < want || got > want+tc.unread || tc.connect == nil && want < size/4 {
					t.Errorf("the network carried %d bytes, and counts %d", want, got)
				}
			})
		})
	}
}

// Whatever receivers do and whenever the gateway stops, each record of each destination ends once, and nothing of
// it stays.
func TestEveryDeliveryEndsOnce(t *testing.T) {
	for seed := range uint64(60) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				random := rand.New(rand.NewPCG(seed, 1))
				var mu sync.Mutex
				draw := func(n int) int {
					mu.Lock()
					defer mu.Unlock()
					return random.IntN(n)
				}
				server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
					switch draw(8) {
					case 0:
						io.CopyN(io.Discard, r.Body, int64(draw(100_000)))
						w.WriteHeader(http.StatusServiceUnavailable)
					case 1:
						io.Copy(io.Discard, r.Body)
						w.Header().Set("Retry-After", fmt.Sprint(draw(90)))
						w.WriteHeader(http.StatusTooManyRequests)
					case 2:
						conn, _, _ := w.(http.Hijacker).Hijack()
						conn.Close()
					case 3:
						select {
						case <-time.After(time.Duration(draw(30)) * time.Second):
						case <-r.Context().Done():
						}
					case 4:
						w.WriteHeader(http.StatusForbidden)
					default:
						time.Sleep(time.Duration(draw(3000)) * time.Millisecond)
						io.Copy(io.Discard, r.Body)
					}
				})
				connect := options.Receivers.Gateway.(webhooktest.Gateway).Connect
				counted := &network{Gateway: webhooktest.Gateway{Connect: func(ctx context.Context, address string) (net.Conn, error) {
					switch draw(20) {
					case 0:
						return nil, errors.New("refused")
					case 1:
						return nil, fmt.Errorf("%w: no connection", webhookclient.ErrCapacity)
					case 2:
						return silent(ctx, address)
					}
					return connect(ctx, address)
				}}}
				options.through(slowGateway{Gateway: counted, send: func(ctx context.Context) error {
					select {
					case <-time.After(time.Duration(draw(2000)) * time.Millisecond):
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				}})
				options.Room = 1 << (16 + draw(10))
				options, held := options.counted()
				var reported atomic.Int64
				options.Failed = func(_ context.Context, failures []Failure) error {
					for _, failure := range failures {
						reported.Add(failure.Records)
					}
					return nil
				}
				e := New(context.Background(), options)
				formats := []string{"", exportconfig.FormatNDJSON, exportconfig.FormatOTLPGenAI141}
				deliveries := 0
				for i := range 60 + draw(200) {
					config := &exportconfig.Config{}
					for d := range 1 + draw(4) {
						config.Destinations = append(config.Destinations, exportconfig.Destination{
							URL: fmt.Sprintf("http://receiver.example/%d/%d", draw(3), d), Format: formats[draw(3)], Compression: []string{"", "gzip", "none"}[draw(3)],
						})
					}
					organization, id := fmt.Sprint(draw(4)), fmt.Sprint(i)
					deliveries += len(config.Destinations)
					if draw(10) == 0 {
						c := e.Start(config, organization, id, "", Trace{})
						c.Response([]byte(`{"error":{}}`))
						held := c.Hold()
						go func() {
							time.Sleep(time.Duration(draw(10_000)) * time.Millisecond)
							held.Finish(id, "rejected", testRecord(id))
						}()
					} else {
						export(e, config, organization, id, draw(150_000))
					}
					time.Sleep(time.Duration(draw(1000)) * time.Millisecond)
				}
				time.Sleep(time.Duration(10+draw(60)) * time.Second)
				if draw(4) == 0 {
					e.cancel()
				}
				e.Close()
				server.Close()
				time.Sleep(time.Minute) // for the receivers that take their time
				e.mu.Lock()
				defer e.mu.Unlock()
				d := Diagnostics{Delivered: e.delivered.Load(), Failed: e.failed.Load(), Dropped: e.dropped.Load(), PendingDeliveries: e.pending.Load(), ReservedBytes: e.bytes.Load()}
				if d.Delivered+d.Failed+d.Dropped != uint64(deliveries) || d.PendingDeliveries != 0 || d.ReservedBytes != 0 {
					t.Errorf("%d deliveries: %+v", deliveries, d)
				}
				if reported.Load() != int64(d.Failed+d.Dropped) {
					t.Errorf("%d failures reported of %d", reported.Load(), d.Failed+d.Dropped)
				}
				if e.room.taken != 0 || len(e.room.held) != 0 || len(e.queues) != 0 || len(held.held) != 0 {
					t.Errorf("the end leaves %d bytes of %v, %d queues and %v", e.room.taken, e.room.held, len(e.queues), held.held)
				}
				if counted.bytes.Load() < 0 {
					t.Errorf("more time of the network came back than was given: %d", counted.bytes.Load())
				}
			})
		})
	}
}
