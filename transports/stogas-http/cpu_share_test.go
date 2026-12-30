package stogashttp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

const (
	smallRequest = 1 << 10
	largeRequest = 8 << 20
)

// A share of a guest with four processors, and requests of any size whose caller can leave.
type shareTest struct {
	*cpuShare
	t *testing.T
}

func newShareTest(t *testing.T) shareTest {
	share := newCPUShare()
	share.places, share.beside, share.readers = 3, 4, 2
	return shareTest{share, t}
}

// shareBody backs the bodies of all test requests, because the share reads only their size.
var shareBody = make([]byte, 10*largeRequest)

func shareRequest(bytes int) (*requestContext, context.CancelFunc) {
	caller, leave := context.WithCancel(context.Background())
	return &requestContext{request: httptest.NewRequestWithContext(caller, http.MethodPost, "/", nil), body: shareBody[:bytes]}, leave
}

// events lists what happened in order, from any goroutine.
type events struct {
	mu  sync.Mutex
	all []string
}

func (e *events) add(event string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.all = append(e.all, event)
}

func (e *events) list() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.all)
}

// start enters a request that gets its place at once.
func (s shareTest) start(org string, bytes int) *shareTicket {
	s.t.Helper()
	ctx, _ := shareRequest(bytes)
	ticket, err := s.enter(ctx, org, len(ctx.body))
	if err != nil {
		s.t.Fatal(err)
	}
	return ticket
}

// queue enters a request in its own goroutine, which appends name to order once it has its place and
// then gives the place back.
func (s shareTest) queue(order *events, name, org string, bytes int) {
	s.t.Helper()
	go func() {
		ticket := s.start(org, bytes)
		order.add(name)
		ticket.leave()
	}()
	synctest.Wait()
}

// The organization with the least recent work comes first, and within an organization smaller
// requests and then older ones, whatever order the requests came in.
func TestCPUShareOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		share := newShareTest(t)
		share.beside = 0
		share.work("busy", smallRequest, time.Second, time.Second)
		var running []*shareTicket
		for _, org := range []string{"busy", "busy", "light"} {
			running = append(running, share.start(org, smallRequest))
		}
		var order events
		share.queue(&order, "busy large 1", "busy", largeRequest)
		share.queue(&order, "busy large 2", "busy", largeRequest)
		share.queue(&order, "busy small 1", "busy", smallRequest)
		share.queue(&order, "busy small 2", "busy", smallRequest)
		share.queue(&order, "light large", "light", largeRequest)
		share.queue(&order, "new large", "new", largeRequest)
		share.queue(&order, "light small", "light", smallRequest)
		if got := share.diagnostics(); got.Working != 3 || got.Waiting != 7 || got.Waited != 7 {
			t.Fatalf("diagnostics %+v", got)
		}
		running[0].leave()
		synctest.Wait()
		want := []string{"new large", "light small", "light large", "busy small 1", "busy small 2", "busy large 1", "busy large 2"}
		if !slices.Equal(order.list(), want) {
			t.Fatalf("order %q, want %q", order.list(), want)
		}
		if got := share.diagnostics(); got.Working != 2 || got.Waiting != 0 || got.Refused != 0 || got.TopOrganization != "busy" || got.TopShare != 1 {
			t.Fatalf("diagnostics %+v", got)
		}
	})
}

// Organizations that did less than a turn of work lately come in the order of their requests, the
// smaller and then the older ones first, so none waits longer for its name or for a small request that
// it just sent.
func TestCPUShareOrdersOrganizationsThatHardlyWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		share := newShareTest(t)
		share.places, share.beside = 1, 0
		share.work("z", smallRequest, shareTurn/2, shareTurn)
		share.work("busy", smallRequest, 2*shareTurn, shareTurn)
		running := share.start("held", smallRequest)
		var order events
		for _, arrives := range []struct {
			org  string
			size string
		}{{"busy", "small"}, {"z", "large"}, {"m", "large"}, {"a", "large"}, {"b", "small"}} {
			share.queue(&order, arrives.org+" "+arrives.size, arrives.org, map[string]int{"small": smallRequest, "large": largeRequest}[arrives.size])
			time.Sleep(time.Microsecond)
		}
		running.leave()
		synctest.Wait()
		if want := []string{"b small", "z large", "m large", "a large", "busy small"}; !slices.Equal(order.list(), want) {
			t.Fatalf("order %q, want %q", order.list(), want)
		}
	})
}

// A request keeps its place through its turn, and afterwards while nobody comes first.
func TestCPUShareTurns(t *testing.T) {
	for _, test := range []struct {
		name  string
		org   string
		bytes int
		gives bool
	}{
		{"another organization", "light", largeRequest, true},
		{"a smaller request of its own organization", "busy", smallRequest, true},
		{"a newer request of its size", "busy", largeRequest, false},
		{"a larger request of its own organization", "busy", 10 * largeRequest, false},
	} {
		synctest.Test(t, func(t *testing.T) {
			share := newShareTest(t)
			share.places, share.beside = 1, 0
			running := share.start("busy", largeRequest)
			time.Sleep(shareTurn)
			if err := running.pause(); err != nil || !running.holds || share.diagnostics().Turns != 0 {
				t.Fatalf("%s: gave its place to nobody: %v", test.name, err)
			}
			running.leave()
			running = share.start("busy", largeRequest)
			var order events
			share.queue(&order, "waiting", test.org, test.bytes)
			time.Sleep(shareTurn - 1)
			if err := running.pause(); err != nil || len(order.list()) != 0 {
				t.Fatalf("%s: gave its place away during its turn: %v", test.name, err)
			}
			time.Sleep(time.Nanosecond)
			if err := running.pause(); err != nil || !running.holds {
				t.Fatalf("%s: lost its place: %v", test.name, err)
			}
			if gave := len(order.list()) == 1; gave != test.gives || share.diagnostics().Turns > 1 {
				t.Fatalf("%s: gave its place away: %t, diagnostics %+v", test.name, gave, share.diagnostics())
			}
			running.leave()
			synctest.Wait()
			if got := share.diagnostics(); got.Working != 0 || got.Waiting != 0 || len(order.list()) != 1 {
				t.Fatalf("%s: diagnostics %+v", test.name, got)
			}
		})
	}
}

// With every place taken by large requests, a request starts at once where its organization runs none
// of its size or smaller, its own small ones beside its large ones too, until four run beside the
// places. After its turn it waits for a place like the others.
func TestCPUShareStartsSmallRequestsAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		share := newShareTest(t)
		var large []*shareTicket
		for range 3 {
			large = append(large, share.start("busy", largeRequest))
		}
		began := time.Now()
		own := share.start("busy", smallRequest)
		other := share.start("other", largeRequest)
		smaller := share.start("other", smallRequest)
		if waited := time.Since(began); waited != 0 {
			t.Fatalf("waited %s", waited)
		}
		var order events
		share.queue(&order, "second small", "busy", smallRequest)
		share.queue(&order, "second large", "other", largeRequest)
		if len(order.list()) != 0 {
			t.Fatalf("a second request started beside the places: %q", order.list())
		}
		// The end of a small request lets the organization's next one start.
		own.leave()
		synctest.Wait()
		if !slices.Equal(order.list(), []string{"second small"}) {
			t.Fatalf("order %q", order.list())
		}
		third := share.start("third", smallRequest)
		fourth := share.start("fourth", smallRequest)
		share.queue(&order, "fifth", "fifth", smallRequest)
		if got := share.diagnostics(); got.Working != 7 || got.Waiting != 2 || len(order.list()) != 1 {
			t.Fatalf("diagnostics %+v, order %q", got, order.list())
		}
		// After their turn, the ones beside the places wait for a place, and the fifth gets its turn.
		time.Sleep(shareTurn)
		for _, ticket := range []*shareTicket{other, smaller, third, fourth} {
			go func() {
				if err := ticket.pause(); err != nil {
					t.Error(err)
				}
				ticket.leave()
			}()
			synctest.Wait()
		}
		if got := share.diagnostics(); got.Working != 3 || got.Waiting != 5 || len(order.list()) != 2 {
			t.Fatalf("after their turns: diagnostics %+v, order %q", got, order.list())
		}
		for _, ticket := range large {
			ticket.leave()
		}
		synctest.Wait()
		if got := share.diagnostics(); got.Working != 0 || got.Waiting != 0 || len(order.list()) != 3 {
			t.Fatalf("diagnostics %+v, order %q", got, order.list())
		}
	})
}

// work prepares a request of cost processor time in steps, as a preparation does, and returns how long
// it took.
func (s shareTest) work(org string, bytes int, cost, step time.Duration) time.Duration {
	began := time.Now()
	ticket := s.start(org, bytes)
	for ; cost > 0; cost -= step {
		time.Sleep(min(step, cost))
		if err := ticket.pause(); err != nil {
			s.t.Error(err)
		}
	}
	ticket.leave()
	return time.Since(began)
}

// While one organization keeps every place busy with large requests, the small requests of others and
// its own take no longer than a step, and a second organization with large requests gets half of the
// places without holding the first one up for more than about the half-life.
func TestCPUShareBesideABusyOrganization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		share := newShareTest(t)
		stop := time.Now().Add(20 * time.Second)
		var group sync.WaitGroup
		var mu sync.Mutex
		flood := func(org string, done *[]time.Time) {
			for range 12 {
				group.Go(func() {
					for time.Now().Before(stop) {
						share.work(org, largeRequest, 300*time.Millisecond, 50*time.Millisecond)
						mu.Lock()
						*done = append(*done, time.Now())
						mu.Unlock()
					}
				})
			}
		}
		var first, second []time.Time
		flood("first", &first)
		var slowest [2]time.Duration
		for i, org := range []string{"light", "first"} {
			group.Go(func() {
				for time.Now().Before(stop) {
					time.Sleep(37 * time.Millisecond)
					slowest[i] = max(slowest[i], share.work(org, smallRequest, 2*time.Millisecond, time.Millisecond))
				}
			})
		}
		time.Sleep(10 * time.Second)
		arrived := time.Now()
		flood("second", &second)
		group.Wait()
		for i, name := range []string{"another organization", "the busy organization"} {
			if slowest[i] > 2*time.Millisecond {
				t.Errorf("a small request of %s took %s", name, slowest[i])
			}
		}
		gap, last, served := time.Duration(0), arrived, 0
		for _, end := range first {
			if end.After(arrived) && end.Before(stop) {
				gap, last, served = max(gap, end.Sub(last)), end, served+1
			}
		}
		during := 0
		for _, end := range second {
			if end.Before(stop) {
				during++
			}
		}
		if gap > 2*shareHalfLife || math.Abs(float64(served-during)) > 12 {
			t.Errorf("after the second organization came, the first ended %d requests with a gap of %s, and the second %d", served, gap, during)
		}
		if got := share.diagnostics(); got.Refused != 0 || got.Working != 0 || got.Waiting != 0 {
			t.Errorf("diagnostics %+v", got)
		}
	})
}

// retryAfter is the wait that a refusal of the share asks for.
func retryAfter(t *testing.T, err error) time.Duration {
	t.Helper()
	var refusal interface{ RetryAfter() time.Duration }
	if !errors.Is(err, billing.ErrRateLimit) || !errors.As(err, &refusal) {
		t.Fatalf("not a refusal of the share: %v", err)
	}
	return refusal.RetryAfter()
}

// A request waits at most shareMaxWait to start, is refused at once where its organization has more
// work ahead of it than every place does in that time, and leaves the queue with its caller. Small
// requests pass the large ones, so they are not refused for them.
func TestCPUShareBoundsTheWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		share := newShareTest(t)
		share.places, share.beside = 2, 0
		for range 2 {
			ticket := share.start("busy", largeRequest)
			time.Sleep(time.Second)
			ticket.leave()
		}
		running := []*shareTicket{share.start("busy", largeRequest), share.start("busy", largeRequest)}
		ends := make(chan error, 64)
		enter := func(bytes int) context.CancelFunc {
			ctx, leave := shareRequest(bytes)
			go func() { _, err := share.enter(ctx, "busy", len(ctx.body)); ends <- err }()
			synctest.Wait()
			return leave
		}
		// Each large request took a second, so ten of them fill two places for five seconds.
		for range 10 {
			enter(largeRequest)
		}
		leave := enter(smallRequest)
		if got := share.diagnostics(); got.Waiting != 11 || got.Refused != 0 {
			t.Fatalf("diagnostics %+v", got)
		}
		enter(largeRequest)
		if after := retryAfter(t, <-ends); after != 3*time.Second {
			t.Fatalf("a request that cannot start in time comes back after %s", after)
		}
		leave()
		if err := <-ends; !errors.Is(err, context.Canceled) {
			t.Fatalf("a caller that left: %v", err)
		}
		if got := share.diagnostics(); got.Waiting != 10 || got.Refused != 1 || got.TimedOut != 0 {
			t.Fatalf("diagnostics %+v", got)
		}
		time.Sleep(shareMaxWait)
		for range 10 {
			retryAfter(t, <-ends)
		}
		got := share.diagnostics()
		if got.Waiting != 0 || got.Working != 2 || got.Refused != 11 || got.TimedOut != 10 || got.WaitMicros != 10*5_000_000 || got.WaitMicrosBuckets[23] != 10 ||
			got.LastRefused == nil || got.LastRefused.Organization != "busy" || got.LastRefused.TopOrganization != "busy" {
			t.Fatalf("diagnostics %+v", got)
		}
		for _, ticket := range running {
			ticket.leave()
		}
	})
}

// The requests that a full queue refused together come back one after the other, as fast as the places
// serve them, after the queue had time to halve and within half a minute. Another organization that
// waits takes half of the places, so they come back half as fast.
func TestCPUShareSpreadsTheReturnOfRefusedRequests(t *testing.T) {
	for others, step := range map[int]time.Duration{0: 500 * time.Millisecond, 1: time.Second} {
		synctest.Test(t, func(t *testing.T) {
			share := newShareTest(t)
			share.places, share.beside = 2, 0
			share.work("busy", largeRequest, time.Second, time.Second)
			var held []*shareTicket
			for range share.places {
				held = append(held, share.start("busy", largeRequest))
			}
			var callers []context.CancelFunc
			enter := func(org string) {
				ctx, leave := shareRequest(largeRequest)
				callers = append(callers, leave)
				go func() { _, _ = share.enter(ctx, org, len(ctx.body)) }()
				synctest.Wait()
			}
			for range others {
				enter("other")
			}
			for range 10 {
				enter("busy")
			}
			refused := func() time.Duration {
				ctx, _ := shareRequest(largeRequest)
				_, err := share.enter(ctx, "busy", len(ctx.body))
				return retryAfter(t, err)
			}
			for i := range 100 {
				if got, want := refused(), min(shareMaxWait/2+time.Duration(i+1)*step, shareMaxReturn); got != want {
					t.Fatalf("beside %d organizations, refusal %d comes back after %s, want %s", others, i, got, want)
				}
			}
			// The time that passes brings the next ones closer.
			time.Sleep(4 * time.Second)
			if got := refused(); got != shareMaxReturn-4*time.Second+step {
				t.Fatalf("beside %d organizations, after a while: %s", others, got)
			}
			for _, leave := range callers {
				leave()
			}
			synctest.Wait()
			for _, ticket := range held {
				ticket.leave()
			}
		})
	}
}

// A later preparation of an admitted request waits for as long as its caller and its time limit do,
// also where a new request would be refused.
func TestCPUShareResumes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		share := newShareTest(t)
		share.places, share.beside = 1, 0
		ctx, _ := shareRequest(largeRequest)
		started := time.Now()
		ctx.responseWait = newResponseDeadline(started, time.Minute)
		admitted, err := share.enter(ctx, "busy", len(ctx.body))
		if err != nil {
			t.Fatal(err)
		}
		admitted.leave()
		if err := admitted.pause(); err != nil || admitted.holds {
			t.Fatalf("a request without a place paused: %v", err)
		}
		held := share.start("busy", largeRequest)
		go func() { time.Sleep(2 * shareMaxWait); held.leave() }()
		if err := admitted.resume(); err != nil || time.Since(started) != 2*shareMaxWait {
			t.Fatalf("resumed after %s: %v", time.Since(started), err)
		}
		if err := admitted.resume(); err != nil || share.diagnostics().Working != 1 {
			t.Fatalf("a request with a place took another: %v", err)
		}
		admitted.leave()
		held = share.start("busy", largeRequest)
		if err := admitted.resume(); !errors.Is(err, context.DeadlineExceeded) || time.Since(started) != time.Minute {
			t.Fatalf("waited %s: %v", time.Since(started), err)
		}
		held.leave()
		if got := share.diagnostics(); got.Working != 0 || got.Waiting != 0 || got.Refused != 0 {
			t.Fatalf("diagnostics %+v", got)
		}
		// A preparation whose caller left ends at its next pause, though nobody waits.
		gone, leave := shareRequest(smallRequest)
		ticket, _ := share.enter(gone, "busy", len(gone.body))
		leave()
		if err := ticket.pause(); !errors.Is(err, context.Canceled) {
			t.Fatalf("a caller that left: %v", err)
		}
		ticket.leave()
	})
}

// Each PDF is read in its request's place, and the others wait without one. The last free reader is for
// an organization that has none, so slow files of one organization never hold up every other's.
func TestCPUShareReadsPDFs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		share := newShareTest(t)
		share.places, share.readers = 4, 3
		const slow = 20 * time.Second
		var order events
		var group sync.WaitGroup
		read := func(name, org string, takes time.Duration) {
			group.Go(func() {
				ticket := share.start(org, largeRequest)
				defer ticket.leave()
				if err := ticket.read(func() {
					order.add(name)
					time.Sleep(takes)
				}); err != nil {
					retryAfter(t, err)
					order.add(name + " refused")
				} else if !ticket.holds {
					t.Errorf("%s lost its place", name)
				}
			})
			synctest.Wait()
		}
		began := time.Now()
		read("slow 1", "busy", slow)
		read("slow 2", "busy", slow)
		read("slow 3", "busy", slow)
		read("light 1", "light", time.Second)
		read("light 2", "light", time.Second)
		if got := share.diagnostics(); got.Working != 3 || got.Reading != 3 || got.ReadersWaiting != 2 || got.Waiting != 0 {
			t.Fatalf("diagnostics %+v", got)
		}
		// Another preparation takes the place that the waiting PDFs leave.
		var others events
		share.queue(&others, "other", "busy", largeRequest)
		if len(others.list()) != 1 {
			t.Fatal("no preparation ran beside the readers")
		}
		time.Sleep(2 * time.Second)
		if got, want := order.list(), []string{"slow 1", "slow 2", "light 1", "light 2"}; !slices.Equal(got, want) {
			t.Fatalf("order %q, want %q", got, want)
		}
		time.Sleep(shareMaxWait)
		if got := order.list(); len(got) != 5 || got[4] != "slow 3 refused" {
			t.Fatalf("order %q", got)
		}
		group.Wait()
		if took := time.Since(began); took != slow {
			t.Fatalf("the readers took %s", took)
		}
		if got := share.diagnostics(); got.Working != 0 || got.Reading != 0 || got.ReadersWaiting != 0 || got.Refused != 1 || got.TimedOut != 1 {
			t.Fatalf("diagnostics %+v", got)
		}
		// A guest with one reader gives it to whoever comes.
		share.readers = 1
		read("alone", "busy", time.Second)
		group.Wait()
		if got := order.list(); len(got) != 6 || got[5] != "alone" {
			t.Fatalf("order %q", got)
		}
	})
}

// A PDF that finds no reader in time refuses its request as the share refuses any other. Another
// pair of the plan would only wait for the same readers.
func TestPDFWithoutAReaderRefusesItsRequest(t *testing.T) {
	catalogtest.UseFallback(t)
	invoice, err := os.ReadFile("../stogas/inputfiles/testdata/pdf/invoice.pdf")
	if err != nil {
		t.Fatal(err)
	}
	source, err := policy.CompileSource([]byte(`{"plugins":{"textExtraction":{"pdf":"always"}},
		"routing":{"fallbacks":2,"sort":[{"order":["deployment:openai-gpt-5.6-sol","deployment:azure-gpt-5.6-sol"]},{"by":"random()"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	share := newShareTest(t)
	waits := 0
	_, err = catalog.ResolveRequest(catalog.RequestInput{
		Method: http.MethodPost, Path: "/v1/responses",
		Body: []byte(`{"model":"gpt-5.6-sol","input":[{"role":"user","content":[{"type":"input_file","filename":"a.pdf","file_data":"data:application/pdf;base64,` +
			base64.StdEncoding.EncodeToString(invoice) + `"}]}]}`),
		Policy: config,
		ReadPDF: func(func(context.Context)) error {
			waits++
			return share.refuse(share.org("org_a"), &shareTicket{}, time.Now())
		},
	})
	response := localErrorResponse(err)
	if waits != 1 || response.status != http.StatusTooManyRequests || response.code() != "rate_limit_exceeded" || response.retryAfter == "" || response.final {
		t.Fatalf("%d waits for a reader, %d %s with Retry-After %q: %v", waits, response.status, response.code(), response.retryAfter, err)
	}
}

// Requests of random sizes that pause, read PDFs, come back for later pairs, leave and time out keep
// the counts consistent: no more run than the share allows, and nobody is forgotten.
func TestCPUShareKeepsItsCountsUnderRandomLoad(t *testing.T) {
	for seed := range uint64(20) {
		synctest.Test(t, func(t *testing.T) {
			random := rand.New(rand.NewPCG(seed, 7))
			share := newShareTest(t)
			var readers, left, refused atomic.Int64
			var group sync.WaitGroup
			holds := func(ticket *shareTicket) {
				if got := share.diagnostics(); !ticket.holds || got.Working < 1 || got.Working > 7 {
					t.Errorf("seed %d: has a place: %t, diagnostics %+v", seed, ticket.holds, got)
				}
			}
			for range 1_500 {
				ctx, leave := shareRequest(1 << random.IntN(26))
				org := []string{"a", "a", "a", "b", "c"}[random.IntN(5)]
				steps := make([]time.Duration, 1+random.IntN(12))
				for i := range steps {
					steps[i] = time.Duration(random.IntN(30)) * time.Millisecond
				}
				reads, later, leaves := random.IntN(20) == 0, random.IntN(5) == 0, random.IntN(10) == 0
				if leaves {
					time.AfterFunc(time.Duration(random.IntN(400))*time.Millisecond, leave)
				}
				group.Go(func() {
					failed := func(err error) {
						switch {
						case errors.Is(err, billing.ErrRateLimit):
							refused.Add(1)
						case errors.Is(err, context.Canceled) && leaves:
							left.Add(1)
						default:
							t.Errorf("seed %d: %v", seed, err)
						}
					}
					ticket, err := share.enter(ctx, org, len(ctx.body))
					if err != nil {
						failed(err)
						return
					}
					defer ticket.leave()
					for _, step := range steps {
						holds(ticket)
						time.Sleep(step)
						if err := ticket.pause(); err != nil {
							failed(err)
							return
						}
					}
					if reads {
						if err := ticket.read(func() {
							holds(ticket)
							if readers.Add(1) > 2 {
								t.Errorf("seed %d: %d readers", seed, readers.Load())
							}
							time.Sleep(100 * time.Millisecond)
							readers.Add(-1)
						}); err != nil {
							failed(err)
							return
						}
					}
					holds(ticket)
					ticket.leave()
					if later {
						time.Sleep(50 * time.Millisecond)
						if err := ticket.resume(); err != nil {
							failed(err)
							return
						}
						holds(ticket)
						time.Sleep(20 * time.Millisecond)
					}
				})
				time.Sleep(time.Duration(random.IntN(60)) * time.Millisecond)
			}
			group.Wait()
			got := share.diagnostics()
			if got.Working != 0 || got.Waiting != 0 || got.Reading != 0 || got.ReadersWaiting != 0 || len(share.queued) != 0 || share.contended.Load() {
				t.Fatalf("seed %d: diagnostics %+v", seed, got)
			}
			if uint64(refused.Load()) != got.Refused || got.Turns == 0 || got.Waited == 0 {
				t.Fatalf("seed %d: %d refused, %d left, diagnostics %+v", seed, refused.Load(), left.Load(), got)
			}
			// Organizations that stopped are forgotten.
			time.Sleep(time.Hour)
			share.start("d", smallRequest).leave()
			if len(share.orgs) != 1 {
				t.Fatalf("seed %d: %d organizations kept", seed, len(share.orgs))
			}
		})
	}
}

func TestShareClass(t *testing.T) {
	for _, test := range []struct{ bytes, class int }{
		{0, 0}, {64<<10 - 1, 0}, {64 << 10, 1}, {256<<10 - 1, 1}, {256 << 10, 2}, {1<<20 - 1, 2}, {1 << 20, 3},
		{4 << 20, 4}, {16 << 20, 5}, {64 << 20, 6}, {256<<20 - 1, 6}, {256 << 20, 7}, {math.MaxInt, 7},
	} {
		if class := shareClass(test.bytes); class != test.class {
			t.Errorf("a body of %d bytes is in class %d, want %d", test.bytes, class, test.class)
		}
	}
}

// A request that cannot start in time gets the answer of the local buckets, nobody answers a caller
// that left, and a request without an organization never waits.
func TestCPUShareRefusalIsARateLimitAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &Server{share: newCPUShare()}
		server.share.places, server.share.beside = 1, 0
		held := newTestRequest(t)
		if !server.enterShare(held, "a") {
			t.Fatal("refused on an idle guest")
		}
		ctx := newTestRequest(t)
		if server.enterShare(ctx, "a") || ctx.share != nil {
			t.Fatal("admitted a request that cannot start in time")
		}
		response := testResponse(ctx)
		// The writer rounds the wait up and spreads callers over a second.
		if after := response.Header().Get("Retry-After"); response.Code != 429 || after != "3" && after != "4" || !strings.Contains(response.Body.String(), `"rate_limit_exceeded"`) {
			t.Fatalf("answer %d %q %s", response.Code, after, response.Body.String())
		}
		gone := newTestRequest(t)
		caller, leave := context.WithCancel(gone.request.Context())
		gone.request = gone.request.WithContext(caller)
		leave()
		if server.enterShare(gone, "a") || testResponse(gone).Body.Len() != 0 {
			t.Fatalf("answered a caller that left: %s", testResponse(gone).Body.String())
		}
		if control := newTestRequest(t); !server.enterShare(control, "") || control.share != nil {
			t.Fatal("a request without an organization waited")
		}
		// A server without the step, as tests build it, admits everything.
		if plain := newTestRequest(t); !(&Server{}).enterShare(plain, "a") || plain.share != nil {
			t.Fatal("a server without the step refused")
		}
		held.share.leave()
	})
}

// A dashboard session or a workload stands for its organization until the database has named it. Its
// place and its memory then move to the organization together.
func TestARequestMovesToItsOrganization(t *testing.T) {
	server := &Server{share: newCPUShare(), memory: newRequestMemoryAdmission()}
	ctx := newTestRequest(t)
	ctx.memory.release()
	ctx.memory, _ = server.memory.acquire(0)
	session := apiCredential{Token: &billing.TokenCredential{ActorUserID: "user", SessionID: "session", KeyID: "key"}}.shareOwner()
	counts := func(owner string) {
		t.Helper()
		places := map[string]int{}
		for name, org := range server.share.orgs {
			if count := org.runs(shareClasses - 1); count > 0 {
				places[name] = count
			}
		}
		if len(places) != 1 || places[owner] != 1 || server.share.working != 1 {
			t.Fatalf("places %v, want one of %s", places, owner)
		}
		if owners := server.memory.share.owners; len(owners) != 1 || owners[owner].held.Load() != ctx.memory.weight {
			t.Fatalf("memory of %v, want %d bytes of %s", owners, ctx.memory.weight, owner)
		}
	}
	if session == "" || !server.enterShare(ctx, session) {
		t.Fatalf("session %q", session)
	}
	counts(session)
	first := ctx.share
	if !server.enterShare(ctx, "organization") || first.holds {
		t.Fatal("the session kept its place")
	}
	counts("organization")
	second := ctx.share
	if !server.enterShare(ctx, "organization") || ctx.share != second {
		t.Fatal("a request whose organization is known took another place")
	}
	counts("organization")
	ctx.share.leave()
	ctx.memory.release()
	if server.share.working != 0 || len(server.memory.share.owners) != 0 {
		t.Fatalf("left %d places and memory of %v", server.share.working, server.memory.share.owners)
	}
}

// A stream prepares its fallbacks in a goroutine of its own, whose place the stream's writes, such as
// keepalives, leave alone.
func TestCPUShareKeepsAFallbacksPlaceBesideItsStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &Server{share: newCPUShare(), memory: newRequestMemoryAdmission()}
		ctx := newTestRequest(t)
		if !server.enterShare(ctx, "a") {
			t.Fatal("refused on an idle guest")
		}
		request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
		provider := make(chan *schemas.BifrostStreamChunk)
		reader := startTestStream(server, ctx, request, &stogas.State{Resolution: testResolution()}, provider, cancel, nil)
		var written sync.WaitGroup
		written.Go(func() { server.writeStream(ctx, reader) })
		for range 5 {
			time.Sleep(responseKeepaliveInterval)
			if err := ctx.share.pause(); err != nil || !ctx.share.holds {
				t.Fatalf("a keepalive took the fallback's place: %v", err)
			}
		}
		close(provider)
		written.Wait()
		if keepalives := strings.Count(testResponse(ctx).Body.String(), ": STOGAS PROCESSING"); keepalives == 0 || !ctx.share.holds {
			t.Fatalf("after %d keepalives, a place: %t", keepalives, ctx.share.holds)
		}
		ctx.share.leave()
		cancel()
	})
}

// A caller that reads its answer slowly or not at all holds no place meanwhile.
func TestCPUShareFreesThePlaceBeforeAWrite(t *testing.T) {
	server := &Server{share: newCPUShare()}
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := newTestRequest(t)
		ctx.writer, ctx.request = w, r
		if !server.enterShare(ctx, "a") {
			t.Error("refused")
		}
		server.writeResponse(ctx, http.StatusOK, make([]byte, 64<<20))
	}))
	defer listener.Close()
	response, err := http.Get(listener.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	// The headers arrived and nobody read the body, so the write still waits.
	if got := server.share.diagnostics(); got.Working != 0 {
		t.Fatalf("diagnostics %+v", got)
	}
	if n, err := io.Copy(io.Discard, response.Body); n != 64<<20 || err != nil {
		t.Fatalf("read %d bytes: %v", n, err)
	}
}

// What the step costs a request on a guest that has room, and beside a thousand organizations that
// wait for their next turn.
func BenchmarkCPUShare(b *testing.B) {
	for _, organizations := range []int{0, 1_000} {
		b.Run(fmt.Sprintf("waiting=%d", organizations), func(b *testing.B) {
			share := newCPUShare()
			share.places, share.beside = 1+organizations, 0
			for index := range organizations {
				ctx, leave := shareRequest(smallRequest)
				defer leave()
				ticket, err := share.enter(ctx, fmt.Sprint(index), len(ctx.body))
				if err != nil {
					b.Fatal(err)
				}
				go func() {
					for ticket.pause() == nil {
						time.Sleep(shareTurn)
					}
				}()
			}
			share.mu.Lock()
			share.places, share.beside = 1, 1
			share.contended.Store(organizations > 0)
			share.mu.Unlock()
			for share.diagnostics().Waiting < organizations-1 {
				time.Sleep(time.Millisecond)
			}
			ctx, _ := shareRequest(smallRequest)
			b.ReportAllocs()
			for b.Loop() {
				ticket, err := share.enter(ctx, "measured", len(ctx.body))
				if err != nil {
					b.Fatal(err)
				}
				ticket.leave()
			}
		})
	}
}
