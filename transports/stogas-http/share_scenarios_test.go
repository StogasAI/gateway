package stogashttp

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The scenarios run the share's own code in virtual time on a modeled guest with eight processors, of
// which streams, handshakes and garbage collection keep one and a half busy. Each request does the
// processor work that preparing one like it takes on a core of an EPYC 7413, in steps as long as the
// longest between two pauses. Clients try three times and wait as Retry-After says, as common SDKs do.
//
// To judge a change of the share's constants, run the test with -v before and after it. It prints how
// long each kind of request took until its provider call could start. To judge the constants against
// real traffic, give the scenarios the costs, sizes and rates of that traffic.

type shareGuest struct {
	processors, other float64
	running           atomic.Int64
}

// work does cost processor time in steps, with an equal part of the processors for all that runs.
func (g *shareGuest) work(ticket *shareTicket, cost, step time.Duration) error {
	for cost > 0 {
		for left := min(step, cost); left > 0; left -= shareTurn {
			running := g.running.Add(1)
			slowed := max(1, (float64(running)+g.other)/g.processors)
			time.Sleep(time.Duration(float64(min(left, shareTurn)) * slowed))
			g.running.Add(-1)
		}
		if cost -= step; cost > 0 {
			if err := ticket.pause(); err != nil {
				return err
			}
		}
	}
	return nil
}

// shareWork is a request: its body's size, the processor time that preparing it takes, and the longest
// step of that.
type shareWork struct {
	bytes      int
	cost, step time.Duration
}

var (
	chatMessage   = shareWork{4 << 10, 600 * time.Microsecond, time.Millisecond}
	longChat      = shareWork{80 << 10, 2500 * time.Microsecond, 3 * time.Millisecond}
	agentStep     = shareWork{570 << 10, 40 * time.Millisecond, 9 * time.Millisecond}
	redactedStep  = shareWork{570 << 10, 75 * time.Millisecond, 12 * time.Millisecond}
	batchPrompt   = shareWork{1 << 20, 60 * time.Millisecond, 15 * time.Millisecond}
	fullContext   = shareWork{9 << 20, 800 * time.Millisecond, 80 * time.Millisecond}
	manyFiles     = shareWork{79 << 20, 1200 * time.Millisecond, 230 * time.Millisecond}
	longestPolicy = shareWork{4 << 10, 9 * time.Millisecond, 9 * time.Millisecond}
	worstPolicy   = shareWork{4 << 10, 800 * time.Millisecond, 20 * time.Millisecond}
	jobStart      = shareWork{120 << 10, 8 * time.Millisecond, 8 * time.Millisecond}
)

// chats are the requests of people who chat, a few of them with a long history.
func chats(random *rand.Rand) shareWork {
	if random.IntN(4) == 0 {
		return longChat
	}
	return chatMessage
}

func every(work shareWork) func(*rand.Rand) shareWork {
	return func(*rand.Rand) shareWork { return work }
}

// among names one of count organizations.
func among(name string, count int) func(int) string {
	return func(i int) string { return fmt.Sprintf("%s %04d", name, i%count) }
}

// shareKind is what became of one kind of request.
type shareKind struct {
	mu             sync.Mutex
	ready          []float64 // seconds from the first attempt until each was prepared
	again, refused int       // requests that a retry served, and that no retry did
}

type shareScenario struct {
	guest    shareGuest
	share    *cpuShare
	end      time.Time
	requests sync.WaitGroup
	mu       sync.Mutex
	kinds    map[string]*shareKind
}

func (s *shareScenario) kind(name string) *shareKind {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kinds[name] == nil {
		s.kinds[name] = &shareKind{}
	}
	return s.kinds[name]
}

// send prepares one request of org, with its client's retries, and reports whether it succeeded.
func (s *shareScenario) send(name, org string, work shareWork, random *rand.Rand) bool {
	kind, began := s.kind(name), time.Now()
	for attempt := range 3 {
		ctx, leave := shareRequest(min(work.bytes, len(shareBody)))
		ticket, err := s.share.enter(ctx, org)
		if err == nil {
			err = s.guest.work(ticket, work.cost, work.step)
			ticket.leave()
		}
		leave()
		if err == nil {
			kind.mu.Lock()
			defer kind.mu.Unlock()
			kind.ready = append(kind.ready, time.Since(began).Seconds())
			if attempt > 0 {
				kind.again++
			}
			return true
		}
		var refusal interface{ RetryAfter() time.Duration }
		if !errors.As(err, &refusal) {
			panic(err)
		}
		if attempt < 2 {
			// Retry-After is in whole seconds, and spread over one more (spreadRetryAfter).
			time.Sleep(time.Duration(math.Ceil(refusal.RetryAfter().Seconds())+float64(random.IntN(2))) * time.Second)
		}
	}
	kind.mu.Lock()
	defer kind.mu.Unlock()
	kind.refused++
	return false
}

// arrive sends rate requests a second, whatever becomes of the ones before.
func (s *shareScenario) arrive(name string, rate float64, org func(int) string, work func(*rand.Rand) shareWork) {
	s.requests.Go(func() {
		random := rand.New(rand.NewPCG(uint64(rate), 1))
		for {
			time.Sleep(time.Duration(random.ExpFloat64() / rate * float64(time.Second)))
			if !time.Now().Before(s.end) {
				return
			}
			from, does, own := org(random.IntN(1<<20)), work(random), rand.New(rand.NewPCG(random.Uint64(), 2))
			s.requests.Go(func() { s.send(name, from, does, own) })
		}
	})
}

// loop runs count agents, each of which sends its next request once the answer to the last one came
// and its tools ran, which takes think on average.
func (s *shareScenario) loop(name string, count int, org func(int) string, think time.Duration, work func(*rand.Rand) shareWork) {
	for i := range count {
		s.requests.Go(func() {
			random := rand.New(rand.NewPCG(uint64(i), 3))
			time.Sleep(time.Duration(random.Float64() * float64(think)))
			for time.Now().Before(s.end) {
				if !s.send(name, org(i), work(random), random) {
					// Whoever watches the agent starts it again.
					time.Sleep(10 * time.Second)
				}
				time.Sleep(time.Duration((0.5 + random.ExpFloat64()) / 1.5 * float64(think)))
			}
		})
	}
}

// burst sends count requests at once, five seconds after the start.
func (s *shareScenario) burst(name string, count int, org func(int) string, work shareWork) {
	for i := range count {
		s.requests.Go(func() {
			time.Sleep(5 * time.Second)
			s.send(name, org(i), work, rand.New(rand.NewPCG(uint64(i), 4)))
		})
	}
}

// TestCPUShareScenarios holds the share to what it is for. Whatever one organization sends, its own
// small requests and every request of the others start at once, and only its large ones wait, while they
// need more than its part of the guest. Where hundreds or thousands of organizations together need more
// than the guest can do, their large requests wait too, and the small ones still start at once.
func TestCPUShareScenarios(t *testing.T) {
	enterprise := among("enterprise", 1)
	// late allows one kind of request to wait: 95 of 100 are prepared within the time, and the part
	// of them that fails after its retries is at most failed. Every other kind never fails, and 99 of
	// 100 are prepared within a quarter of a second.
	type late struct {
		kind   string
		within time.Duration
		failed float64
	}
	for _, scenario := range []struct {
		name    string
		seconds int
		load    func(*shareScenario)
		late    []late
	}{
		{"a normal day of an enterprise", 30, func(s *shareScenario) {
			s.loop("enterprise agents", 300, enterprise, 12*time.Second, every(agentStep))
		}, nil},
		{"an enterprise starts 300 large requests at once", 20, func(s *shareScenario) {
			s.burst("batch", 300, enterprise, batchPrompt)
		}, []late{{"batch", 5 * time.Second, 0}}},
		{"an enterprise starts 4,000 large requests at once", 60, func(s *shareScenario) {
			s.burst("batch", 4000, enterprise, batchPrompt)
		}, []late{{"batch", 60 * time.Second, 0.01}}},
		{"an enterprise sends twice what the guest can do", 60, func(s *shareScenario) {
			s.arrive("batch", 200, enterprise, every(batchPrompt))
		}, []late{{"batch", 70 * time.Second, 0.2}}},
		{"agents of an enterprise need half more than the guest can do", 60, func(s *shareScenario) {
			s.loop("enterprise agents", 2600, enterprise, 12*time.Second, every(agentStep))
		}, []late{{"enterprise agents", 12 * time.Second, 0.05}}},
		{"300 busy organizations need a third more than the guest can do", 30, func(s *shareScenario) {
			s.loop("agents of 300", 2400, among("busy", 300), 12*time.Second, every(agentStep))
			s.arrive("chats of 300", 150, among("busy", 300), chats)
		}, []late{{"agents of 300", 15 * time.Second, 0.01}, {"small agents", 2 * time.Second, 0}}},
		{"5,000 organizations that call now and then need a fifth more than the guest can do", 15, func(s *shareScenario) {
			s.arrive("chats of 5,000", 640, among("rare", 5000), chats)
			s.arrive("agents of 5,000", 180, among("rare", 5000), every(agentStep))
		}, []late{{"agents of 5,000", 30 * time.Second, 0.02}, {"small agents", 30 * time.Second, 0.02}}},
		{"jobs of 2,000 organizations start at once", 20, func(s *shareScenario) {
			s.burst("jobs", 4000, among("job", 2000), jobStart)
		}, []late{{"jobs", 6 * time.Second, 0}, {"small agents", 6 * time.Second, 0},
			// The first job of each organization comes before those that worked in the last second.
			{"small chats", time.Second, 0}, {"enterprise chats", 5 * time.Second, 0}}},
		{"the largest prompts and files", 30, func(s *shareScenario) {
			s.loop("full contexts", 16, among("huge", 8), 5*time.Second, every(fullContext))
			s.loop("128 MB of files", 8, among("files", 4), 5*time.Second, every(manyFiles))
		}, []late{{"full contexts", 3 * time.Second, 0}, {"128 MB of files", 4 * time.Second, 0}}},
		{"the costliest policies on small requests", 30, func(s *shareScenario) {
			s.arrive("worst policy", 20, among("rules", 1), every(worstPolicy))
			s.arrive("longest policies", 100, among("chain", 50), every(longestPolicy))
		}, []late{{"worst policy", 80 * time.Second, 0.5}}},
		{"everything together", 45, func(s *shareScenario) {
			s.loop("enterprise agents", 600, enterprise, 12*time.Second, func(random *rand.Rand) shareWork {
				if random.IntN(3) == 0 {
					return redactedStep
				}
				return agentStep
			})
			s.burst("batch", 1000, enterprise, batchPrompt)
			s.loop("agents of 100", 500, among("busy", 100), 12*time.Second, every(agentStep))
			s.arrive("chats of 3,000", 200, among("rare", 3000), chats)
			s.loop("full contexts", 4, among("huge", 2), 5*time.Second, every(fullContext))
			s.loop("128 MB of files", 2, among("files", 1), 5*time.Second, every(manyFiles))
			s.arrive("longest policies", 40, among("chain", 20), every(longestPolicy))
		}, []late{{"enterprise agents", 5 * time.Second, 0.01}, {"batch", 80 * time.Second, 1},
			{"full contexts", 3 * time.Second, 0}, {"128 MB of files", 4 * time.Second, 0}}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				share := newCPUShare()
				share.places, share.beside, share.readers = 6, 8, 4
				s := &shareScenario{share: share, guest: shareGuest{processors: 8, other: 1.5}, kinds: map[string]*shareKind{},
					end: time.Now().Add(time.Duration(scenario.seconds) * time.Second)}
				// Developers and small companies always call beside the scenario, and so do the people of
				// the enterprise.
				s.arrive("small chats", 20, among("small", 200), chats)
				s.loop("small agents", 30, among("small", 30), 12*time.Second, every(agentStep))
				s.arrive("enterprise chats", 30, enterprise, chats)
				scenario.load(s)
				s.requests.Wait()

				var report strings.Builder
				names := make([]string, 0, len(s.kinds))
				for name := range s.kinds {
					names = append(names, name)
				}
				slices.Sort(names)
				for _, name := range names {
					kind := s.kinds[name]
					slices.Sort(kind.ready)
					at := func(part float64) float64 {
						if len(kind.ready) == 0 {
							return math.Inf(1)
						}
						return kind.ready[int(part*float64(len(kind.ready)-1))]
					}
					sent := float64(len(kind.ready) + kind.refused)
					failed := float64(kind.refused) / sent
					fmt.Fprintf(&report, "\n%-20s %6.0f sent, %5.1f%% served by a retry, %5.1f%% refused, ready after %6.3f s (p50) %6.3f s (p95) %6.3f s (p99) %6.3f s (max)",
						name, sent, 100*float64(kind.again)/sent, 100*failed, at(0.5), at(0.95), at(0.99), at(1))
					part, most, limit := 0.99, 0.25, 0.0
					if i := slices.IndexFunc(scenario.late, func(allowed late) bool { return allowed.kind == name }); i >= 0 {
						part, most, limit = 0.95, scenario.late[i].within.Seconds(), scenario.late[i].failed
					}
					if got := at(part); cmp.Compare(got, most) > 0 || failed > limit {
						t.Errorf("%s: %.1f%% failed, want at most %.1f%%, and %.0f%% were ready after %.3f s, want %.3f s", name, 100*failed, 100*limit, 100*part, got, most)
					}
				}
				got := share.diagnostics()
				t.Logf("%d refused, %d of them after a wait, %d turns%s", got.Refused, got.TimedOut, got.Turns, report.String())
				if got.Working != 0 || got.Waiting != 0 {
					t.Errorf("diagnostics %+v", got)
				}
			})
		})
	}
}
