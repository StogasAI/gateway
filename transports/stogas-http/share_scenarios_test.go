package stogashttp

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The scenarios run the code of the processor share and of the memory share in virtual time, on a
// modeled guest with eight processors and 8 GiB for requests. Streams, handshakes and garbage
// collection keep one and a half processors busy. Each request does the processor work that preparing
// one like it takes on a core of an EPYC 7413, in steps as long as the longest between two pauses, and
// takes the memory that a handler charges for it. Clients try three times and wait as Retry-After
// says, as common SDKs do.
//
// To judge a change of a share's constants, run the test with -v before and after it. It prints how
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

// shareWork is a request: the size of its body and its JSON values, the processor time that preparing
// it takes, the longest step of that, and how long half of its answers take at most.
type shareWork struct {
	bytes, values      int
	cost, step, answer time.Duration
}

var (
	chatMessage   = shareWork{4 << 10, 20, 600 * time.Microsecond, time.Millisecond, 8 * time.Second}
	longChat      = shareWork{80 << 10, 200, 2500 * time.Microsecond, 3 * time.Millisecond, 8 * time.Second}
	agentStep     = shareWork{570 << 10, 3500, 40 * time.Millisecond, 9 * time.Millisecond, 10 * time.Second}
	redactedStep  = shareWork{570 << 10, 3500, 75 * time.Millisecond, 12 * time.Millisecond, 10 * time.Second}
	thinkingStep  = shareWork{570 << 10, 3500, 40 * time.Millisecond, 9 * time.Millisecond, 90 * time.Second}
	batchPrompt   = shareWork{1 << 20, 50, 60 * time.Millisecond, 15 * time.Millisecond, 15 * time.Second}
	fullContext   = shareWork{9 << 20, 8000, 800 * time.Millisecond, 80 * time.Millisecond, 30 * time.Second}
	manyFiles     = shareWork{79 << 20, 200, 1200 * time.Millisecond, 230 * time.Millisecond, 20 * time.Second}
	longestPolicy = shareWork{4 << 10, 20, 9 * time.Millisecond, 9 * time.Millisecond, 8 * time.Second}
	worstPolicy   = shareWork{4 << 10, 20, 800 * time.Millisecond, 20 * time.Millisecond, 8 * time.Second}
	jobStart      = shareWork{120 << 10, 1500, 8 * time.Millisecond, 8 * time.Millisecond, 10 * time.Second}
)

// keptPart is how much of its body a request keeps for its reply once no other pair can follow, in
// times the body: its provider body and its tools.
const keptPart = 1.3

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
	mu    sync.Mutex
	ready []float64 // seconds from the first attempt until each was prepared
	// again are the requests that a retry served, refused those that no retry did, and lost those
	// whose answer found no memory.
	again, refused, lost int
	// withoutMemory are the attempts that were refused for want of memory.
	withoutMemory int
}

type shareScenario struct {
	guest    shareGuest
	server   *Server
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

// prepare takes a request through what a handler does until its provider call starts, and returns the
// memory that it holds from then on.
func (s *shareScenario) prepare(org string, work shareWork) (lease *requestMemoryLease, err error) {
	ctx, leave := shareRequest(min(work.bytes, len(shareBody)))
	defer leave()
	defer func() {
		if err != nil {
			lease.release()
		}
	}()
	memory := s.server.memory
	lease, ok := memory.acquire(0)
	if !ok {
		return nil, errRequestMemoryCapacity
	}
	if !memory.admitOrganization(org, lease) {
		return lease, errRequestMemoryShare
	}
	if err := lease.resize(work.bytes); err != nil {
		return lease, err
	}
	ticket, err := s.server.share.enter(ctx, org, len(ctx.body))
	if err != nil {
		return lease, err
	}
	defer ticket.leave()
	// About every third value of a message or a schema is an object.
	if err := lease.admitJSON(work.values, work.values/3); err != nil {
		return lease, err
	}
	if err := lease.prepare(work.bytes, 0); err != nil {
		return lease, err
	}
	if err := s.guest.work(ticket, work.cost, work.step); err != nil {
		return lease, err
	}
	lease.hold(int64((1 + keptPart) * float64(heldByteCost*int64(work.bytes))))
	return lease, nil
}

// answer holds a request's memory until its provider has answered. The plan keeps the request for a
// fallback until the first output, and then the reply grows by 60 events of 250 bytes a second. It
// reports whether the reply found the memory that it needs.
func (s *shareScenario) answer(lease *requestMemoryLease, work shareWork, random *rand.Rand) bool {
	defer lease.release()
	takes := time.Duration(float64(work.answer) * math.Exp(0.8*random.NormFloat64()))
	first := min(takes/2, time.Second+takes/5)
	time.Sleep(first)
	lease.hold(int64(keptPart * float64(heldByteCost*int64(work.bytes))))
	charged := int64(0)
	for streamed := time.Duration(0); streamed < takes-first; streamed += 5 * time.Second {
		time.Sleep(min(5*time.Second, takes-first-streamed))
		events := int64(60 * (streamed.Seconds() + 5))
		// What providerio charges for a stream of so many events.
		if held := 250 * (min(events, 256) + events/20); held > charged {
			if !lease.ReserveResponse(held-charged, 0) {
				return false
			}
			charged = held
		}
	}
	return true
}

// send makes one request of org, with its client's retries, until its answer has come. It reports
// whether one came.
func (s *shareScenario) send(name, org string, work shareWork, random *rand.Rand) bool {
	kind, began := s.kind(name), time.Now()
	for attempt := range 3 {
		lease, err := s.prepare(org, work)
		if err == nil {
			kind.mu.Lock()
			kind.ready = append(kind.ready, time.Since(began).Seconds())
			if attempt > 0 {
				kind.again++
			}
			kind.mu.Unlock()
			if s.answer(lease, work, random) {
				return true
			}
			kind.mu.Lock()
			defer kind.mu.Unlock()
			kind.lost++
			return false
		}
		if errors.Is(err, errRequestMemoryCapacity) {
			kind.mu.Lock()
			kind.withoutMemory++
			kind.mu.Unlock()
		}
		if attempt < 2 {
			seconds, err := strconv.Atoi(localErrorResponse(err).retryAfter)
			if err != nil {
				panic(err)
			}
			time.Sleep(time.Duration(seconds) * time.Second)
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

// TestShareScenarios holds the shares to what they are for. Whatever one organization sends, every
// request of the others and its own small ones start at once, and only its large ones wait, while they
// need more than its part of the guest. Where hundreds or thousands of organizations together need more
// than the guest has, their large requests wait too, and most small ones still start at once. No
// answer that began is lost.
func TestShareScenarios(t *testing.T) {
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
		}, []late{{"batch", 45 * time.Second, 0.3}, {"enterprise chats", 250 * time.Millisecond, 0.002}}},
		{"an enterprise sends twice what the guest can do", 60, func(s *shareScenario) {
			s.arrive("batch", 200, enterprise, every(batchPrompt))
		}, []late{{"batch", 45 * time.Second, 0.4}, {"enterprise chats", 20 * time.Second, 0.01}}},
		{"agents of an enterprise need half more than the guest can do", 60, func(s *shareScenario) {
			s.loop("enterprise agents", 2600, enterprise, 12*time.Second, every(agentStep))
		}, []late{{"enterprise agents", 8 * time.Second, 0.01}}},
		{"4,500 agents of an enterprise think for minutes", 90, func(s *shareScenario) {
			s.loop("enterprise agents", 4500, enterprise, 12*time.Second, every(thinkingStep))
			s.loop("agents of 100", 300, among("busy", 100), 12*time.Second, every(agentStep))
		}, []late{{"enterprise agents", 45 * time.Second, 0.5}, {"enterprise chats", 25 * time.Second, 0.02}}},
		{"300 busy organizations need a third more than the guest can do", 30, func(s *shareScenario) {
			s.loop("agents of 300", 2400, among("busy", 300), 12*time.Second, every(agentStep))
			s.arrive("chats of 300", 150, among("busy", 300), chats)
		}, []late{{"agents of 300", 10 * time.Second, 0.01}, {"small agents", 2 * time.Second, 0}}},
		{"5,000 organizations that call now and then need a fifth more than the guest can do", 15, func(s *shareScenario) {
			s.arrive("chats of 5,000", 640, among("rare", 5000), chats)
			s.arrive("agents of 5,000", 180, among("rare", 5000), every(agentStep))
		}, []late{{"agents of 5,000", 25 * time.Second, 0.01}, {"enterprise chats", 30 * time.Second, 0.02}, {"small agents", 15 * time.Second, 0},
			{"chats of 5,000", 250 * time.Millisecond, 0.001}, {"small chats", 250 * time.Millisecond, 0}}},
		{"agents of 2,000 organizations think for minutes", 90, func(s *shareScenario) {
			s.loop("agents of 2,000", 5000, among("busy", 2000), 12*time.Second, every(thinkingStep))
			s.arrive("chats of 2,000", 100, among("busy", 2000), chats)
		}, []late{{"agents of 2,000", 45 * time.Second, 0.55}, {"enterprise chats", 45 * time.Second, 0.9}, {"small agents", 25 * time.Second, 0.02},
			{"chats of 2,000", 250 * time.Millisecond, 0.002}, {"small chats", 250 * time.Millisecond, 0.002}}},
		{"jobs of 2,000 organizations start at once", 20, func(s *shareScenario) {
			s.burst("jobs", 4000, among("job", 2000), jobStart)
		}, []late{{"jobs", 6 * time.Second, 0}, {"small agents", 6 * time.Second, 0},
			// The first job of each organization comes before those that worked in the last second.
			{"small chats", time.Second, 0}, {"enterprise chats", 5 * time.Second, 0}}},
		{"the largest prompts and files", 30, func(s *shareScenario) {
			s.loop("full contexts", 16, among("huge", 8), 5*time.Second, every(fullContext))
			s.loop("128 MB of files", 8, among("files", 4), 5*time.Second, every(manyFiles))
		}, []late{{"full contexts", 3 * time.Second, 0}, {"128 MB of files", 4 * time.Second, 0}}},
		{"100,000 organizations chat", 30, func(s *shareScenario) {
			s.arrive("chats of 100,000", 800, among("rare", 100_000), chats)
			s.arrive("agents of 100,000", 40, among("rare", 100_000), every(agentStep))
		}, nil},
		{"100 hostile organizations send the costliest policies", 20, func(s *shareScenario) {
			s.arrive("hostile", 200, among("hostile", 100), every(worstPolicy))
		}, []late{{"hostile", 90 * time.Second, 1}}},
		{"300 hostile organizations of every kind beside 10,000 others", 30, func(s *shareScenario) {
			s.arrive("chats of 10,000", 300, among("rare", 10_000), chats)
			s.arrive("agents of 10,000", 30, among("rare", 10_000), every(agentStep))
			s.arrive("hostile policies", 100, among("hostile", 100), every(worstPolicy))
			s.loop("hostile files", 200, among("files", 100), time.Second, every(manyFiles))
			s.loop("hostile answers", 5000, among("streams", 100), time.Second, every(thinkingStep))
		}, []late{{"hostile policies", 90 * time.Second, 1}, {"hostile files", 90 * time.Second, 1}, {"hostile answers", 90 * time.Second, 1},
			{"agents of 10,000", 2 * time.Second, 0.02}, {"small agents", 2 * time.Second, 0.02}, {"enterprise chats", 45 * time.Second, 0.4}}},
		{"the costliest policies on small requests", 30, func(s *shareScenario) {
			s.arrive("worst policy", 20, among("rules", 1), every(worstPolicy))
			s.arrive("longest policies", 100, among("chain", 50), every(longestPolicy))
		}, []late{{"worst policy", 80 * time.Second, 0.15}}},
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
		}, []late{{"enterprise agents", 25 * time.Second, 0.01}, {"batch", 35 * time.Second, 0.02}, {"enterprise chats", 250 * time.Millisecond, 0.002},
			{"full contexts", 3 * time.Second, 0},
			// The full guest can refuse the second of one organization's requests three times in a row.
			{"128 MB of files", 4 * time.Second, 0.34}}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				share := newCPUShare()
				share.places, share.beside, share.readers = 6, 8, 4
				s := &shareScenario{server: &Server{share: share, memory: &requestMemoryAdmission{budget: 8 << 30}},
					guest: shareGuest{processors: 8, other: 1.5}, kinds: map[string]*shareKind{},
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
					fmt.Fprintf(&report, "\n%-20s %6.0f sent, %5.1f%% served by a retry, %5.1f%% refused, ready after %6.3f s (p50) %6.3f s (p95) %6.3f s (p99) %6.3f s (max), %d attempts without memory",
						name, sent, 100*float64(kind.again)/sent, 100*failed, at(0.5), at(0.95), at(0.99), at(1), kind.withoutMemory)
					part, most, limit := 0.99, 0.25, 0.0
					if i := slices.IndexFunc(scenario.late, func(allowed late) bool { return allowed.kind == name }); i >= 0 {
						part, most, limit = 0.95, scenario.late[i].within.Seconds(), scenario.late[i].failed
					}
					if got := at(part); got > most || failed > limit || kind.lost > 0 {
						t.Errorf("%s: %.1f%% failed, want at most %.1f%%, %.0f%% were ready after %.3f s, want %.3f s, and %d answers were lost", name, 100*failed, 100*limit, 100*part, got, most, kind.lost)
					}
				}
				got, memory := share.diagnostics(), s.server.memory.diagnostics()
				t.Logf("%d refused for the processors, %d turns; %d refused for memory, at most %d MiB held%s",
					got.Refused, got.Turns, memory.Share.Refused+memory.RequestReservationFailures, memory.PeakReservedBytes>>20, report.String())
				if got.Working != 0 || got.Waiting != 0 || memory.ReservedBytes != 0 {
					t.Errorf("left %+v and %d bytes", got, memory.ReservedBytes)
				}
			})
		})
	}
}
