package ingress

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// What the services of customers get takes a part of the network that has nothing to do with how much
// their customers ask for. A few large questions pass at once.
func TestReceiversGetASmallPartOfTheNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		send := func(organization string, step Step, bytes int64) time.Duration {
			started := time.Now()
			if err := turns.Send(t.Context(), organization, step, bytes, false); err != nil {
				t.Error(err)
			}
			return time.Since(started)
		}
		took := func(name string, took, want time.Duration) {
			t.Helper()
			if took > want+6*trafficSlice || took < want-6*trafficSlice {
				t.Errorf("%s took %v instead of %v", name, took, want)
			}
		}
		took("what is saved", send("customer", Question, 4e6), 0)
		took("a question that is alone", send("customer", Question, 6e6), time.Second)
		took("an export that is alone", send("customer", Export, 6e6), time.Second)

		// All at once share the time, and each gets the part that it is sure of.
		drainReceivers(turns, 0)
		var both sync.WaitGroup
		both.Go(func() { took("a question beside the others", send("customer", Question, 3e6), time.Second) })
		both.Go(func() { took("an export beside the others", send("customer", Export, 6e6*3/8), time.Second) })
		both.Go(func() { took("a trial beside the others", send("customer", Trial, 6e6/8), time.Second) })
		both.Wait()

		// Whoever has sent least comes first, however many of another organization wait already.
		drainReceivers(turns, 0)
		ctx, stop := context.WithCancel(t.Context())
		for range 1000 {
			both.Go(func() { _ = turns.Send(ctx, "busy", Question, 1e6, false) })
			both.Go(func() { _ = turns.Send(ctx, "busy", Export, 1e6, false) })
		}
		synctest.Wait()
		took("another organization's question", send("new", Question, 10_000), 0)
		took("another organization's export", send("new", Export, 10_000), 0)
		stop()
		both.Wait()

		// However much goes to services that do not answer, those that do get all but an eighth.
		ctx, stop = context.WithCancel(t.Context())
		for i := range 1000 {
			both.Go(func() { _ = turns.Send(ctx, strconv.Itoa(i), Trial, 1e6, false) })
		}
		synctest.Wait()
		for _, step := range []Step{Question, Export} {
			drainReceivers(turns, 0)
			took("a call beside a thousand trials", send("customer", step, 6e6*7/8), time.Second)
		}
		stop()
		both.Wait()
		idleReceivers(t, turns)
	})
}

// While organizations ask for more than there is, one that asks for little waits only for a moment, and one
// that takes no more than the lighter ones leave not for long. That holds while they send steadily, and also
// once many of them have come at once.
func TestALightOrganizationWaitsOnlyForAMoment(t *testing.T) {
	// A queue that owes the most has paid after this long, because half of the network's time comes back to it.
	const moment = 2 * (mostOwed + 2*trafficSlice)
	t.Run("many that come at once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			turns := newTurns(processors)
			drainReceivers(turns, 0)
			ctx, stop := context.WithCancel(t.Context())
			var others sync.WaitGroup
			for _, step := range []Step{Question, Export} {
				others.Go(func() { _ = turns.Send(ctx, "heavy", step, 1e9, false) })
				synctest.Wait()
				for i := range 1000 {
					others.Go(func() { _ = turns.Send(ctx, strconv.Itoa(i), step, 10_000, false) })
				}
			}
			synctest.Wait()
			for _, step := range []Step{Question, Export} {
				started := time.Now()
				if err := turns.Send(t.Context(), "light", step, 1000, false); err != nil || time.Since(started) > moment {
					t.Errorf("step %d of a light one ended with %v after %v", step, err, time.Since(started))
				}
			}
			stop()
			others.Wait()
			idleReceivers(t, turns)
		})
	})
	t.Run("a steady overload", func(t *testing.T) {
		const duration = 10 * time.Second
		synctest.Test(t, func(t *testing.T) {
			turns := newTurns(processors)
			ctx, stop := context.WithTimeout(t.Context(), duration)
			defer stop()
			var all sync.WaitGroup
			var mu sync.Mutex
			longest := make(map[string]time.Duration)
			// Each sends questions of some bytes. The light and the moderate ones leave little of 3 MB a second, for
			// which one with long questions and the heavy one come.
			for organization, sends := range map[string]struct {
				every time.Duration
				bytes int64
			}{
				"light":    {time.Second / 20, 700},
				"a":        {time.Second / 110, 4000},
				"b":        {time.Second / 110, 4000},
				"c":        {time.Second / 110, 4000},
				"d":        {time.Second / 110, 4000},
				"e":        {time.Second / 110, 4000},
				"moderate": {time.Second / 50, 13_000},
				"long":     {time.Second, 2e6},
				"heavy":    {time.Second / 10, 8e6},
			} {
				all.Go(func() {
					for ctx.Err() == nil {
						all.Go(func() {
							started := time.Now()
							_ = turns.Send(ctx, organization, Question, sends.bytes, true)
							mu.Lock()
							defer mu.Unlock()
							longest[organization] = max(longest[organization], time.Since(started))
						})
						time.Sleep(sends.every)
					}
				})
			}
			// Exports take their half meanwhile.
			for range 10 {
				all.Go(func() { _ = turns.Send(ctx, "heavy", Export, 1e9, false) })
			}
			all.Wait()
			if longest["light"] > moment || longest["moderate"] > 4*moment || longest["heavy"] < maxWait {
				t.Errorf("the longest waits were %v", longest)
			}
			idleReceivers(t, turns)
		})
	})
}

// drainReceivers leaves receivers no time on the network until some has come back.
func drainReceivers(turns *Turns, missing time.Duration) {
	turns.mu.Lock()
	defer turns.mu.Unlock()
	for _, q := range []*queue{&turns.receivers.questions, &turns.receivers.exports, &turns.receivers.trials, &turns.receivers.answers} {
		for _, budget := range q.budgets {
			budget.miss(missing)
		}
	}
}

func idleReceivers(t *testing.T, turns *Turns) {
	t.Helper()
	idle(t, turns)
	turns.mu.Lock()
	defer turns.mu.Unlock()
	for _, q := range []*queue{&turns.receivers.questions, &turns.receivers.exports, &turns.receivers.trials, &turns.receivers.answers} {
		if q.stats.Waiting != 0 || len(q.clients) != 0 || len(q.byName) != 0 {
			t.Fatalf("receivers remain in the queue: %+v", q.stats)
		}
	}
}

// What a service did not get takes no time of the network, and counts for nobody in the order. So however many
// services are down, the others get theirs at once.
func TestWhatDidNotLeaveTakesNoTime(t *testing.T) {
	for _, step := range []Step{Question, Export} {
		synctest.Test(t, func(t *testing.T) {
			turns := newTurns(processors)
			send := func(organization string, bytes int64) time.Duration {
				started := time.Now()
				if err := turns.Send(t.Context(), organization, step, bytes, false); err != nil {
					t.Error(err)
				}
				return time.Since(started)
			}
			stats := func() QueueDiagnostics { return turns.receivers.sends(step).stats }
			// A hundred megabytes for services that are down take as long as nothing.
			for range 100 {
				if took := send("down", 1e6); took != 0 {
					t.Fatalf("it takes %v", took)
				}
				turns.Unsent("down", step, 1e6)
			}
			if stats().WorkMicros != 0 {
				t.Errorf("they count as %d microseconds", stats().WorkMicros)
			}
			// What did leave counts, and so does everything when nothing comes back.
			send("busy", 1e6)
			turns.Unsent("busy", step, 4e5)
			for _, nothing := range []int64{0, -1e6} {
				turns.Unsent("busy", step, nothing)
			}
			if got, want := time.Duration(stats().WorkMicros)*time.Microsecond, 6e5*byteTime; got.Round(time.Millisecond) != want.Round(time.Millisecond) {
				t.Errorf("600 KB count as %v, want %v", got, want)
			}
			// The one whose service is down still comes before the one that has sent something.
			drainReceivers(turns, time.Second)
			var order []string
			var waits sync.WaitGroup
			var mu sync.Mutex
			for _, organization := range []string{"busy", "down"} {
				waits.Go(func() {
					send(organization, 1e5)
					mu.Lock()
					defer mu.Unlock()
					order = append(order, organization)
				})
				synctest.Wait()
			}
			waits.Wait()
			if !slices.Equal(order, []string{"down", "busy"}) {
				t.Errorf("the order is %v", order)
			}
			// Time that comes back goes at once to whoever waits for it.
			drainReceivers(turns, time.Second)
			waits.Go(func() {
				if took := send("other", 1e5); took != 100*time.Millisecond {
					t.Errorf("it waited %v", took)
				}
			})
			time.Sleep(100 * time.Millisecond)
			turns.Unsent("down", step, 1e7)
			waits.Wait()
			// It is never more than what the network saves of any other time.
			time.Sleep(time.Minute)
			turns.Unsent("down", step, 1e9)
			for _, budget := range turns.receivers.sends(step).budgets {
				if budget.left != budget.most {
					t.Errorf("a budget of at most %v has %v", budget.most, budget.left)
				}
			}
			idleReceivers(t, turns)
		})
	}
}

// What costs nobody anything yet is refused once it has got nothing of the network for five seconds. All
// else waits for as long as its caller, and so does a large question while it goes on.
func TestAQuestionWithoutTheNetworkIsRefused(t *testing.T) {
	type sent struct {
		err  error
		took time.Duration
	}
	send := func(t *testing.T, turns *Turns, organization string, step Step, bytes int64, refusable bool) <-chan sent {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		result, started := make(chan sent, 1), time.Now()
		go func() {
			defer cancel()
			err := turns.Send(ctx, organization, step, bytes, refusable)
			result <- sent{err, time.Since(started)}
		}()
		return result
	}
	near := func(t *testing.T, name string, got sent, err error, took time.Duration) {
		t.Helper()
		if !errors.Is(got.err, err) || got.took < took-4*trafficSlice || got.took > took+4*trafficSlice {
			t.Errorf("%s ended with %v after %v instead of %v after %v", name, got.err, got.took, err, took)
		}
	}
	for name, test := range map[string]func(*testing.T, *Turns){
		"nothing comes": func(t *testing.T, turns *Turns) {
			drainReceivers(turns, time.Hour)
			refusable := send(t, turns, "customer", Question, 1, true)
			answered := send(t, turns, "customer", Question, 1, false)
			export := send(t, turns, "customer", Export, 1, false)
			near(t, "a question about a request", <-refusable, ErrBusy, maxWait)
			near(t, "a question about a response", <-answered, context.DeadlineExceeded, 20*time.Second)
			near(t, "an export", <-export, context.DeadlineExceeded, 20*time.Second)
			if stats := turns.Diagnostics().Receivers; stats.Questions.Refused != 1 || stats.Questions.LastRefusedAt == nil || stats.Exports.Refused != 0 {
				t.Errorf("counted %+v", stats)
			}
		},
		"a large question goes on": func(t *testing.T, turns *Turns) {
			near(t, "it", <-send(t, turns, "customer", Question, 90e6, true), nil, 90e6*byteTime)
		},
		"others come first from some time on": func(t *testing.T, turns *Turns) {
			large := send(t, turns, "customer", Question, 60e6, true)
			time.Sleep(time.Second)
			other := send(t, turns, "other", Question, 45e6, false)
			near(t, "a question that had a second", <-large, ErrBusy, time.Second+maxWait)
			near(t, "the other one", <-other, nil, 45e6*byteTime)
		},
		"others come first for a while": func(t *testing.T, turns *Turns) {
			large := send(t, turns, "customer", Question, 60e6, true)
			time.Sleep(time.Second)
			near(t, "the other one", <-send(t, turns, "other", Question, 27e6, false), nil, 27e6*byteTime)
			near(t, "a question that went on in time", <-large, nil, 87e6*byteTime)
		},
		"the caller leaves": func(t *testing.T, turns *Turns) {
			drainReceivers(turns, time.Hour)
			ctx, leave := context.WithCancel(t.Context())
			left := make(chan error)
			go func() { left <- turns.Send(ctx, "customer", Question, 1, true) }()
			time.Sleep(time.Second)
			leave()
			err := <-left
			time.Sleep(time.Minute)
			if err != context.Canceled || turns.Diagnostics().Receivers.Questions.Refused != 0 {
				t.Errorf("ended with %v", err)
			}
		},
		"the turn comes in the moment of the refusal": func(t *testing.T, turns *Turns) {
			for range 100 {
				drainReceivers(turns, maxWait)
				if got := <-send(t, turns, "customer", Question, 1, true); got.took != maxWait || got.err != nil && got.err != ErrBusy {
					t.Fatalf("ended with %v after %v", got.err, got.took)
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := newTurns(processors)
				drainReceivers(turns, 0)
				test(t, turns)
				idleReceivers(t, turns)
			})
		})
	}
}

// The small requests of an organization do not wait for its large ones, nor does what the provider has
// answered wait for what it has not.
func TestTheOrderInWhichAnOrganizationSends(t *testing.T) {
	type sent struct {
		bytes     int64
		refusable bool
	}
	for _, test := range []struct {
		name      string
		step      Step
		got, want []sent
	}{
		{"questions", Question,
			[]sent{{12e6, true}, {200_000, true}, {200_001, true}, {200_002, true}, {3000, true}, {1e6, false}},
			[]sent{{1e6, false}, {3000, true}, {200_000, true}, {200_001, true}, {200_002, true}, {12e6, true}}},
		{"exports", Export,
			[]sent{{12e6, false}, {200_000, false}, {200_001, false}, {3000, false}},
			[]sent{{3000, false}, {200_000, false}, {200_001, false}, {12e6, false}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := newTurns(processors)
				drainReceivers(turns, 0)
				var waiting sync.WaitGroup
				var mu sync.Mutex
				var came []sent
				started, all := time.Now(), time.Duration(0)
				for _, each := range test.got {
					all += time.Duration(each.bytes) * byteTime
					waiting.Go(func() {
						if err := turns.Send(t.Context(), "customer", test.step, each.bytes, each.refusable); err != nil {
							t.Error(err)
						}
						mu.Lock()
						defer mu.Unlock()
						came = append(came, each)
					})
					synctest.Wait()
				}
				waiting.Wait()
				if took := time.Since(started); !slices.Equal(came, test.want) || took > all || took < all-4*trafficSlice {
					t.Errorf("came as %v in %v instead of %v in %v", came, took, test.want, all)
				}
				idleReceivers(t, turns)
			})
		})
	}
}

// An organization that asks for more than ten times what there is wastes nothing of it: what has begun also
// ends. Only few wait at once.
func TestAnOverloadWastesNothingOfTheNetwork(t *testing.T) {
	const size, every, duration = 8e6, 100 * time.Millisecond, time.Minute
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		drainReceivers(turns, 0)
		var all sync.WaitGroup
		var passed, refused atomic.Int64
		most := 0
		for range int(duration / every) {
			all.Go(func() {
				started := time.Now()
				switch err := turns.Send(t.Context(), "customer", Question, size, true); {
				case err == nil:
					passed.Add(1)
				case errors.Is(err, ErrBusy) && time.Since(started) == maxWait:
					refused.Add(1)
				default:
					t.Errorf("%v after %v", err, time.Since(started))
				}
			})
			time.Sleep(every)
			most = max(most, turns.Diagnostics().Receivers.Questions.Waiting)
		}
		all.Wait()
		// Those that wait at the end get their turns for up to maxWait more.
		fit := int64(duration/byteTime) / size
		if passed.Load() < fit || passed.Load() > fit+int64(maxWait/byteTime)/size+1 || passed.Load()+refused.Load() != int64(duration/every) {
			t.Errorf("%d passed and %d were refused, where %d fit in a minute", passed.Load(), refused.Load(), fit)
		}
		if most > int(maxWait/every)+1 {
			t.Errorf("%d waited at once", most)
		}
		idleReceivers(t, turns)
	})
}

// A service can send an answer a byte at a time. The gateway reads the first bytes as they come, and then those
// that have come together, at most an eighth of the answer's time later. Each answer begins anew, and what has
// come already waits for nothing.
func TestAnAnswerInPiecesTakesFewReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		service := &answering{}
		conn := turns.Receiver(service, "customer", func() {})
		for _, test := range []struct {
			name  string
			bytes int
			every time.Duration // how long each byte takes to come
			reads int           // at most, of 512 bytes
			late  time.Duration
		}{
			{"everything at once", 64 << 10, 0, 128, 0},
			{"a few pieces", promptPieces, time.Second, promptPieces, 0},
			{"a byte every 10 ms", 500, 10 * time.Millisecond, 60, 5 * time.Second / 8},
			{"a few pieces after it", promptPieces, time.Millisecond, promptPieces, 0},
			{"a steady answer", 64 << 10, 10 * time.Microsecond, 250, 656 * time.Millisecond / 8},
			{"a few pieces after that", promptPieces, time.Millisecond, promptPieces, 0},
		} {
			if _, err := conn.Write([]byte("question")); err != nil {
				t.Fatal(err)
			}
			service.answer(bytes.Repeat([]byte(" "), test.bytes), test.every)
			for left := test.bytes; left > 0; {
				n, err := conn.Read(make([]byte, 512))
				if err != nil {
					t.Fatalf("%s: %v", test.name, err)
				}
				left -= n
			}
			if late := time.Since(service.at(test.bytes - 1)); service.reads > test.reads || late > test.late {
				t.Errorf("%s: %d reads, and the end came %v late", test.name, service.reads, late)
			}
		}

		// A connection that closes ends the wait for more pieces.
		service.answer(bytes.Repeat([]byte(" "), 1000), 10*time.Millisecond)
		time.AfterFunc(4*time.Second+time.Millisecond, func() { _ = conn.Close() })
		if _, err := io.Copy(io.Discard, conn); err == nil || time.Since(service.began) != 4*time.Second+time.Millisecond {
			t.Errorf("a closed connection was read until %v after %v", err, time.Since(service.began))
		}
		idleReceivers(t, turns)
	})
}

// Go lets each goroutine that allocates during a garbage collection scan at least 64 KB of the heap first. Thousands
// of answers in pieces allocated a timer for each piece, so every collection held up all other requests until its end.
func TestAPieceOfAnAnswerAllocatesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		service := &answering{}
		conn, piece := turns.Receiver(service, "customer", func() {}), make([]byte, 512)
		service.answer(bytes.Repeat([]byte(" "), 10_000), 10*time.Millisecond)
		read := func() {
			if _, err := conn.Read(piece); err != nil {
				t.Error(err)
			}
		}
		for range promptPieces + 1 {
			read()
		}
		if allocations := testing.AllocsPerRun(20, read); allocations > 0 {
			t.Errorf("a piece of an answer makes %v allocations", allocations)
		}
		idleReceivers(t, turns)
	})
}

// answering is a connection on which an answer comes byte by byte, or all at once.
type answering struct {
	net.Conn
	sent        []byte
	every       time.Duration
	began       time.Time
	read, reads int
}

func (a *answering) answer(sent []byte, every time.Duration) {
	*a = answering{sent: sent, every: every, began: time.Now()}
}

// at is when a byte of the answer comes.
func (a *answering) at(index int) time.Time { return a.began.Add(time.Duration(index) * a.every) }

func (a *answering) Read(data []byte) (int, error) {
	a.reads++
	time.Sleep(time.Until(a.at(a.read)))
	come := len(a.sent)
	if a.every > 0 {
		come = min(come, int(time.Since(a.began)/a.every)+1)
	}
	n := copy(data, a.sent[a.read:come])
	a.read += n
	return n, nil
}

func (a *answering) Write(data []byte) (int, error) { return len(data), nil }
func (a *answering) Close() error                   { return nil }

// records are TLS records that hold bytes together, each some.
func records(bytes, each int) []byte {
	var sent []byte
	for ; bytes > 0; bytes -= each {
		sent = append(sent, 23, 3, 3, byte(each>>8), byte(each))
		sent = append(sent, make([]byte, each)...)
	}
	return sent
}

// A service can send much or many small records. The gateway takes either only as fast as it does from
// all clients together, and reads the same as was sent.
func TestReceiversSendAsTheirTurnComes(t *testing.T) {
	for _, test := range []struct {
		name string
		sent []byte
		want time.Duration
	}{
		{"large records", records(7<<20, 16<<10), 1220 * time.Millisecond},
		// One of the four processors reads what connections send, and each record takes it 20 µs.
		{"small records", records(20_000, 1), 400 * time.Millisecond},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := newTurns(processors)
				service, ended := &answering{}, 0
				service.answer(test.sent, 0)
				conn := turns.Receiver(service, "customer", func() { ended++ })
				drainReceivers(turns, 0)
				drain(turns, 0)
				started := time.Now()
				got := make([]byte, len(test.sent))
				if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, test.sent) {
					t.Fatalf("read something else: %v", err)
				}
				if took := time.Since(started); took < test.want*9/10 || took > test.want*12/10 {
					t.Fatalf("%d bytes took %v instead of %v", len(got), took, test.want)
				}
				_ = conn.Close()
				if ended != 1 {
					t.Fatalf("the end was told %d times", ended)
				}
				idleReceivers(t, turns)
			})
		})
	}
}

// A wait for the network ends with the call that waits, and one for what a service sent with its
// connection.
func TestReceiversWaitNoLongerThanTheirConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		drainReceivers(turns, time.Hour)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		started := time.Now()
		if err := turns.Send(ctx, "customer", Export, 1, false); !errors.Is(err, context.DeadlineExceeded) || time.Since(started) != time.Second {
			t.Fatalf("a call ended with %v after %v", err, time.Since(started))
		}
		near, far := sockets(t)
		conn := turns.Receiver(near, "customer", func() {})
		go func() { _, _ = far.Write(records(100, 100)) }()
		read := make(chan error)
		go func() { _, err := io.Copy(io.Discard, conn); read <- err }()
		synctest.Wait()
		if turns.Diagnostics().Receivers.Answers.Waiting != 1 {
			t.Fatal("the answer does not wait")
		}
		_ = conn.Close()
		if err := <-read; err == nil || time.Since(started) != time.Second {
			t.Fatalf("a closed connection was read until %v after %v", err, time.Since(started))
		}
		idleReceivers(t, turns)
	})
}
