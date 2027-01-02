package ingress

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// drain leaves no time to anybody until some has come back.
func drain(turns *Turns, missing time.Duration) { missingTime(turns, missing, missing) }

// missingTime sets how long it takes until there is time that a queue is sure of, and until there is
// some that the others leave.
func missingTime(turns *Turns, own, all time.Duration) {
	turns.mu.Lock()
	defer turns.mu.Unlock()
	for _, q := range []*queue{&turns.reading.customers, &turns.reading.strangers, &turns.reading.arrivals} {
		last := len(q.budgets) - 1
		for _, budget := range q.budgets[:last] {
			budget.miss(own)
		}
		q.budgets[last].miss(all)
	}
}

func (b *budget) miss(missing time.Duration) {
	b.left, b.at = -time.Duration(float64(missing)*b.rate), time.Now()
}

// drainNetwork leaves strangers no time on the network until some has come back.
func drainNetwork(turns *Turns, missing time.Duration) {
	turns.mu.Lock()
	defer turns.mu.Unlock()
	for _, q := range []*queue{&turns.traffic.greetings, &turns.traffic.answers} {
		for _, budget := range q.budgets {
			budget.miss(missing)
		}
	}
}

// Clients that want more than there is get a quarter of the processors together, customers and
// strangers half of that each, and new connections of strangers half of theirs. What one leaves goes
// to the others, and whoever stays within what it is sure of never waits.
func TestClientsShareTheTimeForReading(t *testing.T) {
	const everything, clients, duration = 10.0, 20, 3 * time.Second
	// What customers send, what strangers send and their new connections, in processors.
	type each [3]float64
	for _, test := range []struct {
		name      string
		want, get each
		wait      [3]bool
	}{
		{"all want everything", each{everything, everything, everything}, each{0.5, 0.25, 0.25}, [3]bool{true, true, true}},
		{"customers alone", each{everything, 0, 0}, each{1, 0, 0}, [3]bool{true, false, false}},
		{"strangers alone", each{0, everything, everything}, each{0, 0.5, 0.5}, [3]bool{false, true, true}},
		{"new connections alone", each{0, 0, everything}, each{0, 0, 1}, [3]bool{false, false, true}},
		{"a flood of new connections", each{0.1, 0.2, everything}, each{0.1, 0.2, 0.7}, [3]bool{false, false, true}},
		{"a flood of what strangers send", each{0.1, everything, 0.2}, each{0.1, 0.7, 0.2}, [3]bool{false, true, false}},
		{"a flood of a customer's", each{everything, 0.2, 0.2}, each{0.6, 0.2, 0.2}, [3]bool{true, false, false}},
		{"no new connections in a flood of a customer's", each{everything, 0.45, 0}, each{0.55, 0.45, 0}, [3]bool{true, false, false}},
		{"no new connections and all others want everything", each{everything, everything, 0}, each{0.5, 0.5, 0}, [3]bool{true, true, false}},
		{"enough for all", each{0.45, 0.2, 0.2}, each{0.45, 0.2, 0.2}, [3]bool{false, false, false}},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := newTurns(processors)
				ctx, stop := context.WithTimeout(t.Context(), duration)
				defer stop()
				var got [3]atomic.Int64
				for kind, want := range test.want {
					if want == 0 {
						continue
					}
					const work = 90 * time.Microsecond // more than three slices and less than four
					pause := time.Duration(clients * float64(work) / want)
					for i := range clients {
						client, step := stranger(i), []Step{message, message, connection}[kind]
						if kind == 0 {
							client = Payer(string(rune('a' + i)))
						}
						go func() {
							for next := time.Now(); ctx.Err() == nil; {
								if turns.read(ctx, Caller{Client: client}, step, work) == nil {
									got[kind].Add(int64(work))
								}
								next = next.Add(pause)
								time.Sleep(time.Until(next))
							}
						}()
					}
				}
				<-ctx.Done()
				synctest.Wait()
				stats := turns.Diagnostics().Reading
				for kind, queue := range []QueueDiagnostics{stats.Customers, stats.Strangers, stats.Arrivals} {
					if share := time.Duration(got[kind].Load()).Seconds() / duration.Seconds(); share < test.get[kind]-0.015 || share > test.get[kind]+0.015 {
						t.Errorf("kind %d got %.3f of a processor instead of %.2f", kind, share, test.get[kind])
					}
					if (queue.Waited > 0) != test.wait[kind] {
						t.Errorf("kind %d: %+v", kind, queue)
					}
				}
				time.Sleep(time.Second)
				idle(t, turns)
			})
		})
	}
}

// After any time without work there is enough for a short burst, and no more.
func TestTimeForReadingIsNotSavedUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		time.Sleep(time.Hour)
		started := time.Now()
		var burst time.Duration
		for i := range 10_000 {
			if err := turns.read(t.Context(), Caller{Client: stranger(i)}, message, slice); err != nil {
				t.Fatal(err)
			}
			if time.Since(started) > 0 {
				break
			}
			burst += slice
		}
		if burst < saved || burst > saved+slice {
			t.Fatalf("strangers got %v at once", burst)
		}
		// Customers have a burst of their own.
		started = time.Now()
		for range saved / slice {
			if err := turns.read(t.Context(), Caller{Client: Payer("customer")}, paidMessage, slice); err != nil || time.Since(started) > 0 {
				t.Fatal(err, time.Since(started))
			}
		}
	})
}

// Once the wait for a budget is over there is time, however fast it comes back. A timer that fires
// too early would fire again at once, over and over.
func TestAWaitEndsWhenTimeHasComeBack(t *testing.T) {
	now := time.Now()
	for _, rate := range []float64{1. / 8, 1. / 3, 1, 3, 64} {
		for missing := range time.Duration(200) {
			for _, leaves := range []time.Duration{0, time.Millisecond} {
				own := &budget{rate: rate / 1000, left: -time.Second, at: now} // has time much later
				shared := &budget{rate: rate, most: time.Second, left: leaves - missing, at: now}
				q := queue{budgets: []*budget{own, shared}, leaves: leaves}
				wait := q.until(now)
				shared.refill(now.Add(wait))
				if left := q.left(1); left < 0 || float64(left) > rate {
					t.Fatalf("%v is left %v after %d was missing at a rate of %v", left, wait, missing, rate)
				}
			}
		}
	}
}

// Whoever needs much time gets it in slices, so somebody with less recent work who comes later does
// not wait for all of it.
func TestLongWorkDoesNotHoldOthersUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		drain(turns, 0)
		started := time.Now()
		var long, short time.Duration
		go func() {
			_ = turns.read(t.Context(), Caller{Client: stranger(1)}, message, 50*time.Millisecond)
			long = time.Since(started)
		}()
		time.Sleep(10 * time.Millisecond)
		go func() {
			_ = turns.read(t.Context(), Caller{Client: stranger(2)}, message, 2*slice)
			short = time.Since(started) - 10*time.Millisecond
		}()
		time.Sleep(time.Second)
		synctest.Wait()
		if short > 4*slice || long < 45*time.Millisecond || long > 55*time.Millisecond {
			t.Fatalf("a short piece of work took %v, and a long one %v", short, long)
		}
		idle(t, turns)
	})
}

// Somebody with little recent work beside a client with much does not wait at all, unless they too take
// more at once than anybody can save.
func TestALightClientDoesNotWaitBesideAHeavyOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		started := time.Now()
		ctx, stop := context.WithCancel(t.Context())
		result := make(chan error)
		go func() { result <- turns.read(ctx, Caller{Client: Payer("heavy")}, paidMessage, time.Hour) }()
		time.Sleep(time.Second)
		var got time.Duration
		light := func() (waited time.Duration) {
			before := time.Now()
			if err := turns.read(t.Context(), Caller{Client: Payer("light")}, paidMessage, slice); err != nil {
				t.Fatal(err)
			}
			got += slice
			return time.Since(before)
		}
		// It takes all that customers are sure of, and the heavy one gets what strangers leave.
		for range 10_000 {
			if waited := light(); waited != 0 {
				t.Fatalf("waited %v after %v", waited, got)
			}
			time.Sleep(2 * slice)
		}
		before := got
		for light() == 0 {
		}
		if burst := got - before; burst < saved || burst > saved+3*slice {
			t.Fatalf("got %v at once", burst)
		}
		turns.mu.Lock()
		heavy := time.Hour - turns.reading.customers.first().needs
		turns.mu.Unlock()
		if all := got + heavy - time.Since(started); all < saved || all > 2*saved+3*slice {
			t.Fatalf("both got %v more than came back", all)
		}
		stop()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		idle(t, turns)
	})
}

// In a flood of new clients nobody comes before all that wait, so none of them gets time that has not
// come back yet.
func TestAFloodOfNewClientsBorrowsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		drain(turns, 0)
		started := time.Now()
		var clients sync.WaitGroup
		for i := range 1000 {
			clients.Go(func() { _ = turns.read(t.Context(), Caller{Client: stranger(i)}, message, slice) })
		}
		clients.Wait()
		if elapsed := time.Since(started); elapsed < 998*slice || elapsed > 1002*slice {
			t.Fatalf("a thousand clients got their time in %v", elapsed)
		}
		idle(t, turns)
	})
}

// Those that join a queue neither put off the turn of those that wait nor take it, even in the
// moment in which it comes.
func TestNewcomersDoNotPutOffATurn(t *testing.T) {
	const soon, late = 500 * time.Microsecond, 10 * time.Millisecond
	for name, missing := range map[string][2]time.Duration{"its own time": {soon, late}, "time that others leave": {late, soon}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := newTurns(processors)
				// The newcomers have had more work, so they come after the one that waits.
				worked := func(client Client) Client {
					turns.mu.Lock()
					defer turns.mu.Unlock()
					turns.count(&turns.reading.strangers, clientStep{client, message}, time.Second, time.Now())
					return client
				}
				missingTime(turns, missing[0], missing[1])
				started := time.Now()
				first := make(chan time.Duration, 1)
				go func() {
					_ = turns.read(t.Context(), Caller{Client: stranger(1)}, message, slice)
					first <- time.Since(started)
				}()
				synctest.Wait()
				for i := range 1000 {
					go turns.read(t.Context(), Caller{Client: worked(stranger(1000 + i))}, message, slice)
					time.Sleep(time.Microsecond)
				}
				if waited := <-first; waited > soon+time.Microsecond {
					t.Fatalf("waited %v", waited)
				}
				time.Sleep(time.Second)
				idle(t, turns)

				// The time is there, but the timer that gives it away has not run yet.
				drain(turns, time.Millisecond)
				go turns.read(t.Context(), Caller{Client: stranger(1)}, message, slice)
				synctest.Wait()
				drain(turns, 0)
				go turns.read(t.Context(), Caller{Client: worked(stranger(2))}, message, slice)
				synctest.Wait()
				if got := turns.Diagnostics().Reading.Strangers.Waiting; got != 2 {
					t.Fatal("a newcomer took the turn of the one that waited")
				}
				time.Sleep(time.Second)
				idle(t, turns)
			})
		})
	}
}

func TestAReaderThatLeavesTakesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		drain(turns, time.Second)
		gone := errors.New("gone")
		ctx, leave := context.WithCancelCause(t.Context())
		result := make(chan error, 1)
		go func() { result <- turns.read(ctx, Caller{Client: stranger(1)}, message, time.Hour) }()
		synctest.Wait()
		if got := turns.Diagnostics().Reading.Strangers; got.Waiting != 1 || got.Waited != 1 {
			t.Fatalf("%+v", got)
		}
		leave(gone)
		if err := <-result; err != gone {
			t.Fatal(err)
		}
		idle(t, turns)
		started := time.Now()
		if err := turns.read(t.Context(), Caller{Client: stranger(2)}, message, slice); err != nil || time.Since(started) > time.Second+slice {
			t.Fatal(err, time.Since(started))
		}
	})
}

// Many connections take time, wait and close at the same moment, on a real clock.
func TestTheTimeForReadingHoldsUnderContention(t *testing.T) {
	turns := newTurns(processors)
	const duration = 500 * time.Millisecond
	started := time.Now()
	var got atomic.Int64
	var clients sync.WaitGroup
	for worker := range 64 {
		clients.Go(func() {
			// Whoever asks for more than there is leaves, however fast the machine is.
			ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
			if turns.read(ctx, Caller{Client: stranger(100 + worker)}, message, time.Hour) == nil {
				t.Error("a client got an hour")
			}
			cancel()
			random := rand.New(rand.NewPCG(1, uint64(worker)))
			for time.Since(started) < duration {
				client := stranger(random.IntN(40))
				if random.IntN(2) == 0 {
					client = Payer(string(rune('a' + random.IntN(40))))
				}
				work := time.Duration(random.IntN(int(100 * time.Microsecond)))
				ctx, cancel := context.WithTimeout(t.Context(), time.Duration(random.IntN(int(5*time.Millisecond))))
				if turns.read(ctx, Caller{Client: client}, message, work) == nil {
					got.Add(int64(work))
				}
				cancel()
			}
		})
	}
	clients.Wait()
	elapsed := time.Since(started)
	idle(t, turns)
	// Customers and strangers have saved up a burst each.
	if most := elapsed + 2*saved + 2*slice; time.Duration(got.Load()) > most || got.Load() < int64(elapsed)/4 {
		t.Fatalf("clients got %v in %v", time.Duration(got.Load()), elapsed)
	}
}

// However many handshakes strangers begin, the answers that others wait for get half of the network's
// time for strangers, and the other way round. Alone, each gets all of it.
func TestHandshakesAndAnswersShareTheNetwork(t *testing.T) {
	const bytes = 6000 // a millisecond
	for _, flood := range []Step{greeting, answer} {
		synctest.Test(t, func(t *testing.T) {
			turns := newTurns(processors)
			other := greeting + answer - flood
			sent := make(map[Step]int)
			send := func(step Step, clients int) {
				for i := range clients {
					go func() {
						for turns.carry(t.Context(), Caller{Client: stranger(i)}, step, bytes) == nil {
							turns.mu.Lock()
							sent[step]++
							turns.mu.Unlock()
						}
					}()
				}
				time.Sleep(time.Second) // which also uses what was saved
			}
			inASecond := func() (ofFlood, ofOther int) {
				turns.mu.Lock()
				clear(sent)
				turns.mu.Unlock()
				time.Sleep(time.Second)
				turns.mu.Lock()
				defer turns.mu.Unlock()
				return sent[flood], sent[other]
			}
			send(flood, 1000)
			alone, _ := inASecond()
			send(other, 1)
			ofFlood, ofOther := inASecond()
			if alone < 995 || alone > 1005 || ofFlood < 495 || ofFlood > 505 || ofOther < 495 || ofOther > 505 {
				t.Errorf("of a flood of step %d, %d a second got through alone, and %d beside %d others", flood, alone, ofFlood, ofOther)
			}
		})
	}
}
