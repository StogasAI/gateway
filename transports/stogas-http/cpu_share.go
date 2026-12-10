package stogashttp

import (
	"errors"
	"math"
	"runtime"
	"runtime/metrics"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
)

// cpuShare shares the guest's CPU between organizations while the guest has
// less CPU than its requests ask for. A request is bounded and an
// organization's request rate is bounded, but their product is more CPU than a
// guest has, so one organization at its allowed rate with the heaviest allowed
// requests could slow every other organization on the guest.
//
// The step does nothing while goroutines start on time: it admits every
// request and keeps counters. While the Go scheduler is delayed, it bounds how
// many requests prepare at once and admits waiting requests in the order of
// their organization's recent work, least first, as CockroachDB's admission
// control orders tenants and Kubernetes API Priority and Fairness orders
// flows. No organization has a quota, and one that is alone uses the whole
// guest. A request that the step admitted is never paused.
type cpuShare struct {
	mu   sync.Mutex
	orgs map[string]*orgShare
	// limit is the most requests that prepare at once, and zero while the
	// scheduler is not delayed.
	limit   int
	working int
	waiting int
	// calm counts samples in a row without delay, and delayed those with it.
	calm    int
	delayed int
	procs   int
	// delay is the last sample, for diagnostics.
	delay time.Duration
	stats cpuShareCounts
	// top and topShare are the organization with the most recent work when
	// the step last ended, and its part of all work.
	top      string
	topShare float64
}

type cpuShareCounts struct {
	Waited  uint64 `json:"waited"`
	Refused uint64 `json:"refused"`
	// QueueFull and TimedOut count the refusals of a full organization queue and of a wait that
	// reached shareMaxWait. The other refusals came at once, for a wait that could not end in time.
	QueueFull uint64 `json:"queueFull"`
	TimedOut  uint64 `json:"timedOut"`
	// WaitMicros adds up the waits of the requests that waited and were admitted.
	WaitMicros uint64 `json:"waitMicros"`
	// Engaged counts the times that the scheduler's delay started the step, and EngagedMillis
	// how long the step ran.
	Engaged       uint64 `json:"engaged"`
	EngagedMillis uint64 `json:"engagedMillis"`
	// LastRefusedAt is the latest refusal. Refusals that keep coming mean the guest is short of
	// CPU for longer than one organization's burst, which the monitor warns on.
	LastRefusedAt *time.Time `json:"lastRefusedAt,omitempty"`
}

type orgShare struct {
	// use is the organization's recent work in seconds, halved every
	// shareHalfLife, so an organization that stops is equal again soon.
	use float64
	at  time.Time
	// mean is the smoothed work of one of its requests, which stands for the
	// requests that still prepare and have reported nothing.
	mean    float64
	working int
	queue   []*shareWaiter
}

type shareWaiter struct {
	ready    chan struct{}
	admitted bool
	since    time.Time
}

const (
	shareSampleEvery = 100 * time.Millisecond
	// shareDelayLimit is the 99th percentile of the time that runnable
	// goroutines wait for a processor, over one sample, from which the guest
	// counts as short of CPU. Go lets a goroutine run for 10 ms before another
	// takes its processor, so the tail passes this limit as soon as goroutines
	// queue for processors, and stays far under it while processors are free.
	shareDelayLimit = 5 * time.Millisecond
	shareHalfLife   = 5 * time.Second
	// shareMaxWait is how long a request waits for its turn. It is twice the
	// longest preparation, preset redaction of the largest request at about
	// 2.5 seconds, so a request of an organization that used little gets the
	// next free place even while every place holds such a preparation. A
	// longer wait outlasts what a caller expects before the first byte, and
	// the refusal tells its SDK to send again.
	shareMaxWait = 5 * time.Second
	// shareOrgQueue bounds the waiting requests of one organization, each of
	// which holds its admitted body.
	shareOrgQueue = 128
	// shareCalmSamples is how many samples without delay end the step.
	shareCalmSamples = 20
)

// errCPUShare refuses a request that waited too long for its turn, or whose
// organization already queues more than can start in that time.
var errCPUShare = errors.New("gateway CPU is shared between organizations")

func newCPUShare() *cpuShare {
	return &cpuShare{orgs: make(map[string]*orgShare), procs: runtime.GOMAXPROCS(0)}
}

// shareTicket is one admitted request's place among the requests that prepare.
type shareTicket struct {
	share *cpuShare
	org   string
	work  time.Duration
	left  bool
}

// enter admits a request of org, at once while the guest has CPU and in its
// organization's turn otherwise. gone ends the wait of a caller that left. A
// request without an organization, such as Control's own checks, is not
// counted.
func (c *cpuShare) enter(org string, gone <-chan struct{}) (*shareTicket, error) {
	if c == nil || org == "" {
		return nil, nil
	}
	ticket := &shareTicket{share: c, org: org}
	c.mu.Lock()
	o := c.org(org)
	if c.limit == 0 || c.waiting == 0 && c.working < c.limit {
		c.working++
		o.working++
		c.mu.Unlock()
		return ticket, nil
	}
	// A request that could not start within shareMaxWait even if its
	// organization took every place is refused now rather than when its wait
	// ends, so it holds no body while it waits. Once the requests ahead of it
	// fill the places, each place frees after about one of their preparations.
	if full := len(o.queue) >= shareOrgQueue; full ||
		float64(len(o.queue)-c.limit)*o.mean >= shareMaxWait.Seconds()*float64(c.limit) {
		if full {
			c.stats.QueueFull++
		}
		c.refused()
		c.mu.Unlock()
		return nil, errCPUShare
	}
	waiter := &shareWaiter{ready: make(chan struct{}), since: time.Now()}
	o.queue = append(o.queue, waiter)
	c.waiting++
	c.stats.Waited++
	c.mu.Unlock()

	timer := time.NewTimer(shareMaxWait)
	defer timer.Stop()
	var err error
	select {
	case <-waiter.ready:
		return ticket, nil
	case <-timer.C:
		err = errCPUShare
	case <-gone:
		err = errRequestLeft
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if waiter.admitted {
		return ticket, nil
	}
	for index, queued := range o.queue {
		if queued == waiter {
			o.queue = append(o.queue[:index], o.queue[index+1:]...)
			break
		}
	}
	c.waiting--
	if err == errCPUShare {
		c.stats.TimedOut++
		c.refused()
	}
	return nil, err
}

func (c *cpuShare) refused() {
	now := time.Now()
	c.stats.Refused++
	c.stats.LastRefusedAt = &now
}

// errRequestLeft ends the wait of a request whose caller left.
var errRequestLeft = errors.New("caller left")

// charge adds work that the request did to its organization's use.
func (t *shareTicket) charge(work time.Duration) {
	if t == nil || work <= 0 {
		return
	}
	c := t.share
	c.mu.Lock()
	defer c.mu.Unlock()
	o := c.org(t.org)
	o.use = o.decayed(time.Now()) + work.Seconds()
	if !t.left {
		t.work += work
	}
}

// chargeSince adds the time since started as work.
func (t *shareTicket) chargeSince(started time.Time) { t.charge(time.Since(started)) }

// leave ends the request's first preparation, which frees its place.
func (t *shareTicket) leave() {
	if t == nil {
		return
	}
	c := t.share
	c.mu.Lock()
	defer c.mu.Unlock()
	if t.left {
		return
	}
	t.left = true
	o := c.org(t.org)
	o.working--
	c.working--
	// A quarter of each new value keeps the mean close to the last few requests.
	o.mean += (t.work.Seconds() - o.mean) / 4
	c.release()
}

func (c *cpuShare) org(id string) *orgShare {
	o := c.orgs[id]
	if o == nil {
		o = &orgShare{at: time.Now()}
		c.orgs[id] = o
	}
	return o
}

func (o *orgShare) decayed(now time.Time) float64 {
	if elapsed := now.Sub(o.at); elapsed > 0 {
		o.use *= math.Exp2(-elapsed.Seconds() / shareHalfLife.Seconds())
		o.at = now
	}
	return o.use
}

// release admits waiting requests while places are free: first the request of
// the organization with the least recent work, counting what its preparing
// requests are expected to add, and within an organization the oldest.
func (c *cpuShare) release() {
	now := time.Now()
	for c.waiting > 0 && (c.limit == 0 || c.working < c.limit) {
		var next *orgShare
		var least float64
		var name string
		for id, o := range c.orgs {
			if len(o.queue) == 0 {
				continue
			}
			weight := o.decayed(now) + float64(o.working)*o.mean
			if next == nil || weight < least || weight == least && id < name {
				next, least, name = o, weight, id
			}
		}
		waiter := next.queue[0]
		next.queue = next.queue[1:]
		waiter.admitted = true
		c.stats.WaitMicros += uint64(max(0, now.Sub(waiter.since).Microseconds()))
		next.working++
		c.working++
		c.waiting--
		close(waiter.ready)
	}
}

// observe takes one sample of the scheduler's delay. Two delayed samples in a
// row start the step with as many places as requests prepare then, and at
// least one for each processor. Each further delayed sample takes an eighth
// of the places, down to one, and each sample without delay adds a quarter
// while the limit holds requests back. Places that no request uses limit
// nothing: a limit that grew past them would take seconds of delayed samples
// to come back down, and would grow without end while single delayed samples
// keep the step from ending. Twenty samples without delay end the step once
// no request waits.
func (c *cpuShare) observe(delay time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.delay = delay
	switch {
	case delay >= shareDelayLimit:
		c.calm = 0
		c.delayed++
		switch {
		case c.limit > 0:
			c.limit = max(1, c.limit-max(1, c.limit/8))
		// One delayed sample can be a garbage collection, so the second starts the step.
		case c.delayed >= 2:
			c.limit = max(c.procs, c.working)
			c.stats.Engaged++
		}
	default:
		c.delayed = 0
		if c.limit > 0 {
			c.calm++
			if c.waiting > 0 || c.working >= c.limit {
				c.limit += max(1, c.limit/4)
			}
			if c.calm >= shareCalmSamples && c.waiting == 0 {
				c.top, c.topShare = c.topOrganization(time.Now())
				c.limit = 0
			}
		}
	}
	if c.limit > 0 {
		c.stats.EngagedMillis += uint64(shareSampleEvery / time.Millisecond)
	}
	c.release()
	now := time.Now()
	for id, o := range c.orgs {
		if o.working == 0 && len(o.queue) == 0 && o.decayed(now) < 0.001 {
			delete(c.orgs, id)
		}
	}
}

// run samples the scheduler's delay until stop closes.
func (c *cpuShare) run(stop <-chan struct{}) {
	if c == nil {
		return
	}
	ticker := time.NewTicker(shareSampleEvery)
	defer ticker.Stop()
	var delay schedulerDelay
	delay.read()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			c.observe(delay.read())
		}
	}
}

type cpuShareDiagnostics struct {
	cpuShareCounts
	// Limit is the most requests that prepare at once, and zero while the
	// scheduler is not delayed.
	Limit                int    `json:"limit"`
	Working              int    `json:"working"`
	Waiting              int    `json:"waiting"`
	SchedulerDelayMicros uint64 `json:"schedulerDelayMicros"`
	// TopOrganization has the most recent work while the step is engaged, or
	// had it when the step last ended, and TopShare is its part of all
	// organizations' recent work. A monitor that reads after a short step
	// still learns whose work it shared.
	TopOrganization string  `json:"topOrganization,omitempty"`
	TopShare        float64 `json:"topShare,omitempty"`
}

func (c *cpuShare) diagnostics() cpuShareDiagnostics {
	if c == nil {
		return cpuShareDiagnostics{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := cpuShareDiagnostics{cpuShareCounts: c.stats, Limit: c.limit, Working: c.working, Waiting: c.waiting,
		SchedulerDelayMicros: uint64(max(0, c.delay.Microseconds())), TopOrganization: c.top, TopShare: c.topShare}
	if c.limit > 0 {
		out.TopOrganization, out.TopShare = c.topOrganization(time.Now())
	}
	return out
}

// topOrganization returns the organization with the most recent work and its
// part of all organizations' recent work.
func (c *cpuShare) topOrganization(now time.Time) (string, float64) {
	var total, most float64
	var top string
	for id, o := range c.orgs {
		use := o.decayed(now)
		total += use
		if use > most || use == most && id < top {
			most, top = use, id
		}
	}
	if total == 0 {
		return top, 0
	}
	return top, most / total
}

// schedulerDelay reads how long runnable goroutines waited for a processor
// since the last read. CPU use does not show a shortage: a guest at full CPU
// whose goroutines start at once serves everyone in time.
type schedulerDelay struct {
	sample [1]metrics.Sample
	counts []uint64
}

// read returns the 99th percentile of the delays since the last read, or zero
// when no goroutine was scheduled.
func (s *schedulerDelay) read() time.Duration {
	s.sample[0].Name = "/sched/latencies:seconds"
	metrics.Read(s.sample[:])
	if s.sample[0].Value.Kind() != metrics.KindFloat64Histogram {
		return 0
	}
	histogram := s.sample[0].Value.Float64Histogram()
	if len(s.counts) != len(histogram.Counts) {
		s.counts = make([]uint64, len(histogram.Counts))
	}
	var total uint64
	for index, count := range histogram.Counts {
		total += count - s.counts[index]
	}
	var delay time.Duration
	var seen uint64
	found := false
	for index, count := range histogram.Counts {
		seen += count - s.counts[index]
		s.counts[index] = count
		// The bucket that holds the percentile gives its lower bound, since
		// the last bucket has no upper one.
		if !found && total > 0 && seen*100 >= total*99 {
			found = true
			if bound := histogram.Buckets[index]; !math.IsInf(bound, 0) && bound > 0 {
				delay = time.Duration(bound * float64(time.Second))
			}
		}
	}
	return delay
}

// enterShare gives a request its place among the requests that prepare, or
// writes the refusal of a request whose organization holds more than its part
// of the guest's request memory or that waited too long for its turn. It
// reports false after it has written the response.
func (s *Server) enterShare(ctx *requestContext, organization string) (*shareTicket, bool) {
	if !s.memory.admitOrganization(ctx.memory, organization) {
		s.writeBillingError(ctx, billing.RateLimited(time.Second))
		return nil, false
	}
	ticket, err := s.share.enter(organization, ctx.request.Context().Done())
	if err != nil {
		s.writeBillingError(ctx, billing.RateLimited(time.Second))
		return nil, false
	}
	return ticket, true
}

// beginWork times one preparation of a request and adds it to its
// organization's use.
func (s *Server) beginWork(ticket *shareTicket, inputBytes int) func() {
	started := time.Now()
	finish := s.preprocessing.begin(inputBytes)
	return sync.OnceFunc(func() {
		finish()
		ticket.charge(time.Since(started))
	})
}
