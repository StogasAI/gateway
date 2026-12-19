package stogashttp

import (
	"context"
	"errors"
	"math"
	"math/bits"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
)

// cpuShare decides which requests prepare at once. One large request keeps a
// processor busy for up to a second, and an organization may send hundreds a
// second, so without it one organization could slow every stream and every
// other organization on the guest.
//
// A request prepares from when its body has arrived until its provider call
// starts. Preparations have places for three quarters of the processors. The
// rest serves the streams, handshakes and database calls that run beside them,
// and garbage collection, for which Go takes a quarter of the processors while
// it runs. A request keeps its place for a turn at a time. After each turn the
// place goes to whichever request comes first:
//
//   - The organization with the least recent work comes first, as CockroachDB's
//     admission control orders tenants and Kubernetes API Priority and Fairness
//     orders flows. No organization has a quota, and one that is alone takes
//     every place.
//   - Within an organization, smaller requests come first and then older ones,
//     so a batch of large prompts does not hold up the small requests of the
//     same organization.
//
// A request whose organization runs none of its size or smaller starts at once,
// beside the places. So the requests of an organization wait for nobody while
// they come one at a time, and a small one never waits for a large one to end.
//
// Only work on the guest's processors holds a place. A request gives its place
// back before it waits for the database, a provider or its caller.
//
// A dashboard session or a workload stands for its organization until the
// database has named it.
type cpuShare struct {
	mu sync.Mutex
	// places is how many requests prepare at once, and beside how many more may
	// start at once beside them.
	places, beside int
	// readers is how many PDF readers run at once. Each takes a processor, and
	// up to 1 GiB outside the gateway's own memory.
	readers int
	orgs    map[string]*orgShare
	// queued are the organizations that have waiting requests.
	queued map[string]*orgShare
	// working counts the requests that have a place, and reading those of them
	// whose PDF is being read. waiting and readersWaiting count the requests
	// that wait for a place and for a PDF reader.
	working, reading, waiting, readersWaiting int
	// contended tells running requests without the lock that one waits, or that
	// more run than there are places.
	contended atomic.Bool
	swept     time.Time
	stats     cpuShareCounts
}

// shareClasses is how many sizes of request an organization's queue tells
// apart: under 64 KiB, and then each up to four times the last.
const shareClasses = 8

type orgShare struct {
	name string
	// use orders the organizations: recent work in seconds, halved every
	// shareHalfLife. minute is the same work halved every minute, which tells an
	// operator who keeps the guest busy.
	use, minute float64
	at          time.Time
	// mean is the smoothed work of one preparation of each class, which tells
	// how long the ones that wait will take.
	mean [shareClasses]float64
	// working counts the requests of each class that have a place.
	working [shareClasses]int
	// queue holds the waiting requests, the one that comes first in front.
	queue []*shareTicket
}

// shareTicket is one request's place among the requests that prepare. Only the
// goroutine that prepares the request calls its methods. A request without an
// organization, such as Control's own checks, has none and never waits.
type shareTicket struct {
	share *cpuShare
	ctx   *requestContext
	org   string
	// class and arrived order the requests of one organization.
	class   int
	arrived time.Time
	// since is when the turn or the wait began, and work what the preparation
	// did before this turn.
	since time.Time
	work  time.Duration
	holds bool
	// fresh marks a preparation that has had no turn, and reads one that waits
	// for a PDF reader. ready closes when a waiting request gets its place.
	fresh, reads bool
	ready        chan struct{}
}

const (
	// shareTurn is as long as Go lets a goroutine run before another takes its
	// processor.
	shareTurn = 10 * time.Millisecond
	// shareHalfLife forgets an organization's work. A newcomer comes before one
	// that has been busy until their recent work is equal, which takes about
	// this long, so a longer memory would hold up the busy one for as long.
	shareHalfLife = time.Second
	// shareMaxWait is how long a request waits to start. Common proxies wait 60
	// seconds for the first byte of a response, and most of them belong to the
	// provider.
	shareMaxWait = 20 * time.Second
	// shareReaderWait is how long a PDF waits for a reader: as long as a file
	// that is being read may take, so an organization whose PDF comes next gets
	// a reader however slow the files of the others are.
	shareReaderWait = inputfiles.PDFMaxTime
)

// errCPUShare refuses a request that cannot start within shareMaxWait.
var errCPUShare = errors.New("gateway CPU is shared between organizations")

func newCPUShare() *cpuShare {
	procs := runtime.GOMAXPROCS(0)
	return &cpuShare{orgs: make(map[string]*orgShare), queued: make(map[string]*orgShare),
		places: max(1, procs*3/4), beside: procs, readers: max(1, procs/2)}
}

// shareClass is the class of a request whose body has bytes.
func shareClass(bytes int) int {
	return min(shareClasses-1, (bits.Len(uint(bytes)>>16)+1)/2)
}

// enter waits for the place of a request's first preparation.
func (c *cpuShare) enter(ctx *requestContext, org string) (*shareTicket, error) {
	if c == nil || org == "" {
		return nil, nil
	}
	now := time.Now()
	t := &shareTicket{share: c, ctx: ctx, org: org, class: shareClass(len(ctx.body)), arrived: now, fresh: true}
	c.mu.Lock()
	c.sweep(now)
	o := c.org(org, now)
	// A request whose organization has more work ahead of it than every place
	// does in shareMaxWait is refused now rather than when its wait ends, so it
	// holds no body while it waits.
	var ahead float64
	for _, other := range o.queue[:o.position(t)] {
		ahead += o.mean[other.class]
	}
	if ahead >= shareMaxWait.Seconds()*float64(c.places) {
		c.refuse(org, now)
		c.mu.Unlock()
		return nil, errCPUShare
	}
	if err := t.wait(o, shareMaxWait); err != nil {
		return nil, err
	}
	return t, nil
}

// resume waits for the place of later work, such as the preparation of a
// fallback. The request was admitted, so nothing but its caller or its own time
// limit ends the wait.
func (t *shareTicket) resume() error {
	if t == nil || t.holds {
		return nil
	}
	t.share.mu.Lock()
	t.fresh = true
	return t.wait(t.share.org(t.org, time.Now()), 0)
}

// pause ends the request's turn once it has lasted shareTurn and another
// request comes first, and returns when the next turn begins. A preparation
// calls it between its steps, where it holds nothing that another request waits
// for, and ends when pause returns an error, such as when its caller left.
func (t *shareTicket) pause() error {
	if t == nil || !t.holds {
		return nil
	}
	if t.ctx.request.Context().Err() != nil {
		return context.Canceled
	}
	c := t.share
	if !c.contended.Load() || time.Since(t.since) < shareTurn {
		return nil
	}
	c.mu.Lock()
	now := time.Now()
	o := c.org(t.org, now)
	t.charged(o, now)
	if c.working <= c.places && !c.preceded(o, t) {
		c.mu.Unlock()
		return nil
	}
	c.stats.Turns++
	t.free(o)
	return t.wait(o, 0)
}

// read runs do, which waits for a separate program to read a PDF, once a reader
// is free. The program works in the request's place.
func (t *shareTicket) read(do func()) error {
	if t == nil {
		do()
		return nil
	}
	c := t.share
	c.mu.Lock()
	now := time.Now()
	o := c.org(t.org, now)
	t.charged(o, now)
	t.free(o)
	t.reads = true
	err := t.wait(o, shareReaderWait)
	t.reads = false
	if err != nil {
		return err
	}
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		now := time.Now()
		t.charged(c.org(t.org, now), now)
		c.reading--
		c.release(now)
	}()
	do()
	return nil
}

// leave ends the current preparation and frees its place.
func (t *shareTicket) leave() {
	if t == nil || !t.holds {
		return
	}
	c := t.share
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	o := c.org(t.org, now)
	t.charged(o, now)
	t.free(o)
	// A quarter of each new value keeps the mean close to the last few.
	if mean := &o.mean[t.class]; *mean == 0 {
		*mean = t.work.Seconds()
	} else {
		*mean += (t.work.Seconds() - *mean) / 4
	}
	t.work = 0
	c.release(now)
}

// outside runs wait, which waits for something other than a processor, without
// the request's place.
func (t *shareTicket) outside(wait func() error) error {
	if t == nil || !t.holds {
		return wait()
	}
	t.leave()
	if err := wait(); err != nil {
		return err
	}
	return t.resume()
}

// resize moves the request to the size of its decompressed body.
func (t *shareTicket) resize(bytes int) {
	if t == nil || shareClass(bytes) == t.class {
		return
	}
	c := t.share
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	o := c.org(t.org, now)
	o.working[t.class]--
	t.class = shareClass(bytes)
	o.working[t.class]++
	c.release(now)
}

// run does work of an organization that several requests wait for, such as
// compiling their policies, in a place of its own.
func (c *cpuShare) run(org string, do func()) error {
	t, err := c.enter(&requestContext{request: new(http.Request)}, org)
	if err != nil {
		return billing.RateLimited(time.Second)
	}
	defer t.leave()
	do()
	return nil
}

// charged adds the turn so far to the organization's work and starts a new one.
// Callers hold share.mu.
func (t *shareTicket) charged(o *orgShare, now time.Time) {
	work := max(0, now.Sub(t.since))
	t.work += work
	o.add(work)
	t.since = now
}

// free gives up the place. Callers hold share.mu and release the place next.
func (t *shareTicket) free(o *orgShare) {
	t.holds, t.fresh = false, false
	o.working[t.class]--
	t.share.working--
}

// wait queues the request for its next place and returns once it has it. A
// limit of zero waits for as long as the caller does. It unlocks share.mu,
// which its callers hold.
func (t *shareTicket) wait(o *orgShare, limit time.Duration) error {
	c := t.share
	t.since, t.ready = time.Now(), nil
	o.queue = slices.Insert(o.queue, o.position(t), t)
	c.queued[t.org] = o
	*c.waits(t)++
	c.release(t.since)
	if t.holds {
		c.mu.Unlock()
		return nil
	}
	t.ready = make(chan struct{})
	if t.fresh {
		c.stats.Waited++
	}
	c.mu.Unlock()

	var timeout <-chan time.Time
	if limit > 0 {
		timer := time.NewTimer(limit)
		defer timer.Stop()
		timeout = timer.C
	}
	var err error
	select {
	case <-t.ready:
		t.since = time.Now()
		return nil
	case <-timeout:
		err = errCPUShare
	case <-t.ctx.request.Context().Done():
		err = context.Canceled
	case <-t.ctx.responseWait.done():
		err = context.DeadlineExceeded
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if t.holds {
		t.since = now
		return nil
	}
	c.remove(o, t)
	if t.fresh {
		c.stats.WaitMicros += uint64(now.Sub(t.since).Microseconds())
	}
	if err == errCPUShare {
		c.stats.TimedOut++
		c.refuse(t.org, now)
	}
	c.release(now)
	return err
}

// release gives free places to the waiting requests that come first. Every
// change of the queues or of the places in use ends with it. Callers hold mu.
func (c *cpuShare) release(now time.Time) {
	for {
		var next *orgShare
		var least float64
		for _, o := range c.queued {
			t := c.first(o)
			if t == nil || c.working >= c.places && !(t.fresh && c.working < c.places+c.beside && o.runs(t.class) == 0) {
				continue
			}
			if weight := o.weight(now); next == nil || weight < least || weight == least && o.name < next.name {
				next, least = o, weight
			}
		}
		if next == nil {
			c.contended.Store(len(c.queued) > 0 || c.working > c.places)
			return
		}
		t := c.first(next)
		c.remove(next, t)
		next.working[t.class]++
		c.working++
		if t.reads {
			c.reading++
		}
		if t.fresh {
			c.stats.WaitMicros += uint64(max(0, now.Sub(t.since).Microseconds()))
		}
		t.holds = true
		if t.ready != nil {
			close(t.ready)
		}
	}
}

// first is the waiting request of o that comes first. One that waits for a PDF
// reader lets the others pass while every reader is busy.
func (c *cpuShare) first(o *orgShare) *shareTicket {
	for _, t := range o.queue {
		if !t.reads || c.reading < c.readers {
			return t
		}
	}
	return nil
}

// preceded reports whether a waiting request comes before t, a running request
// of o, whose turn is over: one of an organization with less recent work, or an
// earlier one of its own.
func (c *cpuShare) preceded(o *orgShare, t *shareTicket) bool {
	own := o.weight(o.at) - shareTurn.Seconds()
	for _, other := range c.queued {
		next := c.first(other)
		if next != nil && (other == o && next.before(t) || other != o && other.weight(o.at) < own) {
			return true
		}
	}
	return false
}

// before orders the requests of one organization.
func (t *shareTicket) before(other *shareTicket) bool {
	return t.class < other.class || t.class == other.class && t.arrived.Before(other.arrived)
}

// position is where t goes in the queue of o.
func (o *orgShare) position(t *shareTicket) int {
	at, _ := slices.BinarySearchFunc(o.queue, t, func(queued, t *shareTicket) int {
		if t.before(queued) {
			return 1
		}
		return -1
	})
	return at
}

func (c *cpuShare) remove(o *orgShare, t *shareTicket) {
	*c.waits(t)--
	at := slices.Index(o.queue, t)
	if o.queue = slices.Delete(o.queue, at, at+1); len(o.queue) == 0 {
		delete(c.queued, o.name)
	}
}

// waits is the counter of the requests that wait for what t waits for.
func (c *cpuShare) waits(t *shareTicket) *int {
	if t.reads {
		return &c.readersWaiting
	}
	return &c.waiting
}

func (c *cpuShare) refuse(org string, now time.Time) {
	c.stats.Refused++
	top, part := c.topOrganization(now)
	c.stats.LastRefused = &cpuShareRefusal{At: now.UTC(), Organization: org, TopOrganization: top, TopShare: part}
}

// org returns the organization with its work as of now.
func (c *cpuShare) org(name string, now time.Time) *orgShare {
	o := c.orgs[name]
	if o == nil {
		o = &orgShare{name: name, at: now}
		c.orgs[name] = o
	}
	o.decay(now)
	return o
}

// sweep forgets the organizations without recent work, at most every minute.
func (c *cpuShare) sweep(now time.Time) {
	if now.Sub(c.swept) < time.Minute {
		return
	}
	c.swept = now
	for name, o := range c.orgs {
		if o.decay(now); o.runs(shareClasses-1) == 0 && len(o.queue) == 0 && o.minute < 0.001 {
			delete(c.orgs, name)
		}
	}
}

func (o *orgShare) decay(now time.Time) {
	if elapsed := now.Sub(o.at).Seconds(); elapsed > 0 {
		o.use *= math.Exp2(-elapsed / shareHalfLife.Seconds())
		o.minute *= math.Exp2(-elapsed / 60)
		o.at = now
	}
}

func (o *orgShare) add(work time.Duration) {
	o.use += work.Seconds()
	o.minute += work.Seconds()
}

// weight orders the organizations: their recent work, with a turn for each
// request that runs, whose work is not known yet.
func (o *orgShare) weight(now time.Time) float64 {
	o.decay(now)
	return o.use + float64(o.runs(shareClasses-1))*shareTurn.Seconds()
}

// runs counts the requests of o that have a place, up to class in size.
func (o *orgShare) runs(class int) int {
	count := 0
	for _, working := range o.working[:class+1] {
		count += working
	}
	return count
}

type cpuShareCounts struct {
	// Waited counts the preparations that waited to start, and WaitMicros adds
	// up their waits.
	Waited     uint64 `json:"waited"`
	WaitMicros uint64 `json:"waitMicros"`
	// Turns counts how often a request gave its place to another.
	Turns uint64 `json:"turns"`
	// Refused counts the requests that could not start within shareMaxWait, or
	// whose PDF found no reader within shareReaderWait. TimedOut counts those of
	// them that waited that long. The others were refused at once.
	Refused  uint64 `json:"refused"`
	TimedOut uint64 `json:"timedOut"`
	// LastRefused is the latest refusal. Refusals that keep coming mean that the
	// guest is short of CPU for longer than one burst, which the monitor warns on.
	LastRefused *cpuShareRefusal `json:"lastRefused,omitempty"`
}

// cpuShareRefusal says whose request was refused, and which organization kept
// the guest busiest then, so that an operator sees whether an organization was
// refused for its own work or for that of another.
type cpuShareRefusal struct {
	At              time.Time `json:"at"`
	Organization    string    `json:"organization"`
	TopOrganization string    `json:"topOrganization,omitempty"`
	TopShare        float64   `json:"topShare,omitempty"`
}

type cpuShareDiagnostics struct {
	cpuShareCounts
	// Places is how many requests prepare at once.
	Places         int `json:"places"`
	Working        int `json:"working"`
	Waiting        int `json:"waiting"`
	Reading        int `json:"reading"`
	ReadersWaiting int `json:"readersWaiting"`
	// TopOrganization did the most work in the last minutes, and TopShare is its
	// part of all organizations' work.
	TopOrganization string  `json:"topOrganization,omitempty"`
	TopShare        float64 `json:"topShare,omitempty"`
}

func (c *cpuShare) diagnostics() cpuShareDiagnostics {
	if c == nil {
		return cpuShareDiagnostics{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := cpuShareDiagnostics{cpuShareCounts: c.stats, Places: c.places, Working: c.working, Waiting: c.waiting,
		Reading: c.reading, ReadersWaiting: c.readersWaiting}
	out.TopOrganization, out.TopShare = c.topOrganization(time.Now())
	return out
}

// topOrganization returns the organization with the most work in the last
// minutes and its part of all organizations' work.
func (c *cpuShare) topOrganization(now time.Time) (string, float64) {
	var total, most float64
	var top string
	for name, o := range c.orgs {
		o.decay(now)
		total += o.minute
		if o.minute > most || o.minute == most && name < top {
			most, top = o.minute, name
		}
	}
	if total == 0 {
		return "", 0
	}
	return top, most / total
}

// enterShare gives a request a place that counts for owner, or writes the
// refusal of a request that cannot start in time. A request of a dashboard
// session or a workload moves with its memory to the organization once the
// database has named it. It reports false after it has written the response.
func (s *Server) enterShare(ctx *requestContext, owner string) bool {
	var err error
	switch {
	case ctx.share != nil && ctx.share.org == owner:
		err = ctx.share.resume()
	case !s.memory.admitOrganization(owner, ctx.memory):
		err = errRequestMemoryShare
	default:
		ctx.share.leave()
		ctx.share, err = s.share.enter(ctx, owner)
	}
	if err == nil {
		return true
	}
	if errors.Is(err, errCPUShare) {
		err = billingFailure{billing.RateLimited(time.Second)}
	}
	ctx.share.leave()
	s.writeLocalError(ctx, err)
	return false
}

// admitPreparation charges the memory of a request's first preparation once the
// request has its place, so one that waits for its place holds its body alone.
// It reports false after it has written the response.
func (s *Server) admitPreparation(ctx *requestContext, organization string, preparation *requestMemoryLease) bool {
	if !s.enterShare(ctx, organization) {
		return false
	}
	var err error = errRequestMemoryShare
	if s.memory.admitOrganization(organization, preparation) {
		err = preparation.growInput(requestPreparationWeight(len(ctx.body), cap(ctx.body)))
	}
	if err != nil {
		ctx.share.leave()
		s.writeLocalError(ctx, err)
	}
	return err == nil
}

// beginWork times one preparation of a request. The function that it returns
// ends it and frees the request's place.
func (s *Server) beginWork(ticket *shareTicket, inputBytes int) func() {
	finish := s.preprocessing.begin(inputBytes)
	return sync.OnceFunc(func() {
		finish()
		ticket.leave()
	})
}
