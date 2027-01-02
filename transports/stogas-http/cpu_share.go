package stogashttp

import (
	"context"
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
//   - Within an organization, and between organizations that hardly worked
//     lately, smaller requests come first and then older ones, so a batch of
//     large prompts does not hold up the small requests beside it. For a PDF
//     reader, those organizations come in the order of their last minute's work.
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
	// up to 1 GiB outside the gateway's own memory. All but one of them may run
	// for longer than shareReadTurn.
	readers int
	orgs    map[string]*orgShare
	// queued are the organizations that have waiting requests.
	queued map[string]*orgShare
	// epoch is when a second of work counted as one second (worth).
	epoch time.Time
	// working counts the requests that have a place, reading those of them whose
	// PDF is being read, and long those whose reader has run for its turn. waiting
	// and readersWaiting count the requests that wait for a place and for a PDF
	// reader.
	working, reading, long, waiting, readersWaiting int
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
	// use orders the organizations: their recent work, which halves every
	// shareHalfLife. minute is the same work halved every minute, which tells an
	// operator who keeps the guest busy. Both are seconds as worth counts them.
	use, minute float64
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
	// since is when the turn or the wait began.
	since time.Time
	holds bool
	// fresh marks a preparation that has had no turn, reads one that waits for a
	// PDF reader, and long one whose PDF takes longer than a turn of the reader.
	// ready closes when a waiting request gets its place.
	fresh, reads, long bool
	ready              chan struct{}
}

const (
	// shareTurn is as long as Go lets a goroutine run before another takes its
	// processor.
	shareTurn = 10 * time.Millisecond
	// shareHalfLife forgets an organization's work. A newcomer comes before one
	// that has been busy until their recent work is equal, which takes about
	// this long, so a longer memory would hold up the busy one for as long.
	shareHalfLife = time.Second
	// shareMaxWait is how long a request waits to start, and a PDF for a reader.
	// Someone usually waits for the answer, for which the provider needs seconds
	// of its own.
	shareMaxWait = 5 * time.Second
	// shareReadTurn is how long the last free PDF reader runs, in which it reads
	// about a hundred pages. Most files have fewer.
	shareReadTurn = time.Second
)

func newCPUShare() *cpuShare {
	procs := runtime.GOMAXPROCS(0)
	return &cpuShare{orgs: make(map[string]*orgShare), queued: make(map[string]*orgShare), epoch: time.Now(),
		places: max(1, procs*3/4), beside: procs, readers: max(1, procs/2)}
}

// shareClass is the class of a request whose body has bytes.
func shareClass(bytes int) int {
	return min(shareClasses-1, (bits.Len(uint(bytes)>>16)+1)/2)
}

// enter waits for the place of a request's first preparation, which works on bytes.
func (c *cpuShare) enter(ctx *requestContext, org string, bytes int) (*shareTicket, error) {
	return c.enterWithin(ctx, org, bytes, shareMaxWait)
}

func (c *cpuShare) enterWithin(ctx *requestContext, org string, bytes int, limit time.Duration) (*shareTicket, error) {
	if c == nil || org == "" {
		return nil, nil
	}
	now := time.Now()
	t := &shareTicket{share: c, ctx: ctx, org: org, class: shareClass(bytes), arrived: now, fresh: true}
	c.mu.Lock()
	c.sweep(now)
	if err := t.wait(c.org(org), limit); err != nil {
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
	return t.wait(t.share.org(t.org), 0)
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
	o := c.org(t.org)
	t.charged(o, now)
	if c.working <= c.places && !c.preceded(o, t, now) {
		c.mu.Unlock()
		return nil
	}
	c.stats.Turns++
	t.free(o)
	return t.wait(o, 0)
}

// read runs do, which waits for a separate program to read a PDF, once a reader
// is free. The program works in the request's place. After its turn it goes on if
// another reader is left for short files and no long file waits. Otherwise the
// context of do ends, and do runs again from the start once a long file has ended.
// It waits for that as long as one file may take, so the first of them gets its time.
func (t *shareTicket) read(ctx context.Context, do func(context.Context)) error {
	if t == nil {
		do(ctx)
		return nil
	}
	if over, err := t.readFor(ctx, shareMaxWait, do); !over {
		return err
	}
	t.long = true
	defer func() { t.long = false }()
	_, err := t.readFor(ctx, inputfiles.PDFTime, do)
	return err
}

// readFor runs do in the next free reader, for which it waits up to limit, and
// reports whether its turn was over before do was done.
func (t *shareTicket) readFor(ctx context.Context, limit time.Duration, do func(context.Context)) (over bool, err error) {
	c := t.share
	c.mu.Lock()
	now := time.Now()
	o := c.org(t.org)
	t.charged(o, now)
	t.free(o)
	t.reads = true
	err = t.wait(o, limit)
	t.reads = false
	if err != nil {
		return false, err
	}
	ctx, end := context.WithCancel(ctx)
	defer end()
	// share.mu guards long, done and over, which the end of the turn reads and sets.
	long, done := t.long, false
	turn := time.AfterFunc(shareReadTurn, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		switch {
		case long || done:
		case c.long < c.longReaders() && !c.longWaits():
			long = true
			c.long++
		default:
			over = true
			end()
		}
	})
	defer func() {
		turn.Stop()
		c.mu.Lock()
		defer c.mu.Unlock()
		done = true
		now := time.Now()
		t.charged(o, now)
		c.reading--
		if long {
			c.long--
		}
		c.release(now)
	}()
	do(ctx)
	return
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
	o := c.org(t.org)
	t.charged(o, now)
	t.free(o)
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
	o := c.org(t.org)
	o.working[t.class]--
	t.class = shareClass(bytes)
	o.working[t.class]++
	c.release(time.Now())
}

// run does work of an organization in a place of its own: what several requests
// wait for, such as compiling their policies, or what outlives one, such as its
// export. The work waits for its place for at most limit, or for as long as ctx
// lasts when that is zero.
func (c *cpuShare) run(ctx context.Context, org string, bytes int, limit time.Duration, do func(*shareTicket) error) error {
	t, err := c.enterWithin(&requestContext{request: new(http.Request).WithContext(ctx)}, org, bytes, limit)
	if err != nil {
		return err
	}
	defer t.leave()
	return do(t)
}

// charged adds the turn so far to the organization's work and starts a new one.
// Callers hold share.mu.
func (t *shareTicket) charged(o *orgShare, now time.Time) {
	work := max(0, now.Sub(t.since))
	use, minute := t.share.worth(now)
	o.use += work.Seconds() * use
	o.minute += work.Seconds() * minute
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
		c.stats.addWait(now.Sub(t.since))
	}
	if err == nil {
		err = c.refuse(o, now)
	}
	c.release(now)
	return err
}

// release gives free places to the waiting requests that come first. Every
// change of the queues or of the places in use ends with it. Callers hold mu.
func (c *cpuShare) release(now time.Time) {
	turn := c.turn(now)
	_, minute := c.worth(now)
	for c.working < c.places+c.beside {
		var next *shareTicket
		var from *orgShare
		var least float64
		for _, o := range c.queued {
			t := c.first(o)
			if t == nil || c.working >= c.places && !(t.fresh && o.runs(t.class) == 0) {
				continue
			}
			weight := o.weight(turn)
			if t.reads && weight == 0 {
				// A file that is slow to read does not show in its size.
				seconds := o.minute / minute
				weight = turn * seconds / (1 + seconds)
			}
			if next == nil || weight < least || weight == least && t.before(next) {
				next, from, least = t, o, weight
			}
		}
		if next == nil {
			break
		}
		c.remove(from, next)
		from.working[next.class]++
		c.working++
		if next.reads {
			c.reading++
			if next.long {
				c.long++
			}
		}
		if next.fresh {
			c.stats.addWait(now.Sub(next.since))
		}
		next.holds = true
		if next.ready != nil {
			close(next.ready)
		}
	}
	c.contended.Store(len(c.queued) > 0 || c.working > c.places)
}

// first is the waiting request of o that comes first. One that waits for a PDF
// reader lets the others pass while it cannot have one. The last free reader
// takes no long file, so files that are slow to read hold up the others for one
// turn at most.
func (c *cpuShare) first(o *orgShare) *shareTicket {
	for _, t := range o.queue {
		if !t.reads || c.reading < c.readers && (!t.long || c.long < c.longReaders()) {
			return t
		}
	}
	return nil
}

// longReaders is how many PDF readers may run for longer than a turn.
func (c *cpuShare) longReaders() int { return max(1, c.readers-1) }

// longWaits reports whether a file that takes longer than a turn waits for a reader.
func (c *cpuShare) longWaits() bool {
	for _, o := range c.queued {
		if slices.ContainsFunc(o.queue, func(t *shareTicket) bool { return t.reads && t.long }) {
			return true
		}
	}
	return false
}

// preceded reports whether a waiting request comes before t, a running request
// of o, whose turn is over: one of an organization with less recent work, or an
// earlier one of its own.
func (c *cpuShare) preceded(o *orgShare, t *shareTicket, now time.Time) bool {
	turn := c.turn(now)
	own := o.weight(turn) - turn
	for _, other := range c.queued {
		if other != o && other.weight(turn) >= own {
			continue
		}
		if next := c.first(other); next != nil && (other != o || next.before(t)) {
			return true
		}
	}
	return false
}

// before orders the requests of one organization, and those of organizations
// that did equal work.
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

// refuse returns the refusal of a request of o that could not start in time.
func (c *cpuShare) refuse(o *orgShare, now time.Time) error {
	c.stats.Refused++
	top, part := c.topOrganization()
	c.stats.LastRefused = &cpuShareRefusal{At: now.UTC(), Organization: o.name, TopOrganization: top, TopShare: part}
	return billingFailure{billing.RateLimited(fullGuestWait())}
}

func (c *cpuShare) org(name string) *orgShare {
	o := c.orgs[name]
	if o == nil {
		o = &orgShare{name: name}
		c.orgs[name] = o
	}
	return o
}

// sweep forgets the organizations without recent work, at most every minute.
func (c *cpuShare) sweep(now time.Time) {
	if now.Sub(c.swept) < time.Minute {
		return
	}
	c.swept = now
	_, minute := c.worth(now)
	for name, o := range c.orgs {
		if o.runs(shareClasses-1) == 0 && len(o.queue) == 0 && o.minute < 0.001*minute {
			delete(c.orgs, name)
		}
	}
}

// worth returns what a second of work done now counts for in the use and in the
// minute of an organization. Later work counts for more, instead of all earlier
// work for less, so an organization's numbers change only when it works. The
// share compares the numbers of every waiting organization at each change.
func (c *cpuShare) worth(now time.Time) (use, minute float64) {
	age := now.Sub(c.epoch).Seconds()
	use, minute = math.Exp2(age/shareHalfLife.Seconds()), math.Exp2(age/60)
	// Start again long before the numbers outgrow a float.
	if use > 1e100 {
		for _, o := range c.orgs {
			o.use /= use
			o.minute /= minute
		}
		c.epoch, use, minute = now, 1, 1
	}
	return use, minute
}

// turn is what a turn done now adds to the use of an organization.
func (c *cpuShare) turn(now time.Time) float64 {
	use, _ := c.worth(now)
	return shareTurn.Seconds() * use
}

// weight orders the organizations: their recent work, with a turn for each
// request that runs, whose work is not known yet. Less than a turn counts as
// none, so the requests decide between organizations that hardly work.
func (o *orgShare) weight(turn float64) float64 {
	weight := o.use + float64(o.runs(shareClasses-1))*turn
	if weight < turn {
		return 0
	}
	return weight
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
	// up their waits. WaitMicrosBuckets counts every preparation by its wait, in
	// the buckets of requestWorkDiagnostics.
	Waited            uint64     `json:"waited"`
	WaitMicros        uint64     `json:"waitMicros"`
	WaitMicrosBuckets [65]uint64 `json:"waitMicrosBuckets"`
	// Turns counts how often a request gave its place to another.
	Turns uint64 `json:"turns"`
	// Refused counts the requests that could not start within shareMaxWait, or
	// whose PDF found no reader in that time.
	Refused uint64 `json:"refused"`
	// LastRefused is the latest refusal. Refusals that keep coming mean that the
	// guest is short of CPU for longer than one burst, which the monitor warns on.
	LastRefused *cpuShareRefusal `json:"lastRefused,omitempty"`
}

// addWait records how long a preparation waited to start or to give up.
func (s *cpuShareCounts) addWait(wait time.Duration) {
	micros := uint64(max(0, wait.Microseconds()))
	s.WaitMicros += micros
	s.WaitMicrosBuckets[bits.Len64(micros)]++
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
	out.TopOrganization, out.TopShare = c.topOrganization()
	return out
}

// topOrganization returns the organization with the most work in the last
// minutes and its part of all organizations' work.
func (c *cpuShare) topOrganization() (string, float64) {
	var total, most float64
	var top string
	for name, o := range c.orgs {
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
		ctx.share, err = s.share.enter(ctx, owner, len(ctx.body))
	}
	if err == nil {
		return true
	}
	ctx.share.leave()
	s.writeLocalError(ctx, err)
	return false
}

// admitPreparation charges the memory of a request's first preparation once the
// request has its place, so one that waits for its place holds its body alone.
// It reports false after it has written the response.
func (s *Server) admitPreparation(ctx *requestContext, organization string) bool {
	if !s.enterShare(ctx, organization) {
		return false
	}
	err := ctx.memory.prepare(len(ctx.body), 0)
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
