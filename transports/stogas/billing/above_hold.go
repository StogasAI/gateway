package billing

import (
	"cmp"
	"math/big"
	"slices"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/money"
)

// aboveHoldEntries bounds the table. The catalog decides its keys, and the entry that was
// counted longest ago makes room for a new one.
const aboveHoldEntries = 32

// aboveHoldLargestPercent caps the percentage, which a hold of nothing would make endless.
const aboveHoldLargestPercent = 100_000

// A hold may run at most half below what a request's own fields allow (knowledge: billing,
// authorization), so a request cannot cost more than twice its hold unless an estimate is wrong or a
// provider changed what it bills. Two kinds of request have no such bound: one with a tool that the
// provider runs, whose calls and results no request limits, and one whose hold took a standard figure
// for a file of unknown length. A difference under one cent, the smallest amount that a balance shows,
// is a provider's hidden framing on a small request and names no fault.
const aboveHoldBoundPercent = 200

var aboveHoldBoundFloor, _ = money.Parse("0.01")

// AboveHoldDiagnostics counts the requests of one deployment on one interface that cost more
// than their hold, so that an operator sees which estimate runs low. Of a request it keeps only
// the ID, which opens the request's log.
type AboveHoldDiagnostics struct {
	Deployment string `json:"deployment"`
	Interface  string `json:"interface"`
	Count      uint64 `json:"count"`
	// LargestPercent is the largest cost as a percentage of its hold.
	LargestPercent uint64    `json:"largestPercent"`
	LastAt         time.Time `json:"lastAt"`
	LastRequestID  string    `json:"lastRequestId"`
	// Beyond counts the requests that cost more than the bound of a hold allows, and the two
	// fields after it name the last of them.
	Beyond              uint64     `json:"beyond"`
	LastBeyondAt        *time.Time `json:"lastBeyondAt,omitempty"`
	LastBeyondRequestID string     `json:"lastBeyondRequestId,omitempty"`
}

type aboveHolds struct {
	mu      sync.Mutex
	entries map[[2]string]*AboveHoldDiagnostics
}

func (a *aboveHolds) record(authorization *Authorization, event *RequestEvent, billed *money.USD, now time.Time) {
	held := authorization.AuthorizedBilledCostUSD
	if held == nil || billed.Cmp(held) <= 0 {
		return
	}
	percent := uint64(aboveHoldLargestPercent)
	if held.Sign() > 0 {
		ratio := new(big.Int).Mul(billed.ScaledInt(), big.NewInt(100))
		if ratio.Quo(ratio, held.ScaledInt()); ratio.IsUint64() {
			percent = min(percent, ratio.Uint64())
		}
	}
	key := [2]string{"", event.Interface}
	if attempts := event.ProviderAttempts; len(attempts) > 0 {
		key[0] = string(attempts[len(attempts)-1].Deployment)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	entry := a.entries[key]
	if entry == nil {
		if len(a.entries) >= aboveHoldEntries {
			oldest := key
			for other, counted := range a.entries {
				if oldest == key || counted.LastAt.Before(a.entries[oldest].LastAt) {
					oldest = other
				}
			}
			delete(a.entries, oldest)
		}
		if a.entries == nil {
			a.entries = make(map[[2]string]*AboveHoldDiagnostics)
		}
		entry = &AboveHoldDiagnostics{Deployment: key[0], Interface: key[1]}
		a.entries[key] = entry
	}
	entry.Count++
	entry.LargestPercent = max(entry.LargestPercent, percent)
	entry.LastAt, entry.LastRequestID = now.UTC(), authorization.RequestID
	if percent > aboveHoldBoundPercent && len(event.RequestParams.HostedTools) == 0 && !authorization.Unmeasured &&
		new(money.USD).Sub(billed, held).Cmp(aboveHoldBoundFloor) >= 0 {
		at := now.UTC()
		entry.Beyond++
		entry.LastBeyondAt, entry.LastBeyondRequestID = &at, authorization.RequestID
	}
}

// snapshot lists the entries, the most counted first.
func (a *aboveHolds) snapshot() []AboveHoldDiagnostics {
	a.mu.Lock()
	defer a.mu.Unlock()
	entries := make([]AboveHoldDiagnostics, 0, len(a.entries))
	for _, entry := range a.entries {
		entries = append(entries, *entry)
	}
	slices.SortFunc(entries, func(left, right AboveHoldDiagnostics) int {
		return cmp.Or(cmp.Compare(right.Count, left.Count), cmp.Compare(left.Deployment, right.Deployment), cmp.Compare(left.Interface, right.Interface))
	})
	return entries
}
