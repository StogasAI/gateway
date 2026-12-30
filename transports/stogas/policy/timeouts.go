package policy

import (
	"cmp"
	"time"
	_ "time/tzdata"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

// maxWaitSeconds is the longest time that a setting gives a call or a request.
const maxWaitSeconds = int(MaxRequestTimeout / time.Second)

type Timeouts struct {
	TotalSeconds      *int `json:"totalSeconds,omitempty"`
	OutputIdleSeconds *int `json:"outputIdleSeconds,omitempty"`
}

func (t *Timeouts) validate() error {
	if t == nil {
		return nil
	}
	return cmp.Or(
		setting.Range("totalSeconds", t.TotalSeconds, 1, maxWaitSeconds),
		setting.Range("outputIdleSeconds", t.OutputIdleSeconds, 1, maxWaitSeconds),
	)
}

func (t *Timeouts) Total() time.Duration {
	if t == nil || t.TotalSeconds == nil {
		return MaxRequestTimeout
	}
	return time.Duration(*t.TotalSeconds) * time.Second
}

func (t *Timeouts) OutputIdle() time.Duration {
	if t == nil || t.OutputIdleSeconds == nil {
		return DefaultOutputIdleTimeout
	}
	return time.Duration(*t.OutputIdleSeconds) * time.Second
}

// FirstOutput is how long a call may take to its first output.
func (t *Timeouts) FirstOutput() time.Duration { return min(t.OutputIdle(), t.Total()) }
