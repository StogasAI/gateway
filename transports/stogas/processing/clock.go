package processing

import (
	"sync/atomic"
	"time"
)

// Plugin names a plugin whose time a Clock adds up. Redaction and screening read the request and the
// response, and each part counts on its own, as the record states them.
type Step uint8

const (
	TextExtraction Step = iota
	Redaction
	ResponseRedaction
	Classification
	Screening
	ResponseScreening
	Export
	ResponseHealing
	stepCount
)

// Clock adds up the time that the plugins of one request take, by plugin, as each piece of their
// work ends, whichever provider call it was for. The gateway's own time is the rest of the time
// outside provider calls. A nil Clock counts nothing, and its methods may run on any goroutine.
type Clock struct {
	took [stepCount]atomic.Int64
}

// Add counts time that a plugin took.
func (c *Clock) Add(step Step, took time.Duration) {
	if c != nil && took > 0 {
		c.took[step].Add(int64(took))
	}
}

// Took is the time that a plugin has taken so far.
func (c *Clock) Took(step Step) time.Duration {
	if c == nil {
		return 0
	}
	return time.Duration(c.took[step].Load())
}

// Total is the time that every plugin has taken so far.
func (c *Clock) Total() time.Duration {
	var total time.Duration
	for step := range stepCount {
		total += c.Took(step)
	}
	return total
}
