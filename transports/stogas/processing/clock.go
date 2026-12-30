package processing

import (
	"sync/atomic"
	"time"
)

// Step names a step in the processing of a request's content whose time a Clock adds up. Redaction and
// screening read the request and the response, and each part counts on its own, as the record states them.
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

// Clock adds up the time that the processing of one request's content takes, by step, as each piece of the
// work ends, whichever provider call it was for. The gateway's own time is the rest of the time
// outside provider calls. A nil Clock counts nothing, and its methods may run on any goroutine.
type Clock struct {
	took [stepCount]atomic.Int64
}

// Add counts time that a step took.
func (c *Clock) Add(step Step, took time.Duration) {
	if c != nil && took > 0 {
		c.took[step].Add(int64(took))
	}
}

// Took is the time that a step has taken so far.
func (c *Clock) Took(step Step) time.Duration {
	if c == nil {
		return 0
	}
	return time.Duration(c.took[step].Load())
}

// Total is the time that every step has taken so far.
func (c *Clock) Total() time.Duration {
	var total time.Duration
	for step := range stepCount {
		total += c.Took(step)
	}
	return total
}
