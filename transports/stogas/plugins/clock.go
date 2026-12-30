package plugins

import (
	"sync/atomic"
	"time"
)

// Plugin names a plugin whose time a Clock adds up. Redaction and screening read the request and the
// response, and each part counts on its own, as the record states them.
type Plugin uint8

const (
	TextExtraction Plugin = iota
	Redaction
	ResponseRedaction
	Classification
	Screening
	ResponseScreening
	Export
	ResponseHealing
	pluginCount
)

// Clock adds up the time that the plugins of one request take, by plugin, as each piece of their
// work ends, whichever provider call it was for. The gateway's own time is the rest of the time
// outside provider calls. A nil Clock counts nothing, and its methods may run on any goroutine.
type Clock struct {
	took [pluginCount]atomic.Int64
}

// Add counts time that a plugin took.
func (c *Clock) Add(plugin Plugin, took time.Duration) {
	if c != nil && took > 0 {
		c.took[plugin].Add(int64(took))
	}
}

// Took is the time that a plugin has taken so far.
func (c *Clock) Took(plugin Plugin) time.Duration {
	if c == nil {
		return 0
	}
	return time.Duration(c.took[plugin].Load())
}

// Total is the time that every plugin has taken so far.
func (c *Clock) Total() time.Duration {
	var total time.Duration
	for plugin := range pluginCount {
		total += c.Took(plugin)
	}
	return total
}
