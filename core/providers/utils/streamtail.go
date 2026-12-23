package utils

import (
	"io"
	"time"
)

// BoundStreamTail bounds every wait of a reader that NewIdleTimeoutReader returned, once the reply that it reads
// is whole and only the end of the body is missing.
func BoundStreamTail(reader io.Reader, tail time.Duration) {
	if r, ok := reader.(*idleTimeoutReader); ok {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.timeout = min(r.timeout, tail)
	}
}
