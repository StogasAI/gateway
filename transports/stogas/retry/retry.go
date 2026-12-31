// Package retry holds what the gateway's retries share: which HTTP failures a repeated call
// may get past, how long a server asks callers to wait, and how to spread the waits of callers
// that failed together.
//
// Read is the loop for reads that are safe to repeat. Two other retry loops keep their own rules
// on purpose. Provider calls wait as the OpenAI and
// Anthropic SDKs do, so a request through the gateway retries like a direct one, and log
// export retries only the statuses that OTLP marks retryable.
package retry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// TransientStatus reports whether a call that failed with status may succeed if repeated: a
// timeout, a request sent too early, a rate limit or a server error.
func TransientStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests:
		return true
	}
	return status >= 500
}

// After reads a Retry-After value as RFC 9110 defines it: a count of seconds, which some
// providers send with a fraction, or an HTTP date, counted from now. A date that has passed
// waits 0. ok is false when the value is absent or malformed.
func After(value string, now time.Time) (wait time.Duration, ok bool) {
	value = strings.TrimSpace(value)
	if wait, ok := count(value, time.Second); ok {
		return wait, true
	}
	if at, err := http.ParseTime(value); err == nil {
		return max(0, at.Sub(now)), true
	}
	return 0, false
}

// AfterMilliseconds reads retry-after-ms, which OpenAI and Anthropic send beside Retry-After.
func AfterMilliseconds(value string) (time.Duration, bool) {
	return count(strings.TrimSpace(value), time.Millisecond)
}

func count(value string, unit time.Duration) (time.Duration, bool) {
	amount, err := strconv.ParseFloat(value, 64)
	if err != nil || !(amount >= 0) {
		return 0, false
	}
	// Longer waits saturate; float64(math.MaxInt64) is 2^63.
	if amount*float64(unit) >= math.MaxInt64 {
		return math.MaxInt64, true
	}
	return time.Duration(amount * float64(unit)), true
}

// Jitter picks a wait evenly between half of delay and delay, so that callers that failed
// together retry apart and none waits longer than delay.
func Jitter(delay time.Duration) time.Duration {
	if delay <= time.Nanosecond {
		return delay
	}
	half := delay / 2
	return half + rand.N(delay-half+1)
}

// readAttempts bounds the calls of one Read.
const readAttempts = 3

// StatusError is a reply to a read with another status than 200.
type StatusError struct {
	Operation  string
	StatusCode int
	RetryAfter time.Duration
}

func (e *StatusError) Error() string {
	status := "error"
	if e.StatusCode >= 100 && e.StatusCode <= 999 {
		status = strconv.Itoa(e.StatusCode)
	}
	return e.Operation + " returned HTTP " + status
}

// ErrTooLarge is an answer that is longer than its reader allows.
var ErrTooLarge = errors.New("the answer is too large")

// Answer reads the body of a 200 answer of at most limit bytes and closes it. Another status is a
// StatusError.
func Answer(response *http.Response, operation string, limit int64) ([]byte, error) {
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	switch {
	case err != nil:
		return nil, err
	case int64(len(body)) > limit:
		return nil, fmt.Errorf("%s: %w", operation, ErrTooLarge)
	case response.StatusCode != http.StatusOK:
		wait, _ := After(response.Header.Get("Retry-After"), time.Now())
		return nil, &StatusError{Operation: operation, StatusCode: response.StatusCode, RetryAfter: wait}
	}
	return body, nil
}

// ReadRetryable reports whether a read that failed with err may succeed if repeated: a transient
// status, a network failure or a reply that ended early. A 404 counts only where the caller
// says that the record can appear later.
func ReadRetryable(err error, retryNotFound bool) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if statusErr, ok := errors.AsType[*StatusError](err); ok {
		if statusErr.StatusCode == http.StatusNotFound {
			return retryNotFound
		}
		return TransientStatus(statusErr.StatusCode)
	}
	var networkError net.Error
	return errors.As(err, &networkError) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// ReadDelay is the wait before the next call of a read: what the server asked for, or 100 ms
// doubled for each attempt, with jitter. ok is false when the server asks for more than maximum.
func ReadDelay(err error, attempt int, maximum time.Duration) (delay time.Duration, ok bool) {
	var statusErr *StatusError
	if errors.As(err, &statusErr) && statusErr.RetryAfter > 0 {
		if statusErr.RetryAfter > maximum {
			return 0, false
		}
		return statusErr.RetryAfter, true
	}
	delay = 100 * time.Millisecond
	for index := 0; index < attempt && delay < maximum; index++ {
		delay *= 2
	}
	return Jitter(min(delay, maximum)), true
}

// Wait sleeps for delay, and reports false when ctx ended by then.
func Wait(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	return ctx.Err() == nil
}

// Read runs a read that is safe to repeat, such as a GET of a signed document, up to three
// times while its failure is one that ReadRetryable accepts.
func Read(ctx context.Context, retryNotFound bool, maximumDelay time.Duration, operation func() error) error {
	var lastErr error
	for attempt := range readAttempts {
		lastErr = operation()
		if lastErr == nil {
			return nil
		}
		if attempt+1 >= readAttempts || !ReadRetryable(lastErr, retryNotFound) {
			break
		}
		delay, ok := ReadDelay(lastErr, attempt, maximumDelay)
		if !ok || !Wait(ctx, delay) {
			break
		}
	}
	return lastErr
}
