package stogas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

type operationalLogEvent struct {
	Timestamp   time.Time `json:"timestamp"`
	Environment string    `json:"environment,omitempty"`
	ErrorType   string    `json:"errorType,omitempty"`
	Event       string    `json:"event"`
	ReasonCode  string    `json:"reasonCode,omitempty"`
	RequestID   string    `json:"requestId,omitempty"`
	Severity    string    `json:"severity"`
	Source      string    `json:"source,omitempty"`
	Suppressed  uint64    `json:"suppressed,omitempty"`
}

// Covers the library's current warning/error call sites plus owned events.
const operationalLogSeriesLimit = 256

type OperationalLogSeries struct {
	Event        string    `json:"event"`
	ReasonCode   string    `json:"reasonCode,omitempty"`
	ErrorType    string    `json:"errorType,omitempty"`
	Severity     string    `json:"severity"`
	Source       string    `json:"source,omitempty"`
	Occurrences  uint64    `json:"occurrences"`
	Suppressed   uint64    `json:"suppressed"`
	LastObserved time.Time `json:"lastObserved"`
}

type operationalLogKey struct {
	event, reason, errorType, severity, source string
}

type operationalLogState struct {
	OperationalLogSeries
	nextAllowed time.Time
	pending     uint64
}

type operationalLogTracker struct {
	mu     sync.Mutex
	series map[operationalLogKey]*operationalLogState
}

var operationalLogs operationalLogTracker

// Only code-owned labels and source locations enter this tracker. Request IDs
// are emission samples, never keys or retained state. Overflow bounds new callers.
func (tracker *operationalLogTracker) record(event operationalLogEvent, now time.Time) (operationalLogEvent, bool) {
	// The final message before exit must survive a full tracker.
	if event.Event == "provider_runtime_fatal" {
		return event, true
	}
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if tracker.series == nil {
		tracker.series = make(map[operationalLogKey]*operationalLogState)
	}
	key := operationalLogKey{event.Event, event.ReasonCode, event.ErrorType, event.Severity, event.Source}
	state := tracker.series[key]
	if state == nil {
		if len(tracker.series) >= operationalLogSeriesLimit {
			key = operationalLogKey{event: "operational_log_overflow", severity: "error"}
			event = operationalLogEvent{Event: key.event, Severity: key.severity}
			state = tracker.series[key]
		}
		if state == nil {
			state = &operationalLogState{
				Event: key.event, ReasonCode: key.reason, ErrorType: key.errorType, Severity: key.severity, Source: key.source}
			tracker.series[key] = state
		}
	}
	state.Occurrences++
	state.LastObserved = now.UTC()
	if now.Before(state.nextAllowed) {
		state.Suppressed++
		state.pending++
		return operationalLogEvent{}, false
	}
	state.nextAllowed = now.Add(time.Minute)
	event.Suppressed = state.pending
	state.pending = 0
	return event, true
}

func (tracker *operationalLogTracker) snapshot() []OperationalLogSeries {
	tracker.mu.Lock()
	result := make([]OperationalLogSeries, 0, len(tracker.series))
	for _, state := range tracker.series {
		result = append(result, state.OperationalLogSeries)
	}
	tracker.mu.Unlock()
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.Event != b.Event {
			return a.Event < b.Event
		}
		if a.ReasonCode != b.ReasonCode {
			return a.ReasonCode < b.ReasonCode
		}
		if a.ErrorType != b.ErrorType {
			return a.ErrorType < b.ErrorType
		}
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		return a.Source < b.Source
	})
	return result
}

// OperationalLogDiagnostics returns process-lifetime counters without request data.
func OperationalLogDiagnostics() []OperationalLogSeries {
	return operationalLogs.snapshot()
}

// RecordHTTP2Error accepts the fixed reason labels supplied by net/http's
// HTTP2Config.CountError callback. Peer data and error strings never enter it.
func RecordHTTP2Error(reason string) {
	writeOperationalLog(operationalLogEvent{Event: "http2_error", ReasonCode: reason, Severity: "warn"})
}

// RecordRefusedLimit counts a request that was above a limit of the gateway on the size of a request, by the
// limit's fixed name, so that a limit that is too low for real requests shows.
func RecordRefusedLimit(limit, requestID string) {
	writeOperationalLog(operationalLogEvent{Event: "request_above_limit", ReasonCode: limit, RequestID: requestID, Severity: "warn"})
}

// RecordPanic counts a panic by the place in the code where it began, for a function that recovers from it. Its value
// can quote a customer's content, so that never enters the log.
func RecordPanic(event string) {
	writeOperationalLog(operationalLogEvent{Event: event, Severity: "error", Source: panicSource()})
}

// panicSource is the line of the innermost function that is not of Go's runtime, below the panic that unwinds.
func panicSource() string {
	callers := make([]uintptr, 32)
	frames := runtime.CallersFrames(callers[:runtime.Callers(1, callers)])
	for panicked := false; ; {
		frame, more := frames.Next()
		switch {
		case frame.Function == "runtime.gopanic":
			panicked = true
		case panicked && !strings.HasPrefix(frame.Function, "runtime."):
			return shortSource(frame.File, frame.Line)
		}
		if !more {
			return ""
		}
	}
}

func writeOperationalLog(event operationalLogEvent) {
	now := time.Now()
	event, emit := operationalLogs.record(event, now)
	if !emit {
		return
	}
	event.Timestamp = now.UTC()
	payload, err := json.Marshal(event)
	if err != nil {
		return
	}
	output := os.Stdout
	if event.Severity == "error" {
		output = os.Stderr
	}
	_, _ = fmt.Fprintln(output, string(payload))
}

func safeOperationalErrorType(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "DeadlineExceeded"
	}
	if errors.Is(err, context.Canceled) {
		return "Canceled"
	}
	if _, ok := errors.AsType[net.Error](err); ok {
		return "NetworkError"
	}
	return "Error"
}
