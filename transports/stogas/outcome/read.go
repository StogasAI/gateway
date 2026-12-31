package outcome

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/retry"
	"github.com/tidwall/gjson"
	"github.com/valyala/fasthttp"
)

// Head is the head of the provider's answer to a call. Its Status is 0 when no answer came.
type Head struct {
	Status  int
	Headers map[string]string
}

// Header returns a header's value, whatever case its name has.
func (h Head) Header(name string) string {
	for key, value := range h.Headers {
		if strings.EqualFold(key, name) {
			return value
		}
	}
	return ""
}

// Read brings a failure of core into the form that this package reads. Call it once, as soon as core
// returns the failure.
//
// A failure that the provider stated has the provider's message, type, code and parameter, and the
// HTTP status that it sent. An error inside an answer that began as a success has a status only when
// the error names one. ExtraFields.RetryAfter is the wait that the provider asked for, in
// milliseconds. Every other failure is an Error of the gateway's own (Raised).
//
// The raw bodies that core kept for this are dropped, because they can hold what a client sent and
// what a provider tells only its account.
func Read(failure *schemas.BifrostError, head Head) {
	if failure == nil {
		return
	}
	body, kept := keptBody(failure.ExtraFields.RawResponse)
	failure.ExtraFields.RawRequest, failure.ExtraFields.RawResponse, failure.Type = nil, nil, nil
	if failure.Error == nil {
		failure.Error = &schemas.ErrorField{}
	}
	field := failure.Error
	if own, ok := errors.AsType[*Error](field.Error); ok {
		raise(failure, own)
		return
	}
	ended := Success
	if !kept {
		ended = interruption(field)
	}
	switch {
	case ended == Cancelled, ended == Timeout:
		interrupt(failure, ended)
	case head.Status >= http.StatusMultipleChoices:
		// The status refuses the call even when the connection broke in the middle of the body.
		if !kept && ended == Success {
			body = decoded(field)
		}
		state(failure, readBody(body), head)
		failure.StatusCode = &head.Status
	case ended == ConnectionError:
		interrupt(failure, ConnectionError)
	case head.Status == 0:
		// Core failed before it sent the call.
		if field.Error == nil {
			field.Error = errUnsent
		}
		field.Error = &utils.NotSentError{Err: field.Error}
		interrupt(failure, Unknown)
	case kept && statesFailure(body):
		state(failure, readBody(body), head)
	case !failure.IsBifrostError && (field.Type != nil || !kept && (field.Error == nil || field.Code != nil)):
		// Core read this error from an event of the stream, or its type from the end of a whole answer.
		state(failure, readBody(decoded(field)), head)
	case !kept && errors.Is(field.Error, bufio.ErrTooLong):
		field.Error = ErrLargeAnswer
		raise(failure, ErrLargeAnswer)
	case !kept && field.Error != nil && field.Message != schemas.ErrProviderResponseUnmarshal:
		interrupt(failure, ConnectionError) // The stream broke off.
	case field.Message == schemas.ErrProviderResponseEmpty, kept && endsEarly(body):
		interrupt(failure, ConnectionError) // The answer broke off, although its connection closed as after a whole one.
	default:
		field.Error = ErrInvalidAnswer
		raise(failure, ErrInvalidAnswer)
	}
}

// errUnsent stands for the cause of a call that core did not send, when core gives none.
var errUnsent = errors.New("the call was not sent")

// interruption says how a call ended that core got no whole answer to, or is Success.
func interruption(field *schemas.ErrorField) Outcome {
	var network net.Error
	switch kind, cause := text(field.Type), field.Error; {
	case kind == schemas.RequestCancelled, errors.Is(cause, context.Canceled):
		return Cancelled
	case kind == schemas.RequestTimedOut, errors.Is(cause, context.DeadlineExceeded), errors.Is(cause, fasthttp.ErrTimeout),
		errors.Is(cause, utils.ErrStreamIdleTimeout), errors.As(cause, &network) && network.Timeout():
		return Timeout
	case kind == schemas.ProviderConnectionFailed:
		return ConnectionError
	}
	return Success
}

// interrupt makes failure an Error of outcome that keeps core's Go error, which can prove that the
// provider never got the call (utils.RequestNotSent).
func interrupt(failure *schemas.BifrostError, outcome Outcome) {
	own := New(outcome)
	own.cause = failure.Error.Error
	failure.Error.Error = own
	raise(failure, own)
}

// state makes a failure one that the provider stated.
func state(failure *schemas.BifrostError, provider said, head Head) {
	if provider.code == "" && provider.kind == "" {
		// AWS names some errors only here, before a colon and its own namespace.
		name, _, _ := strings.Cut(head.Header("x-amzn-errortype"), ":")
		provider.kind = identifier(name)
	}
	failure.IsBifrostError, failure.StatusCode = false, nil
	if provider.status != 0 {
		failure.StatusCode = &provider.status
	}
	field := failure.Error
	field.Type, field.Code, field.Param, field.Message = named(provider.kind), named(provider.code), nil, provider.message
	if provider.param != "" {
		field.Param = provider.param
	}
	if wait, asked := askedWait(head); asked {
		failure.ExtraFields.RetryAfter = wait.Milliseconds()
	} else if provider.wait > 0 {
		failure.ExtraFields.RetryAfter = provider.wait.Milliseconds()
	}
}

// askedWait is how long the provider's headers ask callers to wait, read as the SDKs of OpenAI and
// Anthropic do: retry-after-ms first, and then Retry-After in seconds or as a date.
func askedWait(head Head) (time.Duration, bool) {
	if wait, ok := retry.AfterMilliseconds(head.Header("retry-after-ms")); ok {
		return wait, true
	}
	return retry.After(head.Header("retry-after"), time.Now())
}

// maxErrorBody bounds the bodies that are read. Real ones are far smaller, although a validation
// error can quote the value that it refuses.
const maxErrorBody = 1 << 20

// keptBody is the body that core kept with a failure: its bytes, its text, or the value that core
// decoded from its JSON.
func keptBody(raw any) (body []byte, kept bool) {
	switch value := raw.(type) {
	case nil:
		return nil, false
	case json.RawMessage:
		body = value
	case []byte:
		body = value
	case string:
		body = []byte(value)
	default:
		body, _ = json.Marshal(value)
	}
	return bytes.TrimSpace(body), true
}

// endsEarly reports a body that ends before its JSON does.
func endsEarly(body []byte) bool {
	err := json.NewDecoder(bytes.NewReader(body)).Decode(new(json.RawMessage))
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// decoded writes an error that core decoded itself as the JSON that it came from.
func decoded(field *schemas.ErrorField) []byte {
	body, _ := json.Marshal(map[string]any{"message": field.Message, "type": field.Type, "code": field.Code, "param": field.Param})
	return body
}

// statesFailure reports a body that is an error, in an answer that began as a success.
func statesFailure(body []byte) bool {
	if len(body) > maxErrorBody || !gjson.ValidBytes(body) {
		return false
	}
	value := gjson.ParseBytes(body)
	if value.IsArray() {
		value = value.Get("0")
	}
	stated := value.Get("error")
	return stated.IsObject() || stated.Type == gjson.String || value.Get("response.error").IsObject() ||
		value.Get("type").Str == "error" || strings.EqualFold(value.Get("object").Str, "error")
}

// said is what an error says about itself. An empty field says nothing.
type said struct {
	message string
	// code and kind are names that a program can compare.
	code, kind, param string
	// status is the HTTP status that the error names in its own body.
	status int
	wait   time.Duration
}

// or fills what s leaves open from an error that says less about the failure.
func (s said) or(other said) said {
	return said{
		message: cmp.Or(s.message, other.message), code: cmp.Or(s.code, other.code), kind: cmp.Or(s.kind, other.kind),
		param: cmp.Or(s.param, other.param), status: cmp.Or(s.status, other.status), wait: cmp.Or(s.wait, other.wait),
	}
}

// readBody reads the body of an error. One that is not JSON is its own message, unless it is a web
// page, which a proxy before the provider sends, or no text.
func readBody(body []byte) said {
	switch {
	case len(body) == 0, len(body) > maxErrorBody:
		return said{}
	case gjson.ValidBytes(body):
		return read(gjson.ParseBytes(body), maxNesting)
	case body[0] == '<', !utf8.Valid(body):
		return said{}
	}
	return said{message: string(body)}
}

// maxNesting bounds how far read goes into an error. Chutes' {"detail":"Invalid request:
// {\"detail\":{\"error\":{\"message\":…}}}"} takes six steps.
const maxNesting = 12

// read reads an error in every form that the providers give it, and that the services behind them
// do. One service often puts the whole error of the next into its own message, so the innermost
// error that has a message speaks first, and those around it fill what it leaves open.
func read(value gjson.Result, depth int) said {
	switch {
	case depth == 0:
		return said{}
	case value.IsArray():
		return read(value.Get("0"), depth-1)
	case value.Type == gjson.String:
		return readText(value.Str, depth)
	case !value.IsObject():
		return said{}
	}
	inner := readDetails(value.Get("details"), depth-1)
	// An error object says more than a text beside it.
	for _, texts := range [...]bool{false, true} {
		for _, name := range [...]string{"response.error", "message", "Message", "msg", "error", "detail"} {
			if member := value.Get(name); inner.message == "" && (member.Type == gjson.String) == texts {
				inner = read(member, depth-1).or(inner)
			}
		}
	}
	code := value.Get("code")
	return inner.or(said{
		code: identifier(code.Str), status: errorStatus(code),
		// Google names the failure in status.
		kind:  cmp.Or(identifier(value.Get("type").Str), identifier(value.Get("status").Str)),
		param: cmp.Or(value.Get("param").Str, location(value.Get("loc"))),
	})
}

// chutesRefusal is what Chutes puts before the error of a model server, once for each of its own
// services on the way.
const chutesRefusal = "Invalid request: "

// bedrockModelError is the text in which Bedrock passes on the error of a model that it runs in the
// Region of the request.
var bedrockModelError = regexp.MustCompile(
	`^ErrorEvent \{ error: APIError \{ type: "([^"]*)", code: [^,]*, message: ("(?:[^"\\]|\\.)*"), param: (?:None|Some\("([^"]*)"\)) \} \}$`)

// readText reads a message, or the error of another service that is the whole message. An error
// that a message only quotes counts for nothing, since the quote can be the client's own text.
func readText(message string, depth int) said {
	message = strings.TrimSpace(message)
	passed := message
	for strings.HasPrefix(passed, chutesRefusal) {
		passed = passed[len(chutesRefusal):]
	}
	if (strings.HasPrefix(passed, "{") || strings.HasPrefix(passed, "[")) && gjson.Valid(passed) {
		if inner := read(gjson.Parse(passed), depth-1); inner.message != "" {
			return inner
		}
	}
	if fields := bedrockModelError.FindStringSubmatch(message); fields != nil {
		if unquoted, err := strconv.Unquote(fields[2]); err == nil {
			return said{message: unquoted, kind: identifier(fields[1]), param: fields[3]}
		}
	}
	return said{message: message}
}

// readDetails reads what the details of an error add: Anthropic's error_code, a validation error,
// or one of Google's details, which name a reason, a field or a wait
// (https://google.aip.dev/193#statusdetails).
func readDetails(details gjson.Result, depth int) said {
	if !details.IsArray() {
		return said{code: identifier(details.Get("error_code").Str)}
	}
	var found said
	for _, detail := range details.Array() {
		if detail.Get("msg").Exists() {
			found = found.or(read(detail, depth))
			continue
		}
		wait, _ := time.ParseDuration(detail.Get("retryDelay").Str)
		found = found.or(said{
			code: identifier(detail.Get("reason").Str), param: detail.Get("fieldViolations.0.field").Str, wait: max(0, wait),
		})
	}
	return found
}

// location writes where a validation error is as OpenAI writes a parameter: messages[0].role.
func location(path gjson.Result) string {
	var written strings.Builder
	for index, step := range path.Array() {
		switch {
		case index == 0 && step.Str == "body":
		case step.Type == gjson.Number:
			fmt.Fprintf(&written, "[%d]", step.Int())
		default:
			if written.Len() > 0 {
				written.WriteByte('.')
			}
			written.WriteString(step.String())
		}
	}
	return written.String()
}

// errorStatus is the HTTP status that an error names as its code, or 0.
func errorStatus(code gjson.Result) int {
	if status := code.Int(); status >= http.StatusBadRequest && status <= 599 {
		return int(status)
	}
	return 0
}

// MaxCodeBytes bounds the name of a failure. The longest that providers send are under 40 bytes, such
// as unsupported_country_region_territory.
const MaxCodeBytes = 48

// identifiers are names that a program can compare.
var identifiers = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,` + strconv.Itoa(MaxCodeBytes-1) + `}$`)

// identifier returns name when it is one, and not a number, a sentence, or the name of the event
// that brings the error.
func identifier(name string) string {
	name = strings.TrimSpace(name)
	if name == "error" || name == "response.failed" || !identifiers.MatchString(name) {
		return ""
	}
	return name
}

func named(name string) *string {
	if name == "" {
		return nil
	}
	return &name
}
