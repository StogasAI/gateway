package billing

import "time"

// Arrival is what a request's record says of how the request came in: who sent it, when and how, and
// which gateway took it.
type Arrival struct {
	StartedAt time.Time
	// RequestedModels are the models that the request named, as the record keeps them.
	RequestedModels []string
	// Token is what the request carried in place of the key's secret, or nil.
	Token     *TokenCredential
	SessionID string
	Trace     TraceContext
	App       App
	// UserAgent is what the client's User-Agent header says, as the record keeps it.
	UserAgent string
	Agent     Agent
	// Metadata is the caller's, as the redaction of its policies left it.
	Metadata map[string]string
	// EncryptionKeyIDs are the roots that the request needs, sorted: those of every pair it may try.
	EncryptionKeyIDs []string
	// MissingEncryptionKeyIDs are the roots that the request did not send, sorted, each of which left a
	// credential or its policies out of the request's plan.
	MissingEncryptionKeyIDs []string
	Transport               string
	KeyExchange             string
	ClientCountry           string // as records name it (policy.Client.RecordedCountry)
	NodeID                  string
	GatewayVersion          string
}

// App names the application that sent a request, as its attribution headers give it.
type App struct {
	Title string
	URL   string
}

// Agent names the agent that sent a request. An empty ID names the session's main conversation,
// and an empty parent ID says that the main conversation started the agent.
type Agent struct {
	ID       string
	ParentID string
	Name     string
}

// TraceContext is the caller's W3C trace context, from the traceparent and tracestate headers
// that OpenTelemetry clients send, so a log can be found from the client's trace and a trace
// export joins it. Providers never receive either header.
type TraceContext struct {
	TraceID, ParentSpanID string
	// Flags are the trace flags that the traceparent's version defines: sampled and random for
	// version 00, and sampled alone for a later version, whose other flags can mean other things.
	Flags byte
	// State is the caller's tracestate: its list members joined by commas, or empty.
	State string
}
