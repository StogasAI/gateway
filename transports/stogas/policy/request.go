package policy

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
)

// maxRequestSourceBytes bounds the policy that a request brings.
const maxRequestSourceBytes = 16 << 10

// ErrRequestPolicyDenied is a request policy that the saved policies do not allow.
var ErrRequestPolicyDenied = errors.New("request policy is not permitted by this API key")

// RequestDeniedError is ErrRequestPolicyDenied with the sections that the saved policies do not let
// the request set.
type RequestDeniedError struct{ Sections []string }

func (e *RequestDeniedError) Error() string {
	return ErrRequestPolicyDenied.Error() + ": " + strings.Join(e.Sections, ", ")
}

func (e *RequestDeniedError) Unwrap() error { return ErrRequestPolicyDenied }

// Request is compiled once, then applied to each candidate's immutable saved
// policy. An encrypted request policy is decrypted only after a candidate's
// saved policy permits every section it sets, and then once for all of them.
type Request struct {
	sections Permission
	// digest names the document as the request sent it, the hash that a saved policy with the
	// same content has.
	digest    string
	source    *Source
	open      func() (*Source, error)
	permitted atomic.Bool
}

func CompileRequest(raw []byte, organizationID string, key customerkey.Keys) (*Request, error) {
	if len(raw) > maxRequestSourceBytes {
		return nil, configError("The policy of a request holds at most %s bytes", setting.Number(maxRequestSourceBytes))
	}
	document, err := ParseSourceDocument(raw)
	if err != nil {
		return nil, err
	}
	if denied := document.usedSections &^ requestPermissions; denied != 0 {
		return nil, setting.At(denied.sectionNames()[0], "The policy of a request cannot set this")
	}
	request := &Request{sections: document.usedSections, digest: document.Digest()}
	if document.Encrypted() {
		request.open = sync.OnceValues(func() (*Source, error) { return document.Open(organizationID, key) })
		return request, nil
	}
	request.source, err = document.Open(organizationID, key)
	if err != nil {
		return nil, err
	}
	return request, nil
}

// Digest is the SHA-512 that request records give the request's own policy.
func (r *Request) Digest() string {
	if r == nil {
		return ""
	}
	return r.digest
}

// opened returns the request's source, decrypting it on first use. Callers
// check permission first.
func (r *Request) opened() (*Source, error) {
	if r.open == nil {
		return r.source, nil
	}
	return r.open()
}

// ApplyRequest returns a new immutable configuration. Request settings never
// modify a cached saved policy or remove its restrictions.
func ApplyRequest(parent *Config, request *Request) (*Config, error) {
	if request == nil {
		return parent, nil
	}
	if parent == nil {
		return nil, ErrRequestPolicyDenied
	}
	if denied := request.sections &^ Permission(parent.RequestPermission); denied != 0 {
		return nil, &RequestDeniedError{denied.sectionNames()}
	}
	request.permitted.Store(true)
	// Its encrypted settings opened only with keys that the request sent under
	// registered labels.
	source, err := request.opened()
	if err != nil {
		return nil, err
	}
	if len(parent.sources) == 0 {
		return nil, errors.New("a request policy joins a chain without its saved policies")
	}
	// The saved chain already leaves out the rules that it skips.
	if err := source.validateTargets(RequestScope); err != nil {
		return nil, err
	}
	sources := append([]ScopedSource{}, parent.sources...)
	sources = append(sources, ScopedSource{Scope: RequestScope, Value: source})
	return composeApplied(sources)
}

// CheckNames refuses the policy of a request when an entry of its lists names a record of another
// kind as a model, because the list would not cover what the entry means. A save refuses such an
// entry in the same way. ApplyRequest must have permitted the policy.
func (r *Request) CheckNames(names *Names) error {
	source, err := r.opened()
	if err != nil {
		return err
	}
	for list := range source.lists {
		if correction := list.read(names).correction; correction != "" {
			return configError("%s", correction)
		}
	}
	return nil
}

// CompileRedaction compiles the request policy's redaction once ApplyRequest
// has permitted it.
func (r *Request) CompileRedaction() (*redaction.Policy, error) {
	if r == nil {
		return nil, nil
	}
	if !r.permitted.Load() {
		return nil, ErrRequestPolicyDenied
	}
	source, err := r.opened()
	if err != nil {
		return nil, err
	}
	return CompileRedaction(source.Config)
}
