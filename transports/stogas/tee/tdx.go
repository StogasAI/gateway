// Package tee verifies the evidence of hardware vendors, for every provider
// that runs inference in a TEE: an Intel TDX quote against Intel's roots and
// collateral, and NVIDIA GPU evidence through NVIDIA's remote verifier. It
// knows no provider. A provider's package fetches its evidence, checks what
// the evidence binds to and which measurements it accepts, and calls this
// package for the vendor's part. The hardware that this package accepts is
// code that a gateway release measures, never fetched data.
package tee

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/go-tdx-guest/abi"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tdx-guest/verify"
	"golang.org/x/sync/singleflight"

	"github.com/maximhq/bifrost/transports/stogas/http2health"
	"github.com/maximhq/bifrost/transports/stogas/retry"
)

// ErrTDX is a quote that is not a production TD's or that Intel's signature,
// collateral or revocations do not support.
var ErrTDX = errors.New("failed Intel TDX verification")

// ErrCollateral is a quote that could not be checked because Intel's collateral could not be read.
// It says nothing about the quote.
var ErrCollateral = errors.New("Intel TDX collateral is unavailable")

const (
	maxTDXQuoteSize      = 128 << 10
	maxCollateralSize    = 8 << 20
	maxCollateralEntries = 64
	// Collateral is read again after 1 to 2 hours, at a random point so that gateways which
	// started together do not all ask Intel at once. Intel signs each document to stay current
	// for about a month, and Intel's own caching service reads it once a day.
	collateralRefreshAfter = 2 * time.Hour
	// A verified copy that cannot be read again stays in use this long, but never past the date
	// that Intel signed for its next update.
	collateralStaleFor = 24 * time.Hour
	// After a failed read, the cached copy serves 2.5 to 5 minutes before the next try.
	collateralRetryAfter  = 5 * time.Minute
	collateralHTTPTimeout = 20 * time.Second
)

var intelCollateralHosts = map[string]struct{}{
	"api.trustedservices.intel.com":          {},
	"certificates.trustedservices.intel.com": {},
}

//go:embed intel-sgx-root-ca.pem
var intelSGXRootCAPEM []byte

func loadIntelRoot() (*x509.Certificate, error) {
	block, _ := pem.Decode(intelSGXRootCAPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("parse pinned Intel SGX root CA")
	}
	return x509.ParseCertificate(block.Bytes)
}

// Quote is the TDX quote of a production TD that the host gave no
// configuration or owner identity. Its fields mean nothing until Verify
// accepts it.
type Quote struct {
	raw  []byte
	body *tdxpb.TDQuoteBody
}

// ParseQuote reads a version 4 quote and refuses one whose TD is not a
// production TD.
func ParseQuote(raw []byte) (*Quote, error) {
	if len(raw) == 0 || len(raw) > maxTDXQuoteSize {
		return nil, fmt.Errorf("%w: malformed TDX quote", ErrTDX)
	}
	parsed, err := abi.QuoteToProto(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: parse TDX quote", ErrTDX)
	}
	quote, ok := parsed.(*tdxpb.QuoteV4)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported TDX quote type %T", ErrTDX, parsed)
	}
	body := quote.GetTdQuoteBody()
	if body == nil {
		return nil, fmt.Errorf("%w: TDX quote body is missing", ErrTDX)
	}
	if err := validateTDAttributes(body.GetTdAttributes()); err != nil {
		return nil, err
	}
	if err := validateTDOwnerFields(body); err != nil {
		return nil, err
	}
	if len(body.GetRtmrs()) != 4 {
		return nil, fmt.Errorf("%w: quote has no RTMR set", ErrTDX)
	}
	return &Quote{raw: raw, body: body}, nil
}

// ReportData is the 64 bytes that the TD chose, which bind the quote to what
// the provider's protocol requires, such as a nonce and a key.
func (q *Quote) ReportData() []byte { return q.body.GetReportData() }

// Registers are the TD's measurements: MRTD, then RTMR 0 to 3.
func (q *Quote) Registers() [5][]byte {
	rtmrs := q.body.GetRtmrs()
	return [5][]byte{q.body.GetMrTd(), rtmrs[0], rtmrs[1], rtmrs[2], rtmrs[3]}
}

// TDX verifies quotes against Intel's pinned root, with Intel's collateral
// and revocation lists. One serves every provider, so they share its cache of
// collateral, which Intel requires of a production caller.
type TDX struct {
	collateral *collateralGetter
	roots      *x509.CertPool
}

// NewTDX takes an observer of the calls that read Intel's collateral, or nil.
func NewTDX(observe CallObserver) (*TDX, error) {
	root, err := loadIntelRoot()
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	collateral := newCollateralGetter()
	collateral.observe = observe
	collateral.check = func(rawURL string, header http.Header, body []byte, now time.Time) (collateralDates, error) {
		return checkCollateral(rawURL, header, body, root, now)
	}
	return &TDX{collateral: collateral, roots: roots}, nil
}

// CollateralStale reports whether a cached copy of Intel's collateral is serving because the
// last read of it failed. It stays true until a read of that document succeeds.
func (v *TDX) CollateralStale() bool {
	return v.collateral.stale(time.Now())
}

func (v *TDX) Close() {
	if v != nil {
		v.collateral.close()
	}
}

// Verify checks Intel's signature on the quote, the collateral that covers
// its platform and that none of its certificates is revoked. A quote whose
// collateral cannot be read fails with ErrCollateral instead of ErrTDX.
func (v *TDX) Verify(ctx context.Context, quote *Quote, now time.Time) error {
	getter := &scopedCollateralGetter{shared: v.collateral}
	if err := verify.RawTdxQuoteContext(ctx, quote.raw, &verify.Options{
		CheckRevocations: true,
		GetCollateral:    true,
		Getter:           getter,
		Now: &verify.TimeSet{
			PckCertChain: now,
			TcbInfo:      now,
			QeIdentity:   now,
			PckCrl:       now,
			RootCaCrl:    now,
		},
		TrustedRoots: v.roots,
	}); err != nil {
		if getter.failed != nil {
			return fmt.Errorf("%w: %w", ErrCollateral, getter.failed)
		}
		return fmt.Errorf("%w: TDX signature or collateral validation", ErrTDX)
	}
	return nil
}

// collateralDates are the dates that Intel signs in a document: when it issued the document and
// when it replaces it.
type collateralDates struct {
	issued     time.Time
	nextUpdate time.Time
}

type collateralEntry struct {
	headers map[string][]string
	body    []byte
	dates   collateralDates
	// refreshAt is when the next use reads the entry again, and expiresAt when it is dropped
	// even if no read succeeded.
	refreshAt time.Time
	expiresAt time.Time
	// stale is set while the entry serves in place of a read that failed.
	stale bool
}

type collateralGetter struct {
	client *http.Client
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.RWMutex
	cache  map[string]collateralEntry
	flight singleflight.Group
	// check verifies a document that Intel returned and returns the dates that Intel signed in it.
	check   func(rawURL string, header http.Header, body []byte, now time.Time) (collateralDates, error)
	observe CallObserver
}

func newCollateralGetter() *collateralGetter {
	ctx, cancel := context.WithCancel(context.Background())
	return &collateralGetter{
		ctx:    ctx,
		cancel: cancel,
		client: &http.Client{
			Transport: &http.Transport{
				ForceAttemptHTTP2:      true,
				MaxIdleConns:           16,
				MaxIdleConnsPerHost:    8,
				IdleConnTimeout:        30 * time.Second,
				TLSHandshakeTimeout:    10 * time.Second,
				MaxResponseHeaderBytes: 64 << 10,
				TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
				HTTP2:                  http2health.Config(),
			},
			Timeout: collateralHTTPTimeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("disallowed Intel collateral redirect")
			},
		},
		cache: make(map[string]collateralEntry),
	}
}

// stale reports whether a cached copy serves in place of a read that failed.
func (g *collateralGetter) stale(now time.Time) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, entry := range g.cache {
		if entry.stale && now.Before(entry.expiresAt) {
			return true
		}
	}
	return false
}

func (g *collateralGetter) get(ctx context.Context, rawURL string) (map[string][]string, []byte, error) {
	now := time.Now()
	g.mu.RLock()
	entry, ok := g.cache[rawURL]
	g.mu.RUnlock()
	if ok && now.Before(entry.refreshAt) {
		return cloneHeaders(entry.headers), slices.Clone(entry.body), nil
	}
	resultChannel := g.flight.DoChan(rawURL, func() (any, error) {
		now := time.Now()
		g.mu.RLock()
		cached, exists := g.cache[rawURL]
		g.mu.RUnlock()
		if exists && now.Before(cached.refreshAt) {
			return cached, nil
		}
		parsed, err := url.Parse(rawURL)
		if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Fragment != "" || parsed.Port() != "" {
			return nil, errors.New("invalid Intel collateral URL")
		}
		if _, allowed := intelCollateralHosts[parsed.Hostname()]; !allowed {
			return nil, errors.New("disallowed Intel collateral URL host")
		}
		requestContext, cancel := context.WithTimeout(g.ctx, collateralHTTPTimeout)
		defer cancel()
		var storedAt time.Time
		var dates collateralDates
		// A damaged or outdated answer must not replace a copy that Intel signed.
		headers, body, err := g.fetch(requestContext, parsed.String(), func(headers http.Header, body []byte) (err error) {
			storedAt = time.Now()
			dates, err = g.check(rawURL, headers, body, storedAt)
			return err
		})
		if err != nil {
			storedAt = time.Now()
			if !exists || !storedAt.Before(cached.expiresAt) {
				return nil, err
			}
			// Intel cannot be read, so the copy it signed serves until the next try.
			cached.refreshAt = storedAt.Add(retry.Jitter(collateralRetryAfter))
			cached.stale = true
			g.store(rawURL, cached, storedAt)
			return cached, nil
		}
		if exists && dates.issued.Before(cached.dates.issued) && storedAt.Before(cached.dates.nextUpdate) {
			// Intel's servers can return a document that Intel issued before the copy in use, which
			// may lack a revocation or a TCB change that the copy has. The newer one keeps serving.
			headers, body, dates = cached.headers, cached.body, cached.dates
		}
		expiresAt := storedAt.Add(collateralStaleFor)
		if dates.nextUpdate.Before(expiresAt) {
			expiresAt = dates.nextUpdate
		}
		fresh := collateralEntry{
			headers:   headers,
			body:      slices.Clone(body),
			dates:     dates,
			refreshAt: storedAt.Add(retry.Jitter(collateralRefreshAfter)),
			expiresAt: expiresAt,
		}
		g.store(rawURL, fresh, storedAt)
		return fresh, nil
	})
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case result := <-resultChannel:
		if result.Err != nil {
			return nil, nil, result.Err
		}
		entry = result.Val.(collateralEntry)
		return cloneHeaders(entry.headers), slices.Clone(entry.body), nil
	}
}

// fetch returns a 200 answer that accept takes. accept runs inside the observed call, so an
// answer that Intel did not sign correctly counts as a failed call for the alert.
func (g *collateralGetter) fetch(
	ctx context.Context,
	rawURL string,
	accept func(http.Header, []byte) error,
) (map[string][]string, []byte, error) {
	var headers map[string][]string
	var body []byte
	err := retry.Read(ctx, false, 2*time.Second, func() (err error) {
		status, started := 0, time.Now()
		if g.observe != nil {
			defer func() { g.observe(status, time.Since(started), err) }()
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return err
		}
		response, err := g.client.Do(request)
		if err != nil {
			return err
		}
		status = response.StatusCode
		candidate, readErr := io.ReadAll(io.LimitReader(response.Body, maxCollateralSize+1))
		closeErr := response.Body.Close()
		switch {
		case readErr != nil:
			return readErr
		case closeErr != nil:
			return closeErr
		case len(candidate) > maxCollateralSize:
			return errors.New("oversized Intel collateral response")
		case response.StatusCode == http.StatusOK:
			if err := accept(response.Header, candidate); err != nil {
				return err
			}
			headers = cloneHeaders(response.Header)
			body = candidate
			return nil
		default:
			return &retry.StatusError{
				Operation:  "GET Intel collateral",
				StatusCode: response.StatusCode,
				RetryAfter: retryAfter(response),
			}
		}
	})
	return headers, body, err
}

func (g *collateralGetter) store(rawURL string, fresh collateralEntry, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for key, cached := range g.cache {
		if !now.Before(cached.expiresAt) {
			delete(g.cache, key)
		}
	}
	if _, exists := g.cache[rawURL]; !exists && len(g.cache) >= maxCollateralEntries {
		var oldestKey string
		var oldestExpiry time.Time
		for key, cached := range g.cache {
			if oldestKey == "" || cached.expiresAt.Before(oldestExpiry) ||
				(cached.expiresAt.Equal(oldestExpiry) && key < oldestKey) {
				oldestKey = key
				oldestExpiry = cached.expiresAt
			}
		}
		delete(g.cache, oldestKey)
	}
	g.cache[rawURL] = fresh
}

// scopedCollateralGetter serves one verification and keeps the read that failed it.
type scopedCollateralGetter struct {
	shared *collateralGetter
	failed error
}

func (g *scopedCollateralGetter) Get(rawURL string) (map[string][]string, []byte, error) {
	return g.GetContext(context.Background(), rawURL)
}

func (g *scopedCollateralGetter) GetContext(ctx context.Context, rawURL string) (map[string][]string, []byte, error) {
	headers, body, err := g.shared.get(ctx, rawURL)
	if err != nil && g.failed == nil {
		g.failed = err
	}
	return headers, body, err
}

func (g *collateralGetter) close() {
	if g == nil {
		return
	}
	if g.cancel != nil {
		g.cancel()
	}
	if g.client == nil {
		return
	}
	if transport, ok := g.client.Transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
}

// checkCollateral verifies a document of Intel's collateral, chosen by its address, before the
// cache keeps it: Intel's signature from the pinned root, and a next update that is still ahead.
// It returns the document's dates. The quote verifier checks the same again for every quote.
func checkCollateral(rawURL string, header http.Header, body []byte, root *x509.Certificate, now time.Time) (collateralDates, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return collateralDates{}, err
	}
	switch path := parsed.Path; {
	case strings.HasSuffix(path, "/tcb"):
		return checkSignedCollateral(header, "Tcb-Info-Issuer-Chain", body, "tcbInfo", root, now)
	case strings.HasSuffix(path, "/qe/identity"):
		return checkSignedCollateral(header, "Sgx-Enclave-Identity-Issuer-Chain", body, "enclaveIdentity", root, now)
	case strings.HasSuffix(path, "/pckcrl"):
		signer, err := collateralSigner(header, "Sgx-Pck-Crl-Issuer-Chain", root, now)
		if err != nil {
			return collateralDates{}, err
		}
		return checkRevocationList(body, signer, now)
	case parsed.Hostname() == "certificates.trustedservices.intel.com":
		// The root's own revocation list, at the address that the root certificate names.
		return checkRevocationList(body, root, now)
	default:
		return collateralDates{}, fmt.Errorf("unknown Intel collateral %s", path)
	}
}

// collateralSigner returns the first certificate of an issuer chain header, once it chains to
// the root.
func collateralSigner(header http.Header, name string, root *x509.Certificate, now time.Time) (*x509.Certificate, error) {
	values := header.Values(name)
	if len(values) != 1 {
		return nil, fmt.Errorf("Intel collateral has no %s header", name)
	}
	chain, err := url.QueryUnescape(values[0])
	if err != nil {
		return nil, fmt.Errorf("decode Intel %s: %w", name, err)
	}
	block, _ := pem.Decode([]byte(chain))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("parse Intel %s", name)
	}
	signer, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse Intel %s: %w", name, err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := signer.Verify(x509.VerifyOptions{
		Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("verify Intel %s: %w", name, err)
	}
	return signer, nil
}

// checkSignedCollateral verifies a JSON document that Intel signs: the signature covers the
// named field's bytes as Intel sent them.
func checkSignedCollateral(header http.Header, chain string, body []byte, field string, root *x509.Certificate, now time.Time) (collateralDates, error) {
	signer, err := collateralSigner(header, chain, root, now)
	if err != nil {
		return collateralDates{}, err
	}
	var document struct {
		Signature string `json:"signature"`
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || json.Unmarshal(body, &document) != nil || len(fields[field]) == 0 {
		return collateralDates{}, fmt.Errorf("Intel collateral has no %s", field)
	}
	signature, err := hex.DecodeString(document.Signature)
	if err != nil {
		return collateralDates{}, errors.New("Intel collateral signature is not hexadecimal")
	}
	der, err := abi.SignatureToDER(signature)
	if err != nil {
		return collateralDates{}, err
	}
	if err := signer.CheckSignature(x509.ECDSAWithSHA256, fields[field], der); err != nil {
		return collateralDates{}, fmt.Errorf("verify Intel %s: %w", field, err)
	}
	var dates struct {
		IssueDate  time.Time `json:"issueDate"`
		NextUpdate time.Time `json:"nextUpdate"`
	}
	if err := json.Unmarshal(fields[field], &dates); err != nil || !now.Before(dates.NextUpdate) {
		return collateralDates{}, fmt.Errorf("Intel %s is past its next update", field)
	}
	return collateralDates{issued: dates.IssueDate, nextUpdate: dates.NextUpdate}, nil
}

func checkRevocationList(body []byte, signer *x509.Certificate, now time.Time) (collateralDates, error) {
	list, err := x509.ParseRevocationList(body)
	if err != nil {
		return collateralDates{}, fmt.Errorf("parse Intel revocation list: %w", err)
	}
	if err := list.CheckSignatureFrom(signer); err != nil {
		return collateralDates{}, fmt.Errorf("verify Intel revocation list: %w", err)
	}
	if !now.Before(list.NextUpdate) {
		return collateralDates{}, errors.New("Intel revocation list is past its next update")
	}
	return collateralDates{issued: list.ThisUpdate, nextUpdate: list.NextUpdate}, nil
}

func cloneHeaders(source map[string][]string) map[string][]string {
	clone := make(map[string][]string, len(source))
	for key, values := range source {
		clone[key] = slices.Clone(values)
	}
	return clone
}

// The one TD attribute bit that a production TD sets, in the quote's little-endian order (Intel TDX
// module ABI).
const tdAttributeSEPTVEDisable = 1 << 28

// validateTDAttributes requires exactly the attributes of a production TD. Without SEPT_VE_DISABLE
// the host can raise #VE exceptions in the TD as it touches private memory, which the Linux guest
// kernel refuses to run with. Every other bit is refused: bits 0 to 7 mark a TD that the host can
// debug or profile, a migratable TD hands its keys to a migration service that the quote does not
// identify, and a bit that this code does not know has no reviewed meaning. On November 18, 2026
// every instance of Chutes' 11 TEE deployments reported SEPT_VE_DISABLE and no other bit, so a
// provider that turns on a CPU feature bit, such as PKS or Key Locker, fails until that bit is
// reviewed here.
func validateTDAttributes(attributes []byte) error {
	if len(attributes) != 8 {
		return fmt.Errorf("%w: TDX attributes are invalid", ErrTDX)
	}
	if binary.LittleEndian.Uint64(attributes) != tdAttributeSEPTVEDisable {
		return fmt.Errorf("%w: TDX attributes are not those of a production TD", ErrTDX)
	}
	return nil
}

// validateTDOwnerFields requires that the host gave the TD no configuration or owner identity.
// MRCONFIGID, MROWNER and MROWNERCONFIG are values that the host sets when it creates the TD, and
// a provider's published measurements cover none of them, so a guest that read one would run
// with input that no reference value describes. Every instance of Chutes reported all three as
// zero on November 18, 2026. A provider whose measurements cover one needs its own check here.
func validateTDOwnerFields(body *tdxpb.TDQuoteBody) error {
	for _, field := range [][]byte{body.GetMrConfigId(), body.GetMrOwner(), body.GetMrOwnerConfig()} {
		if len(field) != 48 || !bytes.Equal(field, make([]byte, 48)) {
			return fmt.Errorf("%w: TDX quote carries a host-set configuration or owner value", ErrTDX)
		}
	}
	return nil
}

// CallObserver receives each HTTP call to a vendor's service, retries included: the status of
// its answer, or 0 when none arrived, how long it took and the error that failed it.
type CallObserver func(status int, latency time.Duration, err error)

// retryAfter is the wait that a vendor's reply asks for, or 0.
func retryAfter(response *http.Response) time.Duration {
	wait, _ := retry.After(response.Header.Get("Retry-After"), time.Now())
	return wait
}
