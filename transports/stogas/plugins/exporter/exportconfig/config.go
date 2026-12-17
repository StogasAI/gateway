// Package exportconfig owns the portable export policy contract.
package exportconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"net/textproto"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/awsname"
	"golang.org/x/net/http/httpguts"
)

const (
	// MaxDestinations bounds one policy, counting its rules. The policies of a
	// request combine without a total of their own, as GitHub bounds the
	// webhooks of an organization and of a repository and delivers to both.
	MaxDestinations = 8
	// maxPairs and maxPairBytes bound the headers of a destination, and its
	// resource attributes.
	maxPairs     = 32
	maxPairBytes = 8 << 10
)

// FormatNDJSON posts the records of one request as lines of JSON, which
// databases and log stores read as rows.
const FormatNDJSON = "ndjson"

// An OTLP format posts each record as one OTLP/HTTP trace export in binary Protobuf, whose spans
// carry the attributes of a version of the OpenTelemetry GenAI semantic conventions. Those
// conventions are in development and rename attributes between versions, so each value names its
// version: a later version takes a new value, and an earlier one keeps its attributes, because
// receivers read the version that they know.
const (
	// FormatOTLPGenAI141 follows semantic conventions 1.41, the last release that held the GenAI
	// conventions before they moved to a repository of their own.
	FormatOTLPGenAI141 = "otlp-genai-1.41"
	// FormatOTLPGenAI01 follows release 0.1 of the GenAI semantic conventions repository.
	FormatOTLPGenAI01 = "otlp-genai-0.1"
)

// CompressionGzip sends each request body as one gzip member.
const CompressionGzip = "gzip"

// The placeholders of a URL's path. Each request replaces them with the values
// of its record, or of the first of several: the record's ID, and the day and
// the hour in UTC when its request started.
const (
	placeholderRequestID = "{request_id}"
	placeholderDate      = "{date}"
	placeholderHour      = "{hour}"
)

// SigningSecretPrefix starts a signing secret, as the Standard Webhooks specification writes one:
// the prefix, then the Base64 of 24 to 64 random bytes.
const SigningSecretPrefix = "whsec_"

// SampleBySession places a request by its session, so that a destination gets every request of a
// session or none of them.
const SampleBySession = "session"

var ErrConfig = errors.New("invalid export configuration")

type Config struct {
	Destinations []Destination `json:"destinations"`
}

// Destination is immutable after validation. URL is the complete ingestion URL,
// whose path can hold placeholders; no path is appended. Headers authenticate
// export delivery, never inference. Format empty posts each record as one JSON
// document. ResourceAttributes describe the resource of a trace. Sample nil
// sends every record, and Content nil sends each of them with its request and
// response bodies. SampleBy empty places each request by itself.
type Destination struct {
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	// SigningSecret signs each JSON record as the Standard Webhooks
	// specification says, so that a receiver can check a record without a secret
	// that travels with it. The signature covers one record as its receiver
	// reads it, so a batch and a compressed record take none.
	// PreviousSigningSecret signs each record beside it while receivers move to a
	// new secret, as the specification has a sender sign with the current and an
	// old key during a rotation.
	SigningSecret         string            `json:"signingSecret,omitempty"`
	PreviousSigningSecret string            `json:"previousSigningSecret,omitempty"`
	SigV4                 *SigV4            `json:"sigv4,omitempty"`
	Format                string            `json:"format,omitempty"`
	ResourceAttributes    map[string]string `json:"resourceAttributes,omitempty"`
	Compression           string            `json:"compression,omitempty"`
	Content               *Content          `json:"content,omitempty"`
	Sample                *Sample           `json:"sample,omitempty"`
	SampleBy              string            `json:"sampleBy,omitempty"`
}

// SigV4 signs each request with AWS Signature Version 4, which S3, the object
// stores that speak its API and AWS's own endpoints check. The gateway signs
// with an access key, or assumes an AWS role with the organization's identity
// token, as it does for a provider credential.
type SigV4 struct {
	Region          string `json:"region"`
	Service         string `json:"service,omitempty"`
	RoleARN         string `json:"roleArn,omitempty"`
	AccessKeyID     string `json:"accessKeyId,omitempty"`
	SecretAccessKey string `json:"secretAccessKey,omitempty"`
}

var (
	scopeName        = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	accessKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	secretKeyPattern = regexp.MustCompile(`^[!-~]{1,256}$`)
	// A signature writes these headers.
	sigV4Headers = []string{"authorization", "x-amz-date", "x-amz-content-sha256", "x-amz-security-token"}
)

// ServiceName is the service that the signature names, S3 unless the
// destination names another.
func (s *SigV4) ServiceName() string {
	if s.Service == "" {
		return "s3"
	}
	return s.Service
}

func (s *SigV4) validate() error {
	valid := scopeName.MatchString(s.ServiceName())
	if s.RoleARN != "" {
		// AWS signs the role in at the Region's own Security Token Service.
		valid = valid && awsname.Region(s.Region) && awsname.Role(s.RoleARN) && s.AccessKeyID == "" && s.SecretAccessKey == ""
	} else {
		// Object stores of other vendors have Regions of their own, such as auto.
		valid = valid && scopeName.MatchString(s.Region) && accessKeyPattern.MatchString(s.AccessKeyID) && secretKeyPattern.MatchString(s.SecretAccessKey)
	}
	if !valid {
		return ErrConfig
	}
	return nil
}

// Trace reports whether the destination gets its records as OTLP traces.
func (d Destination) Trace() bool {
	return d.Format == FormatOTLPGenAI141 || d.Format == FormatOTLPGenAI01
}

// Batches reports whether one request can hold several records. A document of
// JSON holds one.
func (d Destination) Batches() bool { return d.Format != "" }

// Stores reports whether each request makes an object of its own, which the
// record's ID in the URL's path names. Object stores take an object by PUT, and
// a repeated PUT replaces it, so it can follow any failure.
func (d Destination) Stores() bool {
	path, _, _ := strings.Cut(d.URL, "?")
	return strings.Contains(path, placeholderRequestID)
}

// Target is the URL of a request for a record: the destination's, with the
// placeholders of its path replaced.
func (d Destination) Target(requestID string, createdAt time.Time) string {
	path, query, found := strings.Cut(d.URL, "?")
	if strings.Contains(path, "{") {
		createdAt = createdAt.UTC()
		path = strings.NewReplacer(placeholderRequestID, requestID, placeholderDate, createdAt.Format(time.DateOnly), placeholderHour, createdAt.Format("15")).Replace(path)
	}
	if found {
		path += "?" + query
	}
	return path
}

// Clone copies the destination away from the policy that holds it.
func (d Destination) Clone() Destination {
	d.URL, d.SigningSecret, d.PreviousSigningSecret = strings.Clone(d.URL), strings.Clone(d.SigningSecret), strings.Clone(d.PreviousSigningSecret)
	d.Headers, d.ResourceAttributes = clonePairs(d.Headers), clonePairs(d.ResourceAttributes)
	if d.SigV4 != nil {
		d.SigV4 = &SigV4{
			Region: strings.Clone(d.SigV4.Region), Service: strings.Clone(d.SigV4.Service), RoleARN: strings.Clone(d.SigV4.RoleARN),
			AccessKeyID: strings.Clone(d.SigV4.AccessKeyID), SecretAccessKey: strings.Clone(d.SigV4.SecretAccessKey),
		}
	}
	if d.Content != nil {
		content := *d.Content
		d.Content = &content
	}
	if d.Sample != nil {
		sample := *d.Sample
		d.Sample = &sample
	}
	return d
}

func clonePairs(pairs map[string]string) map[string]string {
	result := make(map[string]string, len(pairs))
	for name, value := range pairs {
		result[strings.Clone(name)] = strings.Clone(value)
	}
	return result
}

// Size is the memory of the texts that Clone copies.
func (d Destination) Size() int {
	size := len(d.URL) + len(d.SigningSecret) + len(d.PreviousSigningSecret)
	for _, pairs := range []map[string]string{d.Headers, d.ResourceAttributes} {
		for name, value := range pairs {
			size += len(name) + len(value)
		}
	}
	if s := d.SigV4; s != nil {
		size += len(s.Region) + len(s.Service) + len(s.RoleARN) + len(s.AccessKeyID) + len(s.SecretAccessKey)
	}
	return size
}

// SigningKeys are the keys of the destination's signatures: its signing
// secret's, then its previous secret's. None without a signing secret or for
// secrets that validation would refuse.
func (d Destination) SigningKeys() [][]byte {
	current := signingKey(d.SigningSecret)
	if current == nil {
		return nil
	}
	if previous := signingKey(d.PreviousSigningSecret); previous != nil {
		return [][]byte{current, previous}
	}
	return [][]byte{current}
}

// signingKey is the key that a signing secret writes, nil for no secret or one
// that is not `whsec_` and the Base64 of 24 to 64 bytes.
func signingKey(secret string) []byte {
	encoded, ok := strings.CutPrefix(secret, SigningSecretPrefix)
	if !ok {
		return nil
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) < 24 || len(key) > 64 {
		return nil
	}
	return key
}

// Outcomes are how a request ended, as its record and Analytics name it.
var Outcomes = [...]string{"success", "failed", "cancelled", "rejected", "unknown"}

// Sample is the share of each outcome's records that a destination gets, in
// the order of Outcomes. A policy writes one rate for every outcome, or an
// object with a rate for each outcome that the destination gets at all.
type Sample [len(Outcomes)]float64

func (s *Sample) UnmarshalJSON(raw []byte) error {
	var rate float64
	if json.Unmarshal(raw, &rate) == nil && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		for i := range s {
			s[i] = rate
		}
		return s.validate()
	}
	var rates map[string]float64
	if json.Unmarshal(raw, &rates) != nil {
		return ErrConfig
	}
	*s = Sample{}
	for name, rate := range rates {
		i := outcomeIndex(name)
		// A listed outcome is one that the destination gets.
		if i < 0 || rate == 0 {
			return ErrConfig
		}
		s[i] = rate
	}
	return s.validate()
}

func (s Sample) MarshalJSON() ([]byte, error) {
	uniform := true
	rates := make(map[string]float64, len(s))
	for i, rate := range s {
		uniform = uniform && rate == s[0]
		if rate > 0 {
			rates[Outcomes[i]] = rate
		}
	}
	if uniform {
		return json.Marshal(s[0])
	}
	return json.Marshal(rates)
}

// Content is the share of each outcome's records that carry request and
// response bodies. A policy writes true or false for every record or none, or
// a share as a sample writes it. A destination gets no bodies for a record
// that its sample leaves out.
type Content Sample

func (c *Content) UnmarshalJSON(raw []byte) error {
	var every bool
	if json.Unmarshal(raw, &every) == nil && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		*c = Content{}
		if every {
			*c = Content(everyRecord)
		}
		return nil
	}
	return (*Sample)(c).UnmarshalJSON(raw)
}

func (c Content) MarshalJSON() ([]byte, error) {
	switch Sample(c) {
	case everyRecord:
		return []byte("true"), nil
	case Sample{}:
		return []byte("false"), nil
	}
	return Sample(c).MarshalJSON()
}

var everyRecord = Sample{1, 1, 1, 1, 1}

func (s *Sample) validate() error {
	sends := false
	for _, rate := range s {
		// The comparison also refuses a rate that is not a number.
		if !(rate >= 0 && rate <= 1) {
			return ErrConfig
		}
		sends = sends || rate > 0
	}
	if !sends {
		return ErrConfig
	}
	return nil
}

func outcomeIndex(outcome string) int {
	for i, name := range Outcomes {
		if name == outcome {
			return i
		}
	}
	return -1
}

// Rate is the share of an outcome's records that the destination gets.
func (d Destination) Rate(outcome string) float64 {
	if d.Sample == nil {
		return 1
	}
	if i := outcomeIndex(outcome); i >= 0 {
		return d.Sample[i]
	}
	return 0
}

// ContentRate is the share of an outcome's records that the destination gets
// with bodies.
func (d Destination) ContentRate(outcome string) float64 {
	rate := d.Rate(outcome)
	if d.Content == nil {
		return rate
	}
	if i := outcomeIndex(outcome); i >= 0 {
		return min(rate, d.Content[i])
	}
	return 0
}

// shares are the destination's rates of records and of records with bodies,
// for each outcome.
func (d Destination) shares() (records, bodies Sample) {
	for i, outcome := range Outcomes {
		records[i], bodies[i] = d.Rate(outcome), d.ContentRate(outcome)
	}
	return records, bodies
}

// withShares writes the rates as a policy would: no sample for every record,
// and no content for bodies on each record that the destination gets.
func (d Destination) withShares(records, bodies Sample) Destination {
	d.Sample, d.Content = nil, nil
	if records != everyRecord {
		d.Sample = &records
	}
	if bodies != records {
		d.Content = (*Content)(&bodies)
	}
	return d
}

// Reach is the highest rate of any outcome: a request at or above it gets no
// record from the destination however it ends.
func (d Destination) Reach() float64 {
	records, _ := d.shares()
	return slices.Max(records[:])
}

// ContentReach is the highest rate of bodies of any outcome: a request at or
// above it sends the destination no bodies however it ends.
func (d Destination) ContentReach() float64 {
	_, bodies := d.shares()
	return slices.Max(bodies[:])
}

// Position places a request in [0, 1) by the first 32 bits of the SHA-256 of
// its ID. A destination gets the record of a request whose position is below
// its rate for the outcome. The gateway makes the ID, so a caller cannot choose
// the position, and every destination that samples by request reads the same
// one: a higher rate gets every record that a lower rate gets, and the highest
// rate of several destinations gets exactly the records that any of them gets.
func Position(requestID string) float64 {
	sum := sha256.Sum256([]byte(requestID))
	return float64(binary.BigEndian.Uint32(sum[:4])) / (1 << 32)
}

// Position places a request for this destination: by its session when the
// destination samples by session and the request names one, and by itself
// otherwise. Every request of a session then has one position, so the
// destination gets the session's requests of an outcome together, without
// waiting for the session to end. The caller chooses the session ID, and so
// which of its sessions are exported: sampling by session is for reading
// sessions whole, and only a rate of 1 or sampling by request is oversight.
func (d Destination) Position(requestID, sessionID string) float64 {
	if d.SampleBy == SampleBySession && sessionID != "" {
		return Position(sessionID)
	}
	return Position(requestID)
}

// SameReceiver reports whether two destinations are one receiver, which is so
// when they differ only in which records they get and in which of them hold
// bodies.
func (d Destination) SameReceiver(other Destination) bool {
	d.SampleBy, other.SampleBy = "", ""
	return d.Identity() == other.Identity()
}

func (c *Config) Validate() error {
	if c == nil {
		return nil
	}
	if c.Destinations == nil || len(c.Destinations) > MaxDestinations {
		return ErrConfig
	}
	for i := range c.Destinations {
		if err := c.Destinations[i].Validate(); err != nil {
			return err
		}
	}
	return nil
}

func (d *Destination) Validate() error {
	u, err := url.Parse(d.URL)
	if err != nil || len(d.URL) > 2048 || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return ErrConfig
	}
	// Loopback HTTP is accepted by the schema for local receivers. The runtime
	// permits it only in local development; hosted delivery requires public HTTPS.
	if u.Scheme == "http" {
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.IsLoopback() {
			return ErrConfig
		}
	}
	// A placeholder stands in the path, and a brace that belongs to no
	// placeholder is a misspelled one. The query keeps its braces.
	path, _, _ := strings.Cut(d.URL, "?")
	if strings.ContainsAny(u.Host, "{}") || strings.ContainsAny(strings.NewReplacer(placeholderRequestID, "", placeholderDate, "", placeholderHour, "").Replace(path), "{}") {
		return ErrConfig
	}
	headerBytes := 0
	seen := map[string]bool{}
	for name, value := range d.Headers {
		key := strings.ToLower(name)
		if !httpguts.ValidHeaderFieldName(name) || !httpguts.ValidHeaderFieldValue(value) || seen[key] {
			return ErrConfig
		}
		switch key {
		case "host", "connection", "content-length", "content-type", "content-encoding", "transfer-encoding", "trailer", "te", "upgrade", "proxy-authorization", "proxy-connection", "accept-encoding", "idempotency-key",
			// The gateway writes these three for a signed record.
			"webhook-id", "webhook-timestamp", "webhook-signature":
			return ErrConfig
		}
		if d.SigV4 != nil && slices.Contains(sigV4Headers, key) {
			return ErrConfig
		}
		seen[key] = true
		headerBytes += len(name) + len(value)
	}
	if headerBytes > maxPairBytes || len(d.Headers) > maxPairs {
		return ErrConfig
	}
	if !d.Trace() && d.Format != "" && d.Format != FormatNDJSON || d.Compression != "" && d.Compression != CompressionGzip {
		return ErrConfig
	}
	if d.SigningSecret != "" && (d.Batches() || d.Compression != "" || signingKey(d.SigningSecret) == nil) {
		return ErrConfig
	}
	if d.PreviousSigningSecret != "" && (d.SigningSecret == "" || d.PreviousSigningSecret == d.SigningSecret || signingKey(d.PreviousSigningSecret) == nil) {
		return ErrConfig
	}
	if d.SigV4 != nil {
		if err := d.SigV4.validate(); err != nil {
			return err
		}
	}
	if err := d.validateResource(); err != nil {
		return err
	}
	if d.SampleBy != "" && d.SampleBy != SampleBySession {
		return ErrConfig
	}
	if d.Content != nil {
		for _, rate := range d.Content {
			if !(rate >= 0 && rate <= 1) {
				return ErrConfig
			}
		}
	}
	if d.Sample != nil {
		return d.Sample.validate()
	}
	return nil
}

// validateResource checks the attributes of a trace's resource, which no other
// format has.
func (d *Destination) validateResource() error {
	if len(d.ResourceAttributes) == 0 {
		return nil
	}
	size := 0
	for name, value := range d.ResourceAttributes {
		if name == "" || value == "" || !utf8.ValidString(name) || !utf8.ValidString(value) || strings.ContainsFunc(name+value, unicode.IsControl) {
			return ErrConfig
		}
		size += len(name) + len(value)
	}
	if !d.Trace() || len(d.ResourceAttributes) > maxPairs || size > maxPairBytes {
		return ErrConfig
	}
	return nil
}

// Combine unions independent required destinations. Destinations that differ
// only in their shares are one receiver, which gets one record: two would share
// an Idempotency-Key. It gets that record if any duplicate does, and with bodies if a duplicate
// that gets the record sends them. Duplicates that sample alike read the same
// position, so the highest rate of each outcome says exactly that, for records
// and for bodies, and they become one destination. A receiver that one policy
// samples by request and another by session keeps both, because no single rate
// says their union; delivery then sends it each record once. A descendant can
// therefore neither withhold records or bodies from an inherited destination
// nor alter its credentials. The union has no bound of its own:
// MaxDestinations bounds each policy.
func Combine(configs ...*Config) (*Config, error) {
	result := &Config{Destinations: []Destination{}}
	seen := map[[32]byte]int{}
	for _, c := range configs {
		if err := c.Validate(); err != nil {
			return nil, err
		}
		if c == nil {
			continue
		}
		for _, d := range c.Destinations {
			id := d.Identity()
			records, bodies := d.shares()
			i, found := seen[id]
			if !found {
				seen[id] = len(result.Destinations)
				result.Destinations = append(result.Destinations, d.withShares(records, bodies))
				continue
			}
			keptRecords, keptBodies := result.Destinations[i].shares()
			for outcome := range records {
				records[outcome] = max(records[outcome], keptRecords[outcome])
				bodies[outcome] = max(bodies[outcome], keptBodies[outcome])
			}
			result.Destinations[i] = result.Destinations[i].withShares(records, bodies)
		}
	}
	return result, nil
}

func (d Destination) Identity() [32]byte {
	d.Headers, d.Content, d.Sample = d.ExportHeaders(), nil, nil
	b, _ := json.Marshal(d)
	return sha256.Sum256(b)
}

func (d Destination) ExportHeaders() map[string]string {
	result := make(map[string]string, len(d.Headers))
	for name, value := range d.Headers {
		// http.CanonicalHeaderKey calls this, but importing net/http here would add 1.4 MB to
		// the policy compiler's WebAssembly.
		result[textproto.CanonicalMIMEHeaderKey(name)] = value
	}
	return result
}
