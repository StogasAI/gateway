// Package exportconfig owns the portable export policy contract.
package exportconfig

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/awsname"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction/redactionconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook"
)

// MaxDestinations bounds one policy, counting its rules.
const MaxDestinations = webhook.MaxReceivers

// The bounds of the resource attributes of a destination's traces.
const (
	maxAttributes     = 32
	maxAttributeBytes = 8 << 10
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
	// Redaction replaces what it finds in the request and the response of each record, beside what the
	// policies redact for the provider and the caller.
	Redaction *redactionconfig.Detectors `json:"redaction,omitempty"`
	Content   *Content                   `json:"content,omitempty"`
	Sample    *Sample                    `json:"sample,omitempty"`
	SampleBy  string                     `json:"sampleBy,omitempty"`
	// Private says that nobody outside the gateway may read the URL: a customer key encrypts it, or only
	// the policy of a request names it.
	Private bool `json:"-"`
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

// Batches reports whether one request can hold several records: lines or
// traces of a format. A document of JSON holds one, and so does a store's
// object, which its record's ID names.
func (d Destination) Batches() bool { return d.Format != "" && !d.Stores() }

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

// Clone copies the destination away from the policy that holds it, except for its redaction, whose matcher
// equal ones share.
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

// Position places a request in [0, 1) by the first 32 bits of the SHA-512 of
// its ID. A destination gets the record of a request whose position is below
// its rate for the outcome. The gateway makes the ID, so a caller cannot choose
// the position, and every destination that samples by request reads the same
// one: a higher rate gets every record that a lower rate gets, and the highest
// rate of several destinations gets exactly the records that any of them gets.
func Position(requestID string) float64 {
	sum := sha512.Sum512([]byte(requestID))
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

// Receiver identifies what gets the records. Destinations that differ only in which records they get, and in
// which of them hold bodies, are one receiver.
func (d Destination) Receiver() [64]byte {
	d.SampleBy = ""
	return d.Identity()
}

// RedactsAs reports whether the records of two destinations hold the same content.
func (d Destination) RedactsAs(other Destination) bool {
	if d.Redaction == nil || other.Redaction == nil {
		return d.Redaction == other.Redaction
	}
	return d.Redaction.Digest() == other.Redaction.Digest()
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
	u, ok := webhook.ParseURL(d.URL)
	if !ok || !webhook.ValidHeaders(d.Headers) || !webhook.ValidSigningSecrets(d.SigningSecret, d.PreviousSigningSecret) {
		return ErrConfig
	}
	// A placeholder stands in the path, and a brace that belongs to no
	// placeholder is a misspelled one. The query keeps its braces.
	path, _, _ := strings.Cut(d.URL, "?")
	if strings.ContainsAny(u.Host, "{}") || strings.ContainsAny(strings.NewReplacer(placeholderRequestID, "", placeholderDate, "", placeholderHour, "").Replace(path), "{}") {
		return ErrConfig
	}
	for name := range d.Headers {
		if d.SigV4 != nil && slices.Contains(sigV4Headers, strings.ToLower(name)) {
			return ErrConfig
		}
	}
	if !d.Trace() && d.Format != "" && d.Format != FormatNDJSON || d.Compression != "" && d.Compression != CompressionGzip {
		return ErrConfig
	}
	if d.SigningSecret != "" && (d.Batches() || d.Compression != "") {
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
		if err := d.Sample.validate(); err != nil {
			return err
		}
	}
	return d.validateRedaction()
}

// validateRedaction checks the redaction of the records' content, which a destination without content has
// no use for.
func (d *Destination) validateRedaction() error {
	if d.Redaction == nil {
		return nil
	}
	if d.Content != nil && *d.Content == (Content{}) {
		return errors.New("a destination without content has nothing to redact")
	}
	_, err := d.Redaction.ForRecords()
	return err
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
	if !d.Trace() || len(d.ResourceAttributes) > maxAttributes || size > maxAttributeBytes {
		return ErrConfig
	}
	return nil
}

// Combine unions independent required destinations. Destinations that differ
// in their redaction are two, each with a record of its own, so that no policy
// changes what the destination of another gets. Destinations that differ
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
	seen := map[[64]byte]int{}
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
			// A URL that one policy states openly is no secret of the others.
			result.Destinations[i].Private = result.Destinations[i].Private && d.Private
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

func (d Destination) Identity() [64]byte {
	d.Headers, d.Content, d.Sample = webhook.CanonicalHeaders(d.Headers), nil, nil
	var redaction []byte
	if d.Redaction != nil {
		digest := d.Redaction.Digest()
		d.Redaction, redaction = nil, digest[:]
	}
	b, _ := json.Marshal(d)
	return sha512.Sum512(append(b, redaction...))
}
