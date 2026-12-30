package policy

import (
	"bytes"
	"cmp"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction/redactionconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening/screeningconfig"
)

const MaxSourceBytes = 256 << 10
const MaxStoredSourceBytes = (MaxSourceBytes*4+2)/3 + 512

var policyName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

// validPolicyName reports whether a rule or a limit can have a name. Every JavaScript object
// inherits a constructor property, so a reader that looks one up by name in a plain object would
// find a function for it.
func validPolicyName(name string) bool {
	return policyName.MatchString(name) && name != "constructor"
}

// Source is immutable. Control owns the amounts of limits and editing permissions; Config
// contains the instructions the gateway enforces. A shared source never gains
// defaults that depend on its organization/folder/key position.
type Source struct {
	Rules           []Rule
	Limits          []Limit
	settings        Permission
	defaultSettings bool
	// yielded are the settings of an activated default rule that a nearer policy's default
	// replaces.
	yielded         Permission
	defaultOrdering *ordering
	// defaultAffinity is the routing.affinity of the policy's default rule.
	defaultAffinity   *affinityRule
	encryptedSections *SourceDocument
	// RequiredEncryptionKeyIDs names the roots of the sections that opening
	// this source decrypted.
	RequiredEncryptionKeyIDs []string
	Config                   *Config
	Digest                   string
	Delegation               Delegation
	// targets is set when a rule or a limit lists resources that it covers or that skip it.
	targets bool
	// each lists what the policy's limits count each of.
	each []Scope
	// work is what the policy's expressions and rules charge their cost to.
	work *policyWork
}

// ordering is a policy's routing.sort. Every ordering applies: each criterion
// orders the ties of the ones before it.
type ordering struct {
	sorts []Sort
	// rule names the default rule that set this ordering.
	rule string
}

// affinityRule is a default rule's routing.affinity, which composition places as it places
// a default ordering.
type affinityRule struct {
	value, rule string
}

// lineScopes form one line from the organization to the request: the organization, each
// folder from the top level inward, the key and the request. A policy's place in the line ranks
// it. Role and member policies apply beside the line in no order, and a credential policy applies
// to only some candidates, so none of them can hold a default, set an ordering or choose between
// orders.
var lineScopes = map[Scope]bool{OrganizationScope: true, FolderScope: true, KeyScope: true, RequestScope: true}

// takeOrdering moves a default rule's ordering to its policy, so composition
// places it without activating rules.
func (s *Source) takeOrdering(rule string) *ordering {
	routing := &s.Config.Routing
	taken := &ordering{rule: rule}
	if query := routing.Query; query != nil {
		taken.sorts, query.OrderBy = query.OrderBy, nil
		if len(query.Filters) == 0 {
			routing.Query = nil
		}
	}
	s.settings &^= permissionSort
	return taken
}

// takeAffinity moves a default rule's routing.affinity to its policy, as takeOrdering moves its
// ordering.
func (s *Source) takeAffinity(rule string) *affinityRule {
	taken := &affinityRule{value: s.Config.Routing.Affinity, rule: rule}
	s.Config.Routing.Affinity = ""
	s.settings &^= permissionAffinity
	return taken
}

// SourceDocument retains the checked canonical bytes until compilation. Its
// immutable identity lets callers find an existing source before compiling it.
type SourceDocument struct {
	canonical []byte
	digest    string
	// encrypted holds, in name order, the sections that hold values under a
	// customer key; readableProcessing is an object of the other processing sections.
	encrypted          []encryptedSection
	readableProcessing json.RawMessage
	// openedDelta is how much longer the encrypted sections are once decrypted.
	openedDelta  int
	fields       map[string]json.RawMessage
	rules        map[string]ruleDocument
	usedSections Permission
}

// encryptedSection is a section that holds values under customer keys: the
// whole section, or values inside it. Opening puts each plaintext in its place.
type encryptedSection struct {
	name string
	unit Permission
	// skeleton is the section's value as saved, each sealed value in its place.
	skeleton jsontext.Value
	sealed   []sealedValue
	// delta is how much longer the section is once opened.
	delta int
}

// sectionIdentity names a section by its name and the digest of its value, because equal values
// of two sections open with different purposes.
type sectionIdentity struct {
	name  string
	value [64]byte
}

// sealedValue is one value of a section under a customer key.
type sealedValue struct {
	// at is the value's place in the section: member names and array indexes.
	at []string
	// purpose names the section and the members down to the value, without
	// array indexes: a value cannot move to another setting, and reordering a
	// list keeps its values readable.
	purpose  string
	envelope customerkey.Envelope
}

// plaintextBytes is the decrypted value's length: the decoded ciphertext
// without its 16-byte tag.
func (v sealedValue) plaintextBytes() int { return len(v.envelope.Blob)*3/4 - 16 }

// encryptableSections are the sections whose values a customer key can encrypt, in name order.
// They hold what a customer writes, such as addresses, credentials and texts. Every other section
// holds fixed choices and numbers.
var encryptableSections = []struct {
	name string
	unit Permission
}{{"export", permissionExport}, {"instructions", permissionInstructions}, {"redaction", permissionRedaction}, {"screening", permissionScreening}}

// maxSealedDepth bounds how deep inside a section the parser looks for sealed
// values. The sections' own settings nest seven levels deep.
const maxSealedDepth = 8

// receiverHeaders are the purposes of the headers of an export destination and of
// a screening service. Their secrets are sealed only with the URL they go to: a
// sealed header map beside a readable URL could be copied beside another URL,
// which would receive the secrets.
var receiverHeaders = []string{"export/destinations/headers", "screening/services/headers"}

// EncryptedSections is the encrypted sections of one policy or rule
// that apply to a request: those in Units.
type EncryptedSections struct {
	Document *SourceDocument
	Units    Permission
	// origin locates the policy and the rule that hold them.
	origin Origin
}

// EncryptionKeyIDs names the roots that open the applied sections.
func (e EncryptedSections) EncryptionKeyIDs() []string { return e.Document.encryptionKeyIDs(e.Units) }

type sourceBody struct {
	Schema     *string         `json:"$schema"`
	Rules      json.RawMessage `json:"rules"`
	Limits     json.RawMessage `json:"limits"`
	Delegation Delegation      `json:"delegation"`
	Access     *Access         `json:"access"`
	Input      *Input          `json:"input"`
	Output     *Output         `json:"output"`
	Timeouts   *Timeouts       `json:"timeouts"`
	Routing    *struct {
		Nodes     *NodeLists `json:"nodes"`
		Filter    *string    `json:"filter"`
		Sort      []Sort     `json:"sort"`
		Affinity  *string    `json:"affinity"`
		Retries   *int       `json:"retries"`
		Fallbacks *int       `json:"fallbacks"`
		// FallbackOrder is which pair a fallback calls: see the FallbackOrder constants.
		FallbackOrder *string `json:"fallbackOrder"`
		// MissingEncryptionKeys is skip or refuse: see the MissingEncryptionKeys constants.
		MissingEncryptionKeys *string         `json:"missingEncryptionKeys"`
		DropParameters        *DropParameters `json:"dropParameters"`
	} `json:"routing"`
	processingBody
}

// processingBody holds the sections that process the content of a request and its reply. They
// compile apart from the others, because a customer key can encrypt them and because the sources of
// a chain often repeat them.
type processingBody struct {
	Classification []string             `json:"classification"`
	Export         *exportconfig.Config `json:"export"`
	Instructions   *Instructions        `json:"instructions"`
	Pacing         *struct {
		IntervalMilliseconds *int `json:"intervalMilliseconds"`
	} `json:"pacing"`
	PromptCaching  *string                 `json:"promptCaching"`
	Redaction      *redactionconfig.Source `json:"redaction"`
	Screening      *screeningconfig.Config `json:"screening"`
	TextExtraction TextExtraction          `json:"textExtraction"`
}

var (
	sourceFields     = sourceJSONFields(reflect.TypeFor[sourceBody]())
	processingFields = sourceJSONFields(reflect.TypeFor[processingBody]())
)

// inRules reports whether a rule can hold a section: every one but those that say something about
// the whole policy, and the limits, which take conditions of their own.
func inRules(section string) bool {
	switch section {
	case "$schema", "limits", "rules", "delegation":
		return false
	}
	return sourceFields[section] != nil
}

func (d *SourceDocument) Digest() string        { return d.digest }
func (d *SourceDocument) CanonicalJSON() []byte { return bytes.Clone(d.canonical) }
func (d *SourceDocument) Encrypted() bool       { return len(d.encrypted) > 0 }

// EncryptedUnits are the sections that hold encrypted values.
func (d *SourceDocument) EncryptedUnits() Permission {
	var units Permission
	for _, section := range d.encrypted {
		units |= section.unit
	}
	return units
}

// EncryptionKeyIDs names, once each, the roots of every encrypted section.
func (d *SourceDocument) EncryptionKeyIDs() []string { return d.encryptionKeyIDs(processingUnits) }

func (d *SourceDocument) encryptionKeyIDs(units Permission) []string {
	var ids []string
	for _, section := range d.encrypted {
		if section.unit&units != 0 {
			ids = section.keyIDs(ids)
		}
	}
	return ids
}

// keyIDs adds the roots of the section's sealed values to ids, once each.
func (p encryptedSection) keyIDs(ids []string) []string {
	for _, value := range p.sealed {
		if !slices.Contains(ids, value.envelope.KeyID) {
			ids = append(ids, value.envelope.KeyID)
		}
	}
	return ids
}

// EncryptedSection is one encrypted section of a document. A policy check opens
// the sections whose roots it has and names the others.
type EncryptedSection struct {
	Name   string
	Unit   Permission
	KeyIDs []string
}

func (d *SourceDocument) EncryptedSections() []EncryptedSection {
	sections := make([]EncryptedSection, len(d.encrypted))
	for i, section := range d.encrypted {
		sections[i] = EncryptedSection{Name: section.name, Unit: section.unit, KeyIDs: section.keyIDs(nil)}
	}
	return sections
}

// ParseSourceDocument bounds input before canonicalizing. PostgreSQL jsonb
// includes insignificant whitespace; the canonical document has the content cap.
func ParseSourceDocument(raw []byte) (*SourceDocument, error) {
	return parseSourceDocument(raw, nil)
}

func parseSourceDocument(raw []byte, envelopes map[sectionIdentity]encryptedSection) (*SourceDocument, error) {
	if len(raw) == 0 || len(raw) > 2*MaxStoredSourceBytes {
		return nil, configError("source configuration size is invalid")
	}
	// jsontext canonicalization saturates overflowing numbers. JCS identities
	// must instead reject values outside finite IEEE 754, before normalization.
	decoder := jsontext.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := decoder.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, configError("invalid source configuration JSON")
		}
		if token.Kind() == '0' {
			if _, err := token.Float(); err != nil {
				return nil, configError("source numbers must be finite IEEE 754 values")
			}
		}
	}
	canonical := jsontext.Value(bytes.Clone(raw))
	if err := canonical.Canonicalize(); err != nil || len(canonical)+1 > MaxStoredSourceBytes {
		return nil, configError("invalid source configuration JSON or size")
	}
	var doc map[string]json.RawMessage
	if err := jsonv2.Unmarshal(canonical, &doc); err != nil {
		return nil, configError("invalid source configuration")
	}
	return sourceDocument(append(canonical, '\n'), doc, envelopes)
}

// Fields come from the canonical document. Reuse them for rule fragments and
// readable compilation instead of decoding the ciphertext at every layer.
func sourceDocument(canonical []byte, fields map[string]json.RawMessage, envelopes map[sectionIdentity]encryptedSection) (*SourceDocument, error) {
	if fields == nil {
		return nil, configError("source configuration requires an object")
	}
	for name := range fields {
		if sourceFields[name] == nil {
			return nil, configError("unknown policy field %q", name)
		}
	}
	document := &SourceDocument{fields: fields, canonical: canonical}
	if err := document.parseProcessing(envelopes); err != nil {
		return nil, err
	}
	// The budget counts what an encrypted value holds instead of its ciphertext. Rules share the
	// budget of their policy.
	contentBytes := len(canonical) + document.openedDelta
	var err error
	document.rules, err = parseRuleDocuments(fields["rules"], envelopes)
	if err != nil {
		return nil, err
	}
	for _, rule := range document.rules {
		contentBytes += rule.source.openedDelta
	}
	if contentBytes > MaxSourceBytes {
		return nil, configError("source configuration exceeds size limit")
	}
	// Logs, receipts and Control's policy_version.sha512 name this digest, so like
	// every RFC 8785 identity it excludes the document file's trailing newline.
	// Customers write this content, so its hash resists collisions at ML-DSA-87's level.
	sum := sha512.Sum512(bytes.TrimSuffix(canonical, []byte{'\n'}))
	document.digest = hex.EncodeToString(sum[:])
	document.usedSections = document.sections()
	return document, nil
}

// parseProcessing takes the processing sections from the document's fields. Those that hold values
// under a customer key, each as {"encrypted": envelope} in place of the value, stay apart: the whole
// section or any value inside it. The others stay readable and compile with the policy's other
// settings.
func (d *SourceDocument) parseProcessing(envelopes map[sectionIdentity]encryptedSection) error {
	readable := make(map[string]json.RawMessage, len(processingFields))
	for name := range processingFields {
		if value := d.fields[name]; value != nil {
			readable[name] = value
		}
	}
	for _, section := range encryptableSections {
		value := readable[section.name]
		if value == nil {
			continue
		}
		identity := sectionIdentity{section.name, sha512.Sum512(value)}
		parsed, cached := envelopes[identity]
		if !cached {
			parsed = encryptedSection{skeleton: jsontext.Value(value)}
			if err := parsed.find(parsed.skeleton, nil, section.name); err != nil {
				return err
			}
			if len(parsed.sealed) == 0 {
				continue
			}
			if envelopes != nil {
				envelopes[identity] = parsed
			}
		}
		parsed.name, parsed.unit = section.name, section.unit
		d.encrypted = append(d.encrypted, parsed)
		d.openedDelta += parsed.delta
		delete(readable, section.name)
	}
	if len(readable) > 0 {
		d.readableProcessing = canonicalObject(readable)
	}
	return nil
}

// sealedPurpose is what the ciphertext of a policy value names as its purpose. The prefix keeps
// policy values apart from credentials, whose purpose starts with byok.
func sealedPurpose(place string) string { return "policy/" + place }

// find adds the sealed values in raw, which sits at at in the section, to p. place names the section
// and the members down to raw, without array indexes.
// Values that are not JSON or not settings are left to readable compilation.
func (p *encryptedSection) find(raw jsontext.Value, at []string, place string) error {
	switch raw.Kind() {
	case '{':
		var members map[string]jsontext.Value
		if jsonv2.Unmarshal(raw, &members) != nil {
			return nil
		}
		if envelope := members["encrypted"]; len(members) == 1 && envelope.Kind() == '{' {
			for _, headers := range receiverHeaders {
				if place == headers || strings.HasPrefix(place, headers+"/") {
					return configError("encrypt the headers in %s together with their url", strings.ReplaceAll(strings.TrimSuffix(headers, "/headers"), "/", "."))
				}
			}
			value := sealedValue{at: slices.Clone(at), purpose: sealedPurpose(place)}
			// v2 matches field names exactly. Every envelope member is required
			// and Validate rejects its zero value, including JSON null.
			if jsonv2.Unmarshal(envelope, &value.envelope, jsonv2.RejectUnknownMembers(true)) != nil || value.envelope.Validate(MaxSourceBytes) != nil {
				return configError("invalid encrypted value in %s", strings.ReplaceAll(place, "/", "."))
			}
			p.sealed = append(p.sealed, value)
			p.delta += value.plaintextBytes() - len(raw)
			return nil
		}
		if len(at) == maxSealedDepth {
			return nil
		}
		names := slices.Sorted(maps.Keys(members))
		for _, name := range names {
			if err := p.find(members[name], append(at[:len(at):len(at)], name), place+"/"+name); err != nil {
				return err
			}
		}
	case '[':
		var items []jsontext.Value
		if jsonv2.Unmarshal(raw, &items) != nil || len(at) == maxSealedDepth {
			return nil
		}
		for index, item := range items {
			if err := p.find(item, append(at[:len(at):len(at)], strconv.Itoa(index)), place); err != nil {
				return err
			}
		}
	}
	return nil
}

// open decrypts the section's sealed values and returns the section with each
// plaintext in its place. opened collects every buffer that holds plaintext.
func (p encryptedSection) open(organizationID string, key customerkey.Keys, opened *[][]byte) (jsontext.Value, error) {
	plaintexts := make(map[string]jsontext.Value, len(p.sealed))
	prefixes := map[string]bool{}
	for _, value := range p.sealed {
		plaintext, err := key.Open(value.envelope, organizationID, value.purpose, MaxSourceBytes)
		if err != nil {
			return nil, err
		}
		*opened = append(*opened, plaintext)
		if !jsontext.Value(plaintext).IsValid() {
			return nil, configError("invalid encrypted value JSON")
		}
		plaintexts[pathKey(value.at)] = plaintext
		for i := range value.at {
			prefixes[pathKey(value.at[:i])] = true
		}
	}
	combined, err := place(p.skeleton, nil, plaintexts, prefixes)
	if err != nil {
		return nil, configError("invalid encrypted value JSON")
	}
	*opened = append(*opened, combined)
	return combined, nil
}

// place returns raw, at at in the section, with each plaintext at its path.
// Only the containers on a path to a plaintext are encoded again.
func place(raw jsontext.Value, at []string, plaintexts map[string]jsontext.Value, prefixes map[string]bool) (jsontext.Value, error) {
	path := pathKey(at)
	if plaintext, ok := plaintexts[path]; ok {
		return plaintext, nil
	}
	if !prefixes[path] {
		return raw, nil
	}
	if raw.Kind() == '[' {
		var items []jsontext.Value
		if err := jsonv2.Unmarshal(raw, &items); err != nil {
			return nil, err
		}
		for index, item := range items {
			placed, err := place(item, append(at[:len(at):len(at)], strconv.Itoa(index)), plaintexts, prefixes)
			if err != nil {
				return nil, err
			}
			items[index] = placed
		}
		return jsonv2.Marshal(items)
	}
	var members map[string]jsontext.Value
	if err := jsonv2.Unmarshal(raw, &members); err != nil {
		return nil, err
	}
	for name, member := range members {
		placed, err := place(member, append(at[:len(at):len(at)], name), plaintexts, prefixes)
		if err != nil {
			return nil, err
		}
		members[name] = placed
	}
	return jsonv2.Marshal(members, jsonv2.Deterministic(true))
}

// pathKey names a place in a section without ambiguity.
func pathKey(at []string) string {
	if len(at) == 0 {
		return "[]"
	}
	key, _ := json.Marshal(at)
	return string(key)
}

// canonicalObject joins canonical members into a canonical JSON object.
func canonicalObject(fields map[string]json.RawMessage) json.RawMessage {
	return bytes.TrimSuffix(canonicalSourceFields(fields), []byte{'\n'})
}

// All field names are the ASCII source-schema names and all values are already
// canonical JSON. Selecting a subset preserves JCS without rescanning values.
func canonicalSourceFields(fields map[string]json.RawMessage) []byte {
	names := make([]string, 0, len(fields))
	size := 3
	for name, value := range fields {
		names = append(names, name)
		size += len(name) + len(value) + 4
	}
	sort.Strings(names)
	raw := make([]byte, 0, size)
	raw = append(raw, '{')
	for i, name := range names {
		if i > 0 {
			raw = append(raw, ',')
		}
		raw = append(raw, '"')
		raw = append(raw, name...)
		raw = append(raw, '"', ':')
		raw = append(raw, fields[name]...)
	}
	return append(raw, '}', '\n')
}

// CompileSource prepares a saved, normalized source document. Financial fields
// remain opaque here because PostgreSQL enforces every applicable live counter.
func CompileSource(raw []byte) (*Source, error) {
	document, err := ParseSourceDocument(raw)
	if err != nil {
		return nil, err
	}
	if document.Encrypted() {
		return nil, configError("encrypted values require the matching customer key")
	}
	return document.compile(nil, &celCompiler{prepare: true})
}

// RoutingSource prepares readable settings without opening ciphertext.
// Activate retains the applicable envelopes for selected-only transformation.
func (d *SourceDocument) RoutingSource() (*Source, error) {
	source, err := d.compile(nil, &celCompiler{prepare: true})
	if err == nil && d.Encrypted() {
		source.encryptedSections = d
	}
	return source, err
}

// Compile readable settings. Encrypted sections stay in the document
// and are opened only when the caller has the required customer key.
func (d *SourceDocument) compile(processing map[[64]byte]*Processing, compiler *celCompiler) (*Source, error) {
	var err error
	fields := make(map[string]json.RawMessage, len(d.fields))
	for name, value := range d.fields {
		if name != "rules" && processingFields[name] == nil {
			fields[name] = value
		}
	}
	canonical := canonicalSourceFields(fields)
	var doc sourceBody
	decoder := json.NewDecoder(bytes.NewReader(canonical))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		if invalid := invalidConfig(""); errors.As(err, &invalid) {
			return nil, invalid
		}
		return nil, configError("invalid source configuration: %v", err)
	}
	if doc.Schema != nil && *doc.Schema != "https://stogas.ai/schemas/policy-v1.json" {
		return nil, configError("unsupported source schema")
	}
	// Null cannot silently turn an explicitly supplied requirement off.
	if err := validateSourceMembers(canonical, "", reflect.TypeOf(doc)); err != nil {
		return nil, err
	}
	// These two decode alike whether they set nothing or a neutral value, so their text tells which.
	switch {
	case string(fields["input"]) == "{}":
		return nil, configError("input requires asciiOnly or mediaTypes")
	case string(fields["routing"]) == "{}":
		return nil, configError("routing requires at least one setting")
	}
	config := &Config{Schema: "stogas.key-config.compiled.v1", CompilerVersion: CompilerVersion, Access: doc.Access, Input: doc.Input, Output: doc.Output, Timeouts: doc.Timeouts,
		Routing: Routing{Fallbacks: DefaultFallbacks}}
	source := &Source{Config: config, Digest: d.digest, Delegation: doc.Delegation, work: compiler.work()}
	source.settings = settingsMask(d.ownSections())

	if doc.Routing != nil {
		sorts := doc.Routing.Sort
		if doc.Routing.Filter != nil || sorts != nil {
			filter := ""
			if doc.Routing.Filter != nil {
				filter = *doc.Routing.Filter
			}
			if doc.Routing.Filter != nil && strings.TrimSpace(filter) == "" {
				return nil, configError("routing filter must not be empty")
			}
			if filter != "" || len(sorts) > 0 {
				config.Routing.Query, err = compileRouting(filter, sorts, compiler)
				if err != nil {
					return nil, err
				}
			}
		}
		if doc.Routing.Nodes != nil {
			config.Routing.Nodes = []*NodeLists{doc.Routing.Nodes}
		}
		if doc.Routing.Retries != nil {
			config.Routing.Retries = *doc.Routing.Retries
		}
		if doc.Routing.Fallbacks != nil {
			config.Routing.Fallbacks = *doc.Routing.Fallbacks
		}
		if affinity := doc.Routing.Affinity; affinity != nil {
			if *affinity != AffinityConversation && *affinity != AffinityNone {
				return nil, configError("routing.affinity must be conversation or none")
			}
			config.Routing.Affinity = *affinity
		}
		if order := doc.Routing.FallbackOrder; order != nil {
			if !validFallbackOrder(*order) {
				return nil, errFallbackOrder
			}
			config.Routing.FallbackOrder = *order
		}
		if missing := doc.Routing.MissingEncryptionKeys; missing != nil {
			if !validMissingEncryptionKeys(*missing) {
				return nil, configError("routing.missingEncryptionKeys must be skip or refuse")
			}
			config.Routing.MissingEncryptionKeys = *missing
		}
		config.Routing.DropParameters = doc.Routing.DropParameters
	}

	if err := config.validate(); err != nil {
		return nil, err
	}
	if raw := d.readableProcessing; len(raw) > 0 {
		identity := sha512.Sum512(raw)
		config.Processing = processing[identity]
		if config.Processing == nil {
			config.Processing, err = compileProcessing(raw)
			if err != nil {
				return nil, err
			}
			if processing != nil {
				processing[identity] = config.Processing
			}
		}
	}
	source.Limits, source.each, err = compileLimits(doc.Limits, compiler)
	if err != nil {
		return nil, err
	}
	for _, limit := range source.Limits {
		source.targets = source.targets || limit.listed()
	}
	source.Rules, err = compileRules(d.rules, processing, compiler)
	if err != nil {
		return nil, err
	}
	var ordered Permission
	for _, rule := range source.Rules {
		source.targets = source.targets || rule.listed()
		// Rules have no order and a request can match several, so one rule at most sets each of what
		// decides the order of candidates.
		orders := rule.Value.settings & (permissionSort | permissionAffinity | permissionFallbackOrder)
		if again := orders & ordered; again != 0 {
			return nil, configError("set %s in one rule at most", again.sectionNames()[0])
		}
		ordered |= orders
		if orders&permissionAffinity != 0 {
			source.defaultAffinity = rule.Value.takeAffinity(rule.Name)
		}
		if orders&permissionSort != 0 {
			source.defaultOrdering = rule.Value.takeOrdering(rule.Name)
		}
	}
	if compiler.prepare {
		// A stored policy that only a combined view shows passed these checks
		// when it was saved.
		if err := source.checkSections(); err != nil {
			return nil, err
		}
	}
	return source, nil
}

// compileProcessing compiles an object of processing sections, which holds at least one.
func compileProcessing(raw []byte) (*Processing, error) {
	var doc processingBody
	if err := decodeStrict(raw, &doc); err != nil {
		return nil, configError("invalid source configuration: %v", err)
	}
	if err := validateSourceMembers(raw, "", reflect.TypeOf(doc)); err != nil {
		return nil, err
	}
	var pacing *Pacing
	// An empty pacing paces nothing, as an empty redaction redacts nothing, and replaces defaults.
	if set := doc.Pacing; set != nil {
		pacing = &Pacing{}
		if set.IntervalMilliseconds != nil {
			// Zero is outside the range, so a policy leaves the interval out to send without one.
			if pacing.IntervalMilliseconds = *set.IntervalMilliseconds; pacing.IntervalMilliseconds == 0 {
				return nil, errPacingInterval
			}
		}
	}
	result := &Processing{Classification: doc.Classification, TextExtraction: doc.TextExtraction, Export: doc.Export, Pacing: pacing, Screening: doc.Screening, Instructions: doc.Instructions}
	if doc.PromptCaching != nil {
		if err := validatePromptCaching(*doc.PromptCaching); err != nil {
			return nil, err
		}
		result.PromptCaching = *doc.PromptCaching
	}
	if doc.Redaction != nil {
		var err error
		if result.Redaction, err = doc.Redaction.Config(); err != nil {
			return nil, configError("%v", err)
		}
	}
	return result, result.validate()
}

// OpenSource compiles the complete plaintext policy inside the gateway. Source
// identity remains the stored ciphertext digest, so freshness does not disclose
// or depend on a plaintext digest outside protected memory.
func OpenSource(raw []byte, organizationID string, key customerkey.Keys) (*Source, error) {
	document, err := ParseSourceDocument(raw)
	if err != nil {
		return nil, err
	}
	return document.Open(organizationID, key)
}

// Open compiles the whole policy with every encrypted section decrypted, as a
// request policy or a policy check needs it.
func (d *SourceDocument) Open(organizationID string, key customerkey.Keys) (*Source, error) {
	if !d.Encrypted() {
		return d.compile(nil, &celCompiler{prepare: true})
	}
	// The readable settings hide nothing, so their errors keep their detail.
	source, err := d.compile(nil, &celCompiler{prepare: true})
	if err != nil {
		return nil, err
	}
	source.Config.Processing, source.RequiredEncryptionKeyIDs, err = d.openSections(organizationID, key, processingUnits, d.readableProcessing)
	if err != nil {
		return nil, err
	}
	source.Digest = d.digest
	return source, source.checkSections()
}

// OpenSections decrypts only the sections in units, for a request that applies
// them. Its configuration holds those sections alone: the policy's readable
// sections already compose with its other settings.
func (d *SourceDocument) OpenSections(organizationID string, key customerkey.Keys, units Permission) (*Source, error) {
	processing, ids, err := d.openSections(organizationID, key, units, nil)
	if err != nil {
		return nil, err
	}
	config := &Config{Schema: "stogas.key-config.compiled.v1", CompilerVersion: CompilerVersion, Routing: Routing{Fallbacks: DefaultFallbacks}, Processing: processing}
	return &Source{Config: config, Digest: d.digest, RequiredEncryptionKeyIDs: ids}, nil
}

// openSections decrypts each section in units with its own purpose and compiles
// it with the readable ones, if any. Settings that fail to decrypt or
// compile report no detail, so that errors cannot show hidden values.
func (d *SourceDocument) openSections(organizationID string, key customerkey.Keys, units Permission, readable json.RawMessage) (*Processing, []string, error) {
	sections := map[string]json.RawMessage{}
	if len(readable) > 0 && jsonv2.Unmarshal(readable, &sections) != nil {
		return nil, nil, configError("invalid source configuration")
	}
	var opened [][]byte
	defer func() {
		for _, plaintext := range opened {
			clear(plaintext)
		}
	}()
	var ids []string
	for _, section := range d.encrypted {
		if section.unit&units == 0 {
			continue
		}
		plaintext, err := section.open(organizationID, key, &opened)
		if err != nil {
			return nil, nil, err
		}
		sections[section.name] = json.RawMessage(plaintext)
		ids = section.keyIDs(ids)
	}
	if len(ids) == 0 {
		return nil, nil, configError("no encrypted section applies")
	}
	combined := canonicalSourceFields(sections)
	defer clear(combined)
	processing, err := compileProcessing(combined)
	if err == nil {
		err = processing.checkPatterns()
	}
	if err != nil {
		return nil, nil, configError("invalid encrypted value")
	}
	if processing.Export != nil {
		for i := range processing.Export.Destinations {
			processing.Export.Destinations[i].Private = d.encrypts("export", "destinations", strconv.Itoa(i), "url")
		}
	}
	return processing, ids, nil
}

// encrypts reports whether a customer key encrypts the value at a place of a section, alone or with
// what holds it.
func (d *SourceDocument) encrypts(section string, at ...string) bool {
	return slices.ContainsFunc(d.encrypted, func(p encryptedSection) bool {
		return p.name == section && slices.ContainsFunc(p.sealed, func(value sealedValue) bool {
			return len(value.at) <= len(at) && slices.Equal(value.at, at[:len(value.at)])
		})
	})
}

// encoding/json accepts case-insensitive aliases even with
// DisallowUnknownFields. Use the declared JSON tags as the sole field list,
// keeping source validation identical in Go, WASM, and the JSON Schema editor.
// RawMessage sections retain their own typed validation at their owner. path
// names raw's place in the policy.
func validateSourceMembers(raw []byte, path string, shape reflect.Type) error {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	var visit func(any, string, reflect.Type) error
	visit = func(value any, path string, shape reflect.Type) error {
		for shape != nil && shape.Kind() == reflect.Pointer {
			shape = shape.Elem()
		}
		if shape == reflect.TypeFor[json.RawMessage]() {
			shape = nil
		}
		switch value := value.(type) {
		case nil:
			return configError("source policy fields cannot be null")
		case map[string]any:
			for name, child := range value {
				childPath := strings.TrimPrefix(path+"."+name, ".")
				var childShape reflect.Type
				if shape != nil {
					switch shape.Kind() {
					case reflect.Struct:
						childShape = sourceJSONFields(shape)[name]
						if childShape == nil {
							return configError("unknown policy field %q", name)
						}
						// An empty text reads as a setting that the policy leaves out, so a secret that a
						// deployment forgot to fill in would turn its protection off.
						if child == "" {
							return configError("%s must not be empty", childPath)
						}
					case reflect.Map:
						childShape = shape.Elem()
					}
				}
				if err := visit(child, childPath, childShape); err != nil {
					return err
				}
			}
		case []any:
			var childShape reflect.Type
			if shape != nil && (shape.Kind() == reflect.Slice || shape.Kind() == reflect.Array) {
				childShape = shape.Elem()
			}
			for i, child := range value {
				if err := visit(child, path+"["+strconv.Itoa(i)+"]", childShape); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return visit(value, path, shape)
}

var sourceFieldShapes sync.Map // reflect.Type -> immutable map of JSON tags

func sourceJSONFields(shape reflect.Type) map[string]reflect.Type {
	if fields, ok := sourceFieldShapes.Load(shape); ok {
		return fields.(map[string]reflect.Type)
	}
	fields := make(map[string]reflect.Type, shape.NumField())
	for field := range shape.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if field.Anonymous && name == "" {
			maps.Copy(fields, sourceJSONFields(field.Type))
			continue
		}
		if field.PkgPath != "" || name == "-" {
			continue
		}
		if name == "" {
			name = field.Name
		}
		fields[name] = field.Type
	}
	stored, _ := sourceFieldShapes.LoadOrStore(shape, fields)
	return stored.(map[string]reflect.Type)
}

type Scope string

const (
	OrganizationScope Scope = "organization"
	FolderScope       Scope = "folder"
	RoleScope         Scope = "role"
	MemberScope       Scope = "member"
	CredentialScope   Scope = "credential"
	KeyScope          Scope = "key"
	RequestScope      Scope = "request"
)

func (s Scope) Valid() bool {
	switch s {
	case OrganizationScope, FolderScope, RoleScope, MemberScope, CredentialScope, KeyScope:
		return true
	}
	return false
}

// Resource names a resource whose policy applies to a key.
type Resource struct {
	Scope Scope
	ID    string
}

// ScopedSource separates applicability from shared immutable policy content.
// Identical policies may belong to different resources and organizations.
type ScopedSource struct {
	Scope Scope
	// ID names the resource, which decides the rules of the policies above it
	// that list resources; a chain that names no resources skips none. A composed
	// source has none, because keys with equal policies share composed settings.
	ID    string
	Value *Source
	// Activation adds a matched rule's settings with the rule's name and the
	// position of its policy.
	rule   string
	policy int
}

// Origin locates a composed setting by the position of its policy among the
// composed sources and, for a setting from a rule, the rule's name, or a limit
// by its name. Positions identify policies because equal content may belong to
// several resources.
type Origin struct {
	Source int
	Rule   string
	Limit  string
}

// compare orders origins as the chain does. A policy's own settings stand before its rules, and
// rules stand by name.
func (o Origin) compare(other Origin) int {
	return cmp.Or(cmp.Compare(o.Source, other.Source), strings.Compare(o.Rule, other.Rule))
}

func (o Origin) before(other Origin) bool { return o.compare(other) < 0 }

// OriginScope is the scope of the policy at origin.
func (c *Config) OriginScope(origin Origin) Scope {
	return c.sources[origin.Source].Scope
}

func (c *Config) origin(index int) Origin { return entryOrigin(c.sources[index], index) }

// entryOrigin locates the composed entry at index: the policy itself, or the policy of a rule's
// settings with the rule.
func entryOrigin(entry ScopedSource, index int) Origin {
	if entry.rule != "" {
		return Origin{Source: entry.policy, Rule: entry.rule}
	}
	return Origin{Source: index}
}

// WorkLimitOrigin locates the policy whose expressions used up their
// allowance, and its scope.
func (c *Config) WorkLimitOrigin(err error) (Origin, Scope, bool) {
	var limit *WorkLimitError
	if c == nil || !errors.As(err, &limit) {
		return Origin{}, "", false
	}
	for i, entry := range c.sources {
		if entry.rule == "" && entry.Value != nil && entry.Value.work == limit.work {
			return Origin{Source: i}, entry.Scope, true
		}
	}
	return Origin{}, "", false
}

// allowedSettings returns the units a source may set. A default yields each
// unit that a required setting or a nearer default holds.
func (c *Config) allowedSettings(source *Source) Permission {
	if source.defaultSettings {
		return requestPermissions &^ c.requiredSettings &^ source.yielded
	}
	return requestPermissions
}

// first locates the first policy or rule in the chain's order that may set one of units and that
// matches, which gets those of units that it may set.
func (c *Config) first(units Permission, matches func(source *Source, units Permission) bool) (Origin, bool) {
	var first Origin
	found := false
	for i, entry := range c.sources {
		origin, allowed := c.origin(i), c.allowedSettings(entry.Value)&units
		if allowed != 0 && (!found || origin.before(first)) && matches(entry.Value, allowed) {
			first, found = origin, true
		}
	}
	return first, found
}

// FilterOrigin locates the composed routing filter at index.
func (c *Config) FilterOrigin(index int) (Origin, bool) {
	for i, entry := range c.sources {
		query := entry.Value.Config.Routing.Query
		if query == nil || c.allowedSettings(entry.Value)&permissionFilter == 0 {
			continue
		}
		if index < len(query.Filters) {
			return c.origin(i), true
		}
		index -= len(query.Filters)
	}
	return Origin{}, false
}

// DenyOrigin locates the first policy whose schedule refuses a request at
// now.
func (c *Config) DenyOrigin(now time.Time) (Origin, bool) {
	return c.first(permissionSchedule, func(source *Source, _ Permission) bool { return source.Config.Access.schedule().refuses(now) })
}

// NodesOrigin locates the first policy whose node lists leave a path out, reading each name as names
// reads it.
func (c *Config) NodesOrigin(names *Names, path *Path) (Origin, bool) {
	return c.first(permissionNodes, func(source *Source, _ Permission) bool { return !source.Config.Routing.Admits(names, path) })
}

// FallbacksOrigin locates the policy that sets the composed fallback count.
func (c *Config) FallbacksOrigin() (Origin, bool) {
	return c.first(permissionFallbacks, func(source *Source, units Permission) bool {
		return source.settings&units != 0 && source.Config.Routing.Fallbacks == c.Routing.Fallbacks
	})
}

// MissingEncryptionKeysOrigin locates the broadest policy that refuses a request for a missing
// key of this pair.
func (c *Config) MissingEncryptionKeysOrigin() (Origin, bool) {
	return c.first(permissionMissingEncryptionKeys, func(source *Source, _ Permission) bool { return source.Config.Routing.RefusesMissingKeys() })
}

// MediaTypesOrigin locates the first policy whose input.mediaTypes refuses a media type.
func (c *Config) MediaTypesOrigin(class, value string) (Origin, bool) {
	return c.first(permissionMediaTypes, func(source *Source, _ Permission) bool {
		return source.Config.Input != nil && source.Config.Input.MediaTypes.Refuses(class, value)
	})
}

// ASCIIOrigin locates the first policy that sets input.asciiOnly.
func (c *Config) ASCIIOrigin() (Origin, bool) {
	return c.first(permissionASCIIOnly, func(source *Source, _ Permission) bool {
		return source.Config.Input != nil && source.Config.Input.ASCIIOnly
	})
}

// FallbackOrderOrigin locates the policy, or the matched rule, that sets the composed fallback
// order.
func (c *Config) FallbackOrderOrigin() (Origin, bool) {
	if index := c.fallbackOrderSource(c.sources); index >= 0 {
		return c.origin(index), true
	}
	return Origin{}, false
}

// fallbackOrderSource is the position among sources of the fallback order that applies, or -1.
// The broadest policy that requires one decides, because the orders have no strictest one to
// prefer and a parent's choice must hold under every child, else the nearest default. A matched
// rule replaces its own policy's value: activation appends rules after every policy, so a rule
// counts at its policy's position.
func (c *Config) fallbackOrderSource(sources []ScopedSource) int {
	found, policy := -1, 0
	for index, entry := range sources {
		if c.allowedSettings(entry.Value)&entry.Value.settings&permissionFallbackOrder == 0 {
			continue
		}
		if position := entryOrigin(entry, index).Source; found < 0 || position < policy || position == policy && entry.rule != "" {
			found, policy = index, position
		}
	}
	return found
}

// ReplacedDefault is a setting of a matched default rule that a requirement of
// the same kind, or a nearer policy's default, replaces on one activated request
// and deployment.
type ReplacedDefault struct {
	// Setting names the setting as policies write it, such as routing.retries.
	Setting string
	// Default locates the default rule.
	Default Origin
	// By locates the first requirement in the chain that sets the same kind:
	// a policy's own settings, or a required rule that matched. Without a
	// requirement, it locates the nearest default. Others counts the rest.
	By     Origin
	Others int
}

type replaceableSetting struct {
	name string
	kind Permission
}

// replaceableSettings names each kind of setting that a requirement or a nearer default replaces,
// in name order. Orderings are never replaced: a default ordering orders the
// ties that the others leave. A default affinity is moved to its policy, so no
// activated rule holds one.
var replaceableSettings = func() []replaceableSetting {
	var settings []replaceableSetting
	kinds := requestPermissions &^ permissionSort &^ permissionAffinity &^ permissionEncrypted
	for name, kind := range permissionSections {
		if !sectionGroups[name] && kind&(kind-1) == 0 && kind&kinds == kind {
			settings = append(settings, replaceableSetting{name, kind})
		}
	}
	slices.SortFunc(settings, func(a, b replaceableSetting) int { return strings.Compare(a.name, b.name) })
	return settings
}()

// ReplacedDefaults lists, on an activated request, each setting of a matched
// default rule that a requirement or a nearer default replaces, by rule in the chain's order. It
// says for one request and deployment what the policy page can say only of
// every request.
func (c *Config) ReplacedDefaults() []ReplacedDefault {
	if c == nil {
		return nil
	}
	var out []ReplacedDefault
	for i, entry := range c.sources {
		replaced := entry.Value.settings &^ c.allowedSettings(entry.Value)
		if !entry.Value.defaultSettings || replaced == 0 {
			continue
		}
		for _, setting := range replaceableSettings {
			if replaced&setting.kind == 0 {
				continue
			}
			required := c.requiredSettings&setting.kind != 0
			found := ReplacedDefault{Setting: setting.name, Default: c.origin(i), Others: -1}
			for j, by := range c.sources {
				if by.Value.settings&setting.kind == 0 || by.Value.defaultSettings == required ||
					!required && by.Value.yielded&setting.kind != 0 {
					continue
				}
				if origin := c.origin(j); found.Others < 0 || origin.before(found.By) {
					found.By = origin
				}
				found.Others++
			}
			out = append(out, found)
		}
	}
	return out
}

// SortOrigins locates the policy, and for a default ordering its rule, that
// sets each composed routing.sort criterion. The first RequiredSorts are
// required; the rest are defaults.
func (c *Config) SortOrigins() []Origin { return c.sortOrigins }

// RequiredSorts counts the required criteria that lead the composed sort. A
// request's provider order comes after them, before the defaults.
func (c *Config) RequiredSorts() int { return c.requiredSorts }

// ChainDigest names the settings that a chain composes: each policy's scope
// and content and, after them, the rules and limits that the chain skips.
// Keys with equal policies share composed settings unless a rule or limit lists a
// resource of only some of them, or a parent's delegation names a resource and so
// decides what its policy may let requests set, which the resource's ID then names.
func ChainDigest(sources []ScopedSource) string {
	values := make([][]string, len(sources))
	for i, source := range sources {
		values[i] = []string{string(source.Scope), source.Value.Digest}
		if _, set := source.Value.Delegation.requests(); set && slices.ContainsFunc(sources[:i], func(parent ScopedSource) bool {
			return parent.Value.Delegation.names(source.Scope, source.ID)
		}) {
			values[i] = append(values[i], source.ID)
		}
		if !source.Value.targets {
			continue
		}
		for _, rule := range source.Value.Rules {
			if _, skipped := rule.skippedBy(sources, i); skipped {
				values[i] = append(values[i], "rules."+rule.Name)
			}
		}
		for _, limit := range source.Value.Limits {
			if _, skipped := limit.skippedBy(sources, i); skipped {
				values[i] = append(values[i], "limits."+limit.Name)
			}
		}
	}
	raw, _ := json.Marshal(values)
	sum := sha512.Sum512(raw)
	return hex.EncodeToString(sum[:])
}

// ComposeSources shares immutable expression trees, access windows and processing
// sections. It never concatenates large inherited PII dictionaries into a key.
// Policies that each compile always compose: every bound is one policy's own,
// so no policy's edit can make another's requests fail to combine.
func ComposeSources(chain []ScopedSource) (*Config, error) {
	sources, err := applyTargets(chain)
	if err != nil {
		return nil, err
	}
	out, err := composeApplied(sources)
	if err != nil {
		return nil, err
	}
	out.RequestPermission = requestPermission(chain)
	for i, entry := range sources {
		if entry.Value != chain[i].Value {
			out.copiedBytes += int64(unsafe.Sizeof(*entry.Value)) + int64(cap(entry.Value.Rules))*int64(unsafe.Sizeof(Rule{})) +
				int64(cap(entry.Value.Limits))*int64(unsafe.Sizeof(Limit{}))
		}
	}
	return out, nil
}

// composeApplied composes a chain whose skipped rules and limits are already left out.
func composeApplied(sources []ScopedSource) (*Config, error) {
	out, err := composeSettings(sources)
	if err != nil {
		return nil, err
	}
	out.sources = append([]ScopedSource{}, sources...)
	for i, entry := range sources {
		out.sources[i].ID = ""
		out.conditional = out.conditional || len(entry.Value.Rules)+len(entry.Value.Limits) > 0 || entry.Value.encryptedSections != nil
	}
	return out, nil
}

// requestPermission is what a chain lets a request's own policy set: the sections that every policy
// with delegation.requests lists and that one of them may set itself. A section that a parent
// withholds from a key's policy then stays withheld from the key's requests.
func requestPermission(chain []ScopedSource) RequestPermission {
	listed, granted := requestPermissions, Permission(0)
	for i, entry := range chain {
		own, set := entry.Value.Delegation.requests()
		if !set {
			continue
		}
		listed &= own
		if entry.Scope != OrganizationScope {
			for _, parent := range chain[:i] {
				own &= parent.Value.Delegation.Permission(parent.Scope, entry.Scope, entry.ID)
			}
		}
		granted |= own
	}
	return RequestPermission(listed & granted)
}

// RequestOrigin locates the first policy whose delegation.requests leaves out a section that the
// request sets. None does when the policies above withhold it from the only policy that lists it.
func (c *Config) RequestOrigin(request *Request) (Origin, bool) {
	if c == nil {
		return Origin{}, false
	}
	for i, entry := range c.sources {
		if own, set := entry.Value.Delegation.requests(); set && request.sections&^own != 0 {
			return c.origin(i), true
		}
	}
	return Origin{}, false
}

func composeSettings(sources []ScopedSource) (*Config, error) {
	if len(sources) == 0 || sources[0].Scope != OrganizationScope {
		return nil, configError("organization source is required")
	}
	out := &Config{Schema: "stogas.key-config.compiled.v1", CompilerVersion: CompilerVersion, Routing: Routing{Fallbacks: DefaultFallbacks}}
	if sources[0].Value == nil {
		return nil, configError("organization source is required")
	}
	for _, entry := range sources {
		if entry.Value != nil && !entry.Value.defaultSettings {
			out.requiredSettings |= entry.Value.settings
		}
	}
	var filters []*CELExpression
	// Required orderings apply from the broadest scope to the request, then
	// defaults from the request to the broadest scope.
	var required, defaults []placedOrdering
	// The broadest policy that requires an affinity decides it, else the closest default.
	var requiredAffinity, defaultAffinity *placedAffinity
	// The smallest value among the policies that set one applies.
	var retries, fallbacks *int
	// A pair fails a request without its keys when any policy that sets the choice says so.
	var missingKeys string
	// seenProcessing gives the position in out.ProcessingSources of sections that several policies share.
	seenProcessing := map[*Processing]int{}
	seenPeriods := map[string]bool{}
	var networks []*Networks
	var countries, transportLists, keyExchangeLists, authenticationLists, issuerLists, dropLists []*Lists
	for index, entry := range sources {
		scope, source := entry.Scope, entry.Value
		if !scope.Valid() && scope != RequestScope || source == nil {
			return nil, configError("invalid policy source scope or content")
		}
		for _, id := range source.RequiredEncryptionKeyIDs {
			if !slices.Contains(out.RequiredEncryptionKeys, id) {
				out.RequiredEncryptionKeys = append(out.RequiredEncryptionKeys, id)
			}
		}
		if err := source.Delegation.validateScope(scope); err != nil {
			return nil, err
		}
		if scope == CredentialScope && source.requestWide() {
			return nil, configError("credential policies cannot set routing.sort, routing.affinity, routing.fallbacks, routing.fallbackOrder, timeouts.totalSeconds or pacing")
		}
		if source.setsFallbackOrder() && !lineScopes[scope] {
			return nil, configError("%s policies cannot set routing.fallbackOrder", scope)
		}
		for _, each := range source.each {
			if !slices.Contains(scopeEach[scope], each) {
				return nil, configError("%s policies cannot set a limit for each %s", scope, each)
			}
		}
		rank := index
		if source.setsAffinity() {
			if !lineScopes[scope] {
				return nil, configError("%s policies cannot set routing.affinity", scope)
			}
			if source.settings&permissionAffinity != 0 && (requiredAffinity == nil || rank < requiredAffinity.rank) {
				requiredAffinity = &placedAffinity{source.Config.Routing.Affinity, Origin{Source: index}, rank}
			}
			if rule := source.defaultAffinity; rule != nil && (defaultAffinity == nil || rank > defaultAffinity.rank) {
				defaultAffinity = &placedAffinity{rule.value, Origin{Source: index, Rule: rule.rule}, rank}
			}
		}
		if source.orders() {
			if !lineScopes[scope] {
				return nil, configError("%s policies cannot set routing.sort", scope)
			}
			// Rule parts carry no ordering: compile moved each default
			// ordering to its policy.
			if query := source.Config.Routing.Query; source.settings&permissionSort != 0 && query != nil && len(query.OrderBy) > 0 {
				required = append(required, placedOrdering{query.OrderBy, Origin{Source: index}, rank})
			}
			if source.defaultOrdering != nil {
				defaults = append(defaults, placedOrdering{source.defaultOrdering.sorts, Origin{Source: index, Rule: source.defaultOrdering.rule}, rank})
			}
		}
		// The nearest default of a setting applies, which needs one line of policies. Someone can
		// hold several roles, and none of them is nearer than another.
		if !lineScopes[scope] && source.holdsDefault() {
			return nil, configError("%s policies cannot hold a rule with mode default. Require the setting, or set the default in a policy of the organization, a folder or a key", scope)
		}
		config := source.Config
		allowed := out.allowedSettings(source)
		if in := config.Input; in != nil {
			if allowed&permissionASCIIOnly != 0 && in.ASCIIOnly {
				out.Input = out.Input.combine(&Input{ASCIIOnly: true})
			}
			if allowed&permissionMediaTypes != 0 && in.MediaTypes != nil {
				out.Input = out.Input.combine(&Input{MediaTypes: in.MediaTypes})
			}
		}
		out.Output = out.Output.combine(config.Output, allowed)
		if config.Timeouts != nil {
			if out.Timeouts == nil {
				out.Timeouts = &Timeouts{}
			}
			if value := config.Timeouts.TotalSeconds; allowed&permissionTotalTimeout != 0 && value != nil && (out.Timeouts.TotalSeconds == nil || *value < *out.Timeouts.TotalSeconds) {
				out.Timeouts.TotalSeconds = value
			}
			if value := config.Timeouts.OutputIdleSeconds; allowed&permissionOutputIdleTimeout != 0 && value != nil && (out.Timeouts.OutputIdleSeconds == nil || *value < *out.Timeouts.OutputIdleSeconds) {
				out.Timeouts.OutputIdleSeconds = value
			}
		}
		// A request must fall in a period of every allow list and in no deny
		// period of any policy.
		if schedule := config.Access.schedule(); allowed&permissionSchedule != 0 && schedule != nil {
			combined := func() *Schedule {
				if out.Access == nil {
					out.Access = &Access{}
				}
				if out.Access.Schedule == nil {
					out.Access.Schedule = &Schedule{}
				}
				return out.Access.Schedule
			}
			for _, window := range schedule.Deny {
				if raw, _ := json.Marshal(window); !seenPeriods[string(raw)] {
					combined().Deny = append(combined().Deny, window)
					seenPeriods[string(raw)] = true
				}
			}
			for _, allow := range schedule.allows {
				if raw, _ := json.Marshal(allow); !seenPeriods["allow"+string(raw)] {
					combined().allows = append(combined().allows, allow)
					seenPeriods["allow"+string(raw)] = true
				}
			}
		}
		// A client must be in an allowed network of every policy that lists
		// them, and in no denied network of any policy.
		if allowed&permissionNetworks != 0 && config.Access != nil && config.Access.Networks != nil {
			networks = append(networks, config.Access.Networks)
		}
		if allowed&permissionCountries != 0 && config.Access != nil && config.Access.Countries != nil {
			countries = append(countries, config.Access.Countries)
		}
		// A request must use a mode that every policy allows and that no
		// policy denies.
		if allowed&permissionTransports != 0 && config.Access != nil && config.Access.Transports != nil {
			transportLists = append(transportLists, config.Access.Transports)
		}
		if allowed&permissionKeyExchanges != 0 && config.Access != nil && config.Access.KeyExchanges != nil {
			keyExchangeLists = append(keyExchangeLists, config.Access.KeyExchanges)
		}
		if allowed&permissionAuthentication != 0 && config.Access != nil && config.Access.Authentication != nil {
			authenticationLists = append(authenticationLists, config.Access.Authentication)
		}
		if allowed&permissionWorkloadIssuers != 0 && config.Access != nil && config.Access.WorkloadIssuers != nil {
			issuerLists = append(issuerLists, config.Access.WorkloadIssuers)
		}
		// A candidate must be in every allow list and in no deny list. The lists stay those of
		// their policies, because they have no common form: two policies can name one record by
		// different names, and one can allow a group and another a group inside it.
		if allowed&permissionNodes != 0 {
			out.Routing.Nodes = append(out.Routing.Nodes, config.Routing.Nodes...)
		}
		set := allowed & source.settings
		if set&permissionRetries != 0 && (retries == nil || *retries > config.Routing.Retries) {
			retries = &config.Routing.Retries
		}
		if set&permissionFallbacks != 0 && (fallbacks == nil || *fallbacks > config.Routing.Fallbacks) {
			fallbacks = &config.Routing.Fallbacks
		}
		if set&permissionMissingEncryptionKeys != 0 && missingKeys != MissingEncryptionKeysRefuse {
			missingKeys = config.Routing.MissingEncryptionKeys
		}
		// A deployment may leave out a parameter that every policy lets it leave out.
		if drops := config.Routing.DropParameters; drops != nil && allowed&permissionDropParameters != 0 {
			dropLists = append(dropLists, (*Lists)(drops))
		}
		if q := config.Routing.Query; q != nil && allowed&permissionFilter != 0 {
			filters = append(filters, q.Filters...)
		}
		// A default yields only the sections that a requirement sets.
		if processing := config.Processing.only(allowed & processingUnits); processing != nil {
			origin := entryOrigin(entry, index)
			if at, seen := seenProcessing[processing]; !seen {
				seenProcessing[processing] = len(out.ProcessingSources)
				out.ProcessingSources, out.processingOrigins = append(out.ProcessingSources, processing), append(out.processingOrigins, origin)
			} else if origin.before(out.processingOrigins[at]) {
				out.processingOrigins[at] = origin
			}
		}
	}
	if networks != nil || countries != nil || transportLists != nil || keyExchangeLists != nil || authenticationLists != nil || issuerLists != nil {
		if out.Access == nil {
			out.Access = &Access{}
		}
		out.Access.Networks = combineNetworks(networks)
		out.Access.Countries = combineLists(countries)
		out.Access.Transports = combineLists(transportLists)
		out.Access.KeyExchanges = combineLists(keyExchangeLists)
		out.Access.Authentication = combineLists(authenticationLists)
		out.Access.WorkloadIssuers = combineLists(issuerLists)
	}
	if retries != nil {
		out.Routing.Retries = *retries
	}
	if fallbacks != nil {
		out.Routing.Fallbacks = *fallbacks
	}
	if index := out.fallbackOrderSource(sources); index >= 0 {
		out.Routing.FallbackOrder = sources[index].Value.Config.Routing.FallbackOrder
	}
	out.Routing.MissingEncryptionKeys = missingKeys
	out.Routing.DropParameters = (*DropParameters)(combineLists(dropLists))
	if placed := cmp.Or(requiredAffinity, defaultAffinity); placed != nil {
		out.Routing.Affinity, out.affinityOrigin = placed.value, &placed.origin
	}
	sorts, err := out.placeSorts(required, defaults)
	if err != nil {
		return nil, err
	}
	if sorts == nil {
		sorts = []Sort{}
	}
	if len(filters) > 0 || len(sorts) > 0 {
		out.Routing.Query = &Query{OrderBy: sorts, Filters: filters}
	}
	return out, nil
}

// holdsDefault reports whether a rule of the policy gives defaults, or the source is such a rule.
func (s *Source) holdsDefault() bool {
	return s.defaultSettings || slices.ContainsFunc(s.Rules, func(rule Rule) bool { return rule.Default })
}

func (s *Source) orders() bool {
	return s.settings&permissionSort != 0 || s.defaultOrdering != nil
}

func (s *Source) setsAffinity() bool {
	return s.settings&permissionAffinity != 0 || s.defaultAffinity != nil
}

// setsFallbackOrder reports whether the policy sets routing.fallbackOrder in its own settings
// or in a rule. A rule's settings join a request only when it matches, so saving checks them here.
func (s *Source) setsFallbackOrder() bool {
	set := s.settings&permissionFallbackOrder != 0
	for _, rule := range s.Rules {
		set = set || rule.Value.settings&permissionFallbackOrder != 0
	}
	return set
}

// placedAffinity is one policy's routing.affinity with its origin and chain rank.
type placedAffinity struct {
	value  string
	origin Origin
	rank   int
}

// placedOrdering is one policy's ordering with its origin and chain rank.
type placedOrdering struct {
	sorts  []Sort
	origin Origin
	rank   int
}

// placeSorts joins the required orderings, broadest first, and then the
// defaults, closest first, so a narrower policy breaks the ties that a
// broader requirement leaves, and its defaults outrank broader defaults. A
// criterion equal to an earlier one cannot break its ties, so it is left out.
func (c *Config) placeSorts(required, defaults []placedOrdering) ([]Sort, error) {
	for _, list := range [][]placedOrdering{required, defaults} {
		slices.SortStableFunc(list, func(a, b placedOrdering) int { return a.rank - b.rank })
		for i := 1; i < len(list); i++ {
			if list[i].rank == list[i-1].rank {
				return nil, configError("several policies of one scope set routing.sort")
			}
		}
	}
	var sorts []Sort
	seen := map[string]bool{}
	add := func(placed placedOrdering) {
		for _, criterion := range placed.sorts {
			if key := criterion.key(); !seen[key] {
				seen[key] = true
				sorts = append(sorts, criterion)
				c.sortOrigins = append(c.sortOrigins, placed.origin)
			}
		}
	}
	for _, placed := range required {
		add(placed)
	}
	c.requiredSorts = len(sorts)
	for _, placed := range slices.Backward(defaults) {
		add(placed)
	}
	return sorts, nil
}

// A credential policy applies only to that credential's candidates, so its
// order, fallback count or total wait would differ from those of other
// credentials.
func (s *Source) requestWide() bool {
	set := s.orders() || s.setsAffinity() || s.settings&requestWidePermissions != 0
	for _, rule := range s.Rules {
		set = set || rule.Value.settings&requestWidePermissions != 0
	}
	return set
}
