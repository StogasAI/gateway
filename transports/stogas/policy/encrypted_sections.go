package policy

import (
	"crypto/sha512"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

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
func (d *SourceDocument) Encrypted() bool              { return len(d.encrypted) > 0 }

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

// parseProcessing takes the processing sections from the document's fields. Those that hold values
// under a customer key, each as {"encrypted": envelope} in place of the value, stay apart: the whole
// section or any value inside it. The others stay readable and compile with the policy's other
// settings.
func (d *SourceDocument) parseProcessing(envelopes map[sectionIdentity]encryptedSection) error {
	readable := make(map[string]json.RawMessage, len(processingSections))
	for _, name := range processingSections {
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
			parsed = encryptedSection{name: section.name, unit: section.unit, skeleton: jsontext.Value(value)}
			if err := parsed.find(parsed.skeleton, nil, section.name); err != nil {
				return err
			}
			if len(parsed.sealed) == 0 {
				continue
			}
			if err := parsed.checkPatterns(); err != nil {
				return err
			}
			if envelopes != nil {
				envelopes[identity] = parsed
			}
		}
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
					return setting.At(p.path(at), "Encrypt the whole entry, so that the headers stay with their url")
				}
			}
			value := sealedValue{at: slices.Clone(at), purpose: sealedPurpose(place)}
			// v2 matches field names exactly. Every envelope member is required
			// and Validate rejects its zero value, including JSON null.
			if jsonv2.Unmarshal(envelope, &value.envelope, jsonv2.RejectUnknownMembers(true)) != nil || value.envelope.Validate(MaxSourceBytes) != nil {
				return setting.At(p.path(at), "This encrypted value is incomplete. Paste all that stogas encrypt printed")
			}
			p.sealed = append(p.sealed, value)
			p.delta += value.plaintextBytes() - len(raw)
			return nil
		}
		// A header can be called encrypt, and its value is a text.
		if marked := members["encrypt"]; len(members) == 1 && marked != nil && (marked.Kind() == '{' || !slices.Contains(receiverHeaders, place)) {
			return setting.At(p.path(at), `"encrypt" works only in stogas policy edit, which encrypts the value when it saves`)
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

// checkPatterns compiles the custom patterns that stand readable in the section. Their mistakes would otherwise show only
// when a request opens the section, and then as one of an encrypted value.
func (p encryptedSection) checkPatterns() error {
	type redaction struct {
		CustomPattern any `json:"customPattern"`
		Placeholder   any `json:"placeholder"`
		Exceptions    struct {
			CustomPattern any `json:"customPattern"`
		} `json:"exceptions"`
	}
	var section struct {
		redaction
		Destinations []struct {
			Redaction redaction `json:"redaction"`
		} `json:"destinations"`
	}
	if jsonv2.Unmarshal(p.skeleton, &section) != nil {
		return nil // Opening the section names another mistake.
	}
	check := func(place string, found redaction) error {
		readable := func(value any) []string {
			if text, ok := value.(string); ok {
				return []string{text}
			}
			return nil
		}
		return setting.Within(place, checkPatterns(readable(found.CustomPattern), readable(found.Placeholder), readable(found.Exceptions.CustomPattern)))
	}
	if p.name == "redaction" {
		return check(p.name, section.redaction)
	}
	for i, destination := range section.Destinations {
		if err := check(p.path([]string{"destinations", strconv.Itoa(i), "redaction"}), destination.Redaction); err != nil {
			return err
		}
	}
	return nil
}

// path is the place of a value of the section in its policy.
func (p *encryptedSection) path(at []string) string {
	return strings.Join(append([]string{p.name}, at...), ".")
}

// HiddenMistake is what a section gets whose encrypted values do not hold what their settings take. It says no more,
// because the message could repeat a value to whoever reads the logs of an application.
func HiddenMistake(section string) error {
	return setting.At(section, "An encrypted value does not hold what its setting takes")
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
		if checkValues(plaintext) != nil {
			return nil, HiddenMistake(p.name)
		}
		plaintexts[pathKey(value.at)] = plaintext
		for i := range value.at {
			prefixes[pathKey(value.at[:i])] = true
		}
	}
	combined, err := place(p.skeleton, nil, plaintexts, prefixes)
	if err != nil {
		return nil, HiddenMistake(p.name)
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

// Open compiles the whole policy with every encrypted section decrypted, as a
// request policy needs it. The source keeps the digest of the document as it came,
// so nothing outside protected memory depends on a digest of the plaintext.
func (d *SourceDocument) Open(organizationID string, key customerkey.Keys) (*Source, error) {
	if !d.Encrypted() {
		return d.compile(nil, &celCompiler{prepare: true})
	}
	// The readable settings hide nothing, so their errors keep their detail.
	source, err := d.compile(nil, &celCompiler{prepare: true})
	if err != nil {
		return nil, err
	}
	source.Config.Processing, err = d.openSections(organizationID, key, processingUnits, d.readableProcessing)
	if err != nil {
		return nil, err
	}
	source.Digest, source.RequiredEncryptionKeyIDs = d.digest, d.EncryptionKeyIDs()
	return source, source.checkSections()
}

// OpenSections decrypts only the sections in units, for a request that applies
// them. Its configuration holds those sections alone: the policy's readable
// sections already compose with its other settings.
func (d *SourceDocument) OpenSections(organizationID string, key customerkey.Keys, units Permission) (*Source, error) {
	processing, err := d.openSections(organizationID, key, units, nil)
	if err != nil {
		return nil, err
	}
	config := &Config{Routing: Routing{Fallbacks: DefaultFallbacks}, Processing: processing}
	return &Source{Config: config, Digest: d.digest}, nil
}

// openSections decrypts each section in units with its own purpose and compiles
// it with the readable ones, if any. A mistake that an encrypted value takes part
// in reports no more than its section (HiddenMistake).
func (d *SourceDocument) openSections(organizationID string, key customerkey.Keys, units Permission, readable json.RawMessage) (*Processing, error) {
	sections := map[string]json.RawMessage{}
	if len(readable) > 0 {
		if err := jsonv2.Unmarshal(readable, &sections); err != nil {
			return nil, err
		}
	}
	var opened [][]byte
	defer func() {
		for _, plaintext := range opened {
			clear(plaintext)
		}
	}()
	for _, section := range d.encrypted {
		if section.unit&units == 0 {
			continue
		}
		plaintext, err := section.open(organizationID, key, &opened)
		if err != nil {
			return nil, err
		}
		sections[section.name] = json.RawMessage(plaintext)
	}
	if len(opened) == 0 {
		return nil, errors.New("no encrypted section applies")
	}
	combined := canonicalSourceFields(sections)
	defer clear(combined)
	processing, err := compileProcessing(combined)
	if err == nil {
		err = processing.checkPatterns()
	}
	if issue, ok := errors.AsType[*setting.Issue](err); ok {
		if !d.hides(issue.Path) {
			return nil, err
		}
		// A path starts with the name of its section, which is readable.
		section, _, _ := strings.Cut(issue.Path, ".")
		return nil, HiddenMistake(section)
	}
	if err != nil {
		return nil, HiddenMistake("")
	}
	if processing.Export != nil {
		for i := range processing.Export.Destinations {
			processing.Export.Destinations[i].Private = d.encrypts("export", "destinations", strconv.Itoa(i), "url")
		}
	}
	return processing, nil
}

// hides reports whether an encrypted value takes part in a mistake at path: one of the object that holds the setting, or
// one that holds that object. A message about a setting can depend on the others of its object.
func (d *SourceDocument) hides(path string) bool {
	end := strings.LastIndexByte(path, '.')
	if end < 0 {
		return true // The section as a whole holds the mistake.
	}
	object := path[:end+1]
	return slices.ContainsFunc(d.encrypted, func(p encryptedSection) bool {
		return slices.ContainsFunc(p.sealed, func(value sealedValue) bool {
			sealed := p.path(value.at) + "."
			return strings.HasPrefix(sealed, object) || strings.HasPrefix(object, sealed)
		})
	})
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
