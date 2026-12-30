package inputfiles

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/inputfiles/filetype"
)

// officeKind is what an Office file holds.
type officeKind uint8

const (
	officeDocument officeKind = iota + 1
	officeSpreadsheet
	officePresentation
)

func (k officeKind) String() string {
	switch k {
	case officeDocument:
		return "a text document"
	case officeSpreadsheet:
		return "a spreadsheet"
	case officePresentation:
		return "a presentation"
	}
	return "an unknown file"
}

// officeMediaTypes name what a file of each Office type holds.
var officeMediaTypes = func() map[string]officeKind {
	kinds := map[string]officeKind{}
	for kind, mediaTypes := range map[officeKind][]string{
		officeDocument: filetype.Documents, officeSpreadsheet: filetype.Spreadsheets, officePresentation: filetype.Presentations,
	} {
		for _, mediaType := range mediaTypes {
			kinds[mediaType] = kind
		}
	}
	return kinds
}()

// officeFile names the Office type of an inline document, or "": a zip archive that declares an
// Office type, or that declares no type, only application/octet-stream or only that it is a zip
// archive, and whose filename has an Office extension. The content then has to be of that type's kind.
func officeFile(declared, payload, filename string) string {
	mediaType := strings.ToLower(declared)
	if mediaType == "application/zip" || mediaType == "application/x-zip-compressed" {
		mediaType = ""
	}
	mediaType = FileMediaType(mediaType, "", filename)
	if officeMediaTypes[mediaType] == 0 || !bytes.HasPrefix(head(payload), []byte("PK\x03\x04")) {
		return ""
	}
	return mediaType
}

// Extractable names an inline document that text extraction can turn into prompt text, or
// returns the zero Type for any other file. declared is its declared media type and payload its
// base64 data, of which it reads only the start.
func Extractable(declared, payload, filename string) filetype.Type {
	if TextFile(declared, payload) {
		mediaType := strings.ToLower(declared)
		if !filetype.IsText(mediaType) {
			mediaType = "text/plain"
		}
		return filetype.Type{Family: filetype.Text, MediaType: mediaType}
	}
	if mediaType := officeFile(declared, payload, filename); mediaType != "" {
		return filetype.Type{Family: filetype.Office, MediaType: mediaType}
	}
	if pdfFile(declared, payload, filename) {
		return filetype.Type{Family: filetype.PDF, MediaType: filetype.PDFMediaType}
	}
	return filetype.Type{}
}

// Bounds of the work that one Office file may cause. Its parts are untrusted XML in an
// untrusted archive, so every size is checked before the bytes are read.
const (
	// officeDirectoryBytes bounds the archive's directory, which Go's reader holds in memory at
	// about ten times its size: 1 MiB lists at most 22,000 parts.
	officeDirectoryBytes = 1 << 20
	// officeXMLBytes bounds the XML that the gateway inflates and parses from one file. A sheet's
	// XML is about seven times its text, so a file within officeTextBytes fits.
	officeXMLBytes = 32 << 20
	// officeTextBytes bounds the text of one file, about two million tokens, which no model
	// reads.
	officeTextBytes = 8 << 20
	// officeDepth bounds element nesting. The decoder keeps one record for each open element.
	officeDepth = 256
	// officeColumns is the widest sheet of Excel and LibreOffice.
	officeColumns = 16384
)

// readError is a reason that follows the attachment's path in a refusal of a file that text
// extraction cannot read.
type readError string

func (e readError) Error() string { return string(e) }

const (
	errOfficeUnreadable = readError("is not a readable Office file")
	errOfficeTooLarge   = readError("holds more than text extraction reads: 32 MiB of XML or 8 MiB of text")
)

// extractOffice returns the text of an Office file of the declared kind. retain admits bytes
// that the extraction keeps in memory, before it keeps them.
func extractOffice(data []byte, kind officeKind, retain func(int) error) (string, error) {
	archive, err := openOfficeArchive(data, retain)
	if err != nil {
		return "", err
	}
	reader := &officeReader{parts: archive, budget: officeXMLBytes, out: officeText{retain: retain}, retain: retain}
	var found officeKind
	switch {
	case archive["content.xml"] != nil && archive["_rels/.rels"] == nil:
		found, err = reader.openDocument(kind)
	default:
		found, err = reader.openXML(kind)
	}
	if err == nil && reader.out.err != nil {
		err = reader.out.err
	}
	if err != nil {
		var refusal readError
		var capacity capacityError
		if errors.As(err, &refusal) || errors.As(err, &capacity) {
			return "", err
		}
		// A syntax error of the archive or its XML says nothing that helps the client more.
		return "", errOfficeUnreadable
	}
	if found != kind {
		return "", readError("declares " + kind.String() + ", but its content is " + found.String())
	}
	text := strings.TrimRight(reader.out.b.String(), "\n")
	// The same rule as for a text file: the text is UTF-8 and has no NUL.
	if !utf8.ValidString(text) || strings.IndexByte(text, 0) >= 0 {
		return "", errOfficeUnreadable
	}
	return text, nil
}

// capacityError carries a refusal of retain unchanged, so that the caller reports it as its own.
type capacityError struct{ error }

func (e capacityError) Unwrap() error { return e.error }

// openOfficeArchive lists the archive's parts by lowercase name, since part names compare
// without case. Go's reader keeps a record of every entry that the directory holds, and reads
// entries until one is not a directory entry, whatever the end record says of their number and
// size. So the directory must end where the end record starts, within officeDirectoryBytes,
// which bounds what the reader keeps.
func openOfficeArchive(data []byte, retain func(int) error) (map[string]*zip.File, error) {
	// The reader takes the last end record in the file's last 65 KiB.
	const record, window = 22, 65 << 10
	from := max(len(data)-window, 0)
	end := bytes.LastIndex(data[from:], []byte("PK\x05\x06"))
	if end < 0 || len(data)-from-end < record {
		return nil, errOfficeUnreadable
	}
	end += from
	entries := binary.LittleEndian.Uint16(data[end+10:])
	size, offset := binary.LittleEndian.Uint32(data[end+12:]), binary.LittleEndian.Uint32(data[end+16:])
	// A zip64 locator before the end record replaces these numbers, and no Office file within the
	// bounds needs one.
	if entries == math.MaxUint16 || size > officeDirectoryBytes || end >= 20 && bytes.Equal(data[end-20:end-16], []byte("PK\x06\x07")) {
		return nil, errOfficeTooLarge
	}
	if uint64(offset)+uint64(size) != uint64(end) {
		return nil, errOfficeUnreadable
	}
	if retain != nil {
		if err := retain(10 * int(size)); err != nil {
			return nil, capacityError{err}
		}
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, errOfficeUnreadable
	}
	parts := make(map[string]*zip.File, len(archive.File))
	for _, file := range archive.File {
		// Some Windows libraries write part names with backslashes, which Office reads.
		name := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(file.Name, `\`, "/"), "/"))
		if _, exists := parts[name]; !exists {
			parts[name] = file
		}
	}
	return parts, nil
}

type officeReader struct {
	parts  map[string]*zip.File
	budget int64
	out    officeText
	retain func(int) error
	// margins holds the page headers and footers that are written.
	margins map[string]bool
}

// officeText collects a file's text within officeTextBytes.
type officeText struct {
	b      strings.Builder
	retain func(int) error
	// held counts the text that paragraphs and table cells hold before it is written, and
	// charged what retain admitted of held and written text together.
	held, charged int
	err           error
	// list says that the last block was a list item, which the next one follows without a
	// blank line.
	list bool
}

// admit admits the text that is held and written once held more bytes are held and written more
// are written, in steps, so that a long file does not ask for each word. Written text counts
// seven times: it becomes a JSON string, where each UTF-8 byte may require six bytes.
func (o *officeText) admit(held, written int) bool {
	if o.err != nil {
		return false
	}
	if need := o.held + held + 7*(o.b.Len()+written); need > o.charged {
		step := max(need-o.charged, 64<<10)
		if o.retain != nil {
			if err := o.retain(step); err != nil {
				o.err = capacityError{err}
				return false
			}
		}
		o.charged += step
	}
	return true
}

// hold counts n bytes that a paragraph or a cell keeps until its block is written.
func (o *officeText) hold(n int) bool {
	if o.err == nil && o.held+n > officeTextBytes {
		o.err = errOfficeTooLarge
	}
	if !o.admit(n, 0) {
		return false
	}
	o.held += n
	return true
}

func (o *officeText) write(text string) {
	if o.err == nil && o.b.Len()+len(text) > officeTextBytes {
		o.err = errOfficeTooLarge
	}
	if o.admit(0, len(text)) {
		o.b.WriteString(text)
	}
}

// block writes a paragraph, heading, table or list item after a blank line, or after a single
// line break between two list items.
func (o *officeText) block(text string, list bool) {
	if text == "" {
		return
	}
	if o.b.Len() > 0 {
		if list && o.list {
			o.write("\n")
		} else {
			o.write("\n\n")
		}
	}
	o.list = list
	o.write(text)
}

// line writes a line directly below the last one.
func (o *officeText) line(text string) {
	if o.b.Len() > 0 {
		o.write("\n")
	}
	o.list = false
	o.write(text)
}

// part reads a part by name for parsing, within the file's budget, or returns nil when the
// archive has no such part.
func (r *officeReader) part(name string) (*officeXML, error) {
	file := r.parts[strings.ToLower(name)]
	if file == nil {
		return nil, nil
	}
	size := file.UncompressedSize64
	if size > uint64(r.budget) {
		return nil, errOfficeTooLarge
	}
	r.budget -= int64(size)
	if r.retain != nil {
		if err := r.retain(int(size)); err != nil {
			return nil, capacityError{err}
		}
	}
	stream, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	// The archive's reader checks the stated size and the checksum only at the end of the
	// stream, so a part that inflates past its stated size stops here.
	data := make([]byte, size+1)
	n, err := io.ReadFull(stream, data)
	if err != io.ErrUnexpectedEOF || uint64(n) != size {
		return nil, errOfficeUnreadable
	}
	return newOfficeXML(data[:n])
}

// required opens a part that the format requires.
func (r *officeReader) required(name string) (*officeXML, error) {
	part, err := r.part(name)
	if err == nil && part == nil {
		err = errOfficeUnreadable
	}
	return part, err
}

type officeRelationship struct {
	kind, target string
}

// relationships reads the relationships of a part, by ID, with each target as a part name.
// External targets are left out.
func (r *officeReader) relationships(name string) (map[string]officeRelationship, error) {
	dir, base := path.Split(name)
	part, err := r.part(dir + "_rels/" + base + ".rels")
	if err != nil || part == nil {
		return nil, err
	}
	relationships := make(map[string]officeRelationship)
	err = part.each(func(token xmlToken) error {
		start, ok := token, token.kind == xmlStart
		if !ok || string(start.name) != "Relationship" || start.attr("TargetMode") == "External" {
			return nil
		}
		target := start.attr("Target")
		if !strings.HasPrefix(target, "/") {
			target = dir + target
		}
		kind := start.attr("Type")
		relationships[start.attr("Id")] = officeRelationship{kind[strings.LastIndexByte(kind, '/')+1:], strings.TrimPrefix(path.Clean("/"+target), "/")}
		return nil
	})
	return relationships, err
}

// related returns the target of the first relationship of a kind, such as styles, or "".
func related(relationships map[string]officeRelationship, kind string) string {
	found := ""
	for _, relationship := range relationships {
		// Map order must not choose between two parts of one kind.
		if relationship.kind == kind && (found == "" || relationship.target < found) {
			found = relationship.target
		}
	}
	return found
}

// openXML reads an Office Open XML file, whose package relationships name its main part.
func (r *officeReader) openXML(declared officeKind) (officeKind, error) {
	relationships, err := r.relationships("")
	if err != nil {
		return 0, err
	}
	main := related(relationships, "officeDocument")
	if main == "" {
		return 0, errOfficeUnreadable
	}
	own, err := r.relationships(main)
	if err != nil {
		return 0, err
	}
	part, err := r.required(main)
	if err != nil {
		return 0, err
	}
	// Text may come before the root element.
	var start xmlToken
	for start.kind != xmlStart {
		if start, err = part.next(); err != nil {
			return 0, err
		}
	}
	var kind officeKind
	switch string(start.name) {
	case "document":
		kind = officeDocument
	case "workbook":
		kind = officeSpreadsheet
	case "presentation":
		kind = officePresentation
	}
	if kind != declared {
		if kind == 0 {
			return 0, errOfficeUnreadable
		}
		return kind, nil
	}
	switch kind {
	case officeDocument:
		err = r.wordDocument(part, own)
	case officeSpreadsheet:
		err = r.workbook(part, own)
	default:
		err = r.presentation(part, own)
	}
	return kind, err
}
