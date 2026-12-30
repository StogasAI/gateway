package catalog

import (
	"bytes"
	"compress/gzip"
	"io"
	"sync"
)

// Document is a public JSON document that the gateway serves. The gateway holds it only
// compressed, because a catalog's files take about twenty times as much memory as text and most
// readers ask for them compressed.
type Document struct {
	compressed []byte
	size       int
	tag        string
}

// Each compressor holds most of a megabyte, so a release's files share one.
var compressors = sync.Pool{New: func() any { return gzip.NewWriter(nil) }}

func newDocument(text []byte) Document {
	return Document{compressed: Compress(text), size: len(text), tag: hexDigest(text)}
}

// Compress returns the text compressed with gzip.
func Compress(text []byte) []byte {
	var compressed bytes.Buffer
	compressor := compressors.Get().(*gzip.Writer)
	defer compressors.Put(compressor)
	compressor.Reset(&compressed)
	// Writing to a buffer never fails.
	_, _ = compressor.Write(text)
	_ = compressor.Close()
	return bytes.Clone(compressed.Bytes())
}

// fileDocuments are the files of a release as it serves them, by SHA-512 in hex. The active
// release has already compressed those that it shares with the new one.
func fileDocuments(files map[string][]byte) map[string]Document {
	documents := make(map[string]Document, len(files))
	current := active.Load()
	for name, text := range files {
		if current != nil {
			if document, ok := current.files[name]; ok {
				documents[name] = document
				continue
			}
		}
		documents[name] = newDocument(text)
	}
	return documents
}

// Gzip is the document compressed with gzip.
func (d Document) Gzip() []byte {
	return d.compressed
}

// Size is the length of the document's text in bytes.
func (d Document) Size() int {
	return d.size
}

// Tag is the SHA-512, in hex, of the document's text, which tells one version of it from another.
func (d Document) Tag() string {
	return d.tag
}

// WriteTo writes the document's text.
func (d Document) WriteTo(writer io.Writer) (int64, error) {
	reader, err := gzip.NewReader(bytes.NewReader(d.compressed))
	if err != nil {
		return 0, err
	}
	return io.Copy(writer, reader)
}

// Text is the document's text.
func (d Document) Text() ([]byte, error) {
	text := bytes.NewBuffer(make([]byte, 0, d.size+bytes.MinRead))
	_, err := d.WriteTo(text)
	return text.Bytes(), err
}
