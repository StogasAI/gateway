package inputfiles

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/md5"
	"crypto/rc4"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/inputfiles/filetype"
)

// testPDF builds a PDF with one page for each text, in Helvetica. A password that is not ""
// encrypts it with the standard handler, 40-bit RC4, and that user password; opens says whether
// the empty user password opens an encrypted file, as it does for one that only limits printing.
func testPDF(encrypted, opens bool, pages ...string) []byte {
	var out bytes.Buffer
	offsets := []int{}
	object := func(body string) {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(offsets), body)
	}
	padding, _ := hex.DecodeString("28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a")
	pad := func(password string) []byte { return append([]byte(password), padding...)[:32] }
	id := []byte("stogas-test-file")
	user := ""
	if !opens {
		user = "secret"
	}
	ownerKey := md5.Sum(pad("owner"))
	owner := make([]byte, 32)
	cipher, _ := rc4.NewCipher(ownerKey[:5])
	cipher.XORKeyStream(owner, pad(user))
	keySum := md5.Sum(append(append(append(pad(user), owner...), 0xfc, 0xff, 0xff, 0xff), id...))
	key := keySum[:5]
	userEntry := make([]byte, 32)
	cipher, _ = rc4.NewCipher(key)
	cipher.XORKeyStream(userEntry, padding)

	kids := make([]string, len(pages))
	for i := range pages {
		kids[i] = strconv.Itoa(4+2*i) + " 0 R"
	}
	object("<< /Type /Catalog /Pages 2 0 R >>")
	object("<< /Type /Pages /Count " + strconv.Itoa(len(pages)) + " /Kids [" + strings.Join(kids, " ") + "] >>")
	object("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	for i, text := range pages {
		object("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents " + strconv.Itoa(5+2*i) + " 0 R >>")
		content := []byte{}
		if text != "" {
			content = []byte("BT /F1 12 Tf 72 720 Td (" + strings.NewReplacer(`\`, `\\`, "(", `\(`, ")", `\)`).Replace(text) + ") Tj ET")
		}
		if encrypted {
			number := len(offsets) + 1
			sum := md5.Sum(append(append([]byte{}, key...), byte(number), byte(number>>8), byte(number>>16), 0, 0))
			cipher, _ := rc4.NewCipher(sum[:10])
			cipher.XORKeyStream(content, content)
		}
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n<< /Length %d >>\nstream\n", len(offsets), len(content))
		out.Write(content)
		out.WriteString("\nendstream\nendobj\n")
	}
	trailer := ""
	if encrypted {
		object("<< /Filter /Standard /V 1 /R 2 /P -4 /O <" + hex.EncodeToString(owner) + "> /U <" + hex.EncodeToString(userEntry) + "> >>")
		trailer = " /Encrypt " + strconv.Itoa(len(offsets)) + " 0 R /ID [<" + hex.EncodeToString(id) + "> <" + hex.EncodeToString(id) + ">]"
	}
	head := append([]byte("%PDF-1.4\n"), out.Bytes()...)
	start := len(head)
	table := fmt.Sprintf("xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, offset := range offsets {
		table += fmt.Sprintf("%010d 00000 n \n", offset+len("%PDF-1.4\n"))
	}
	return append(head, []byte(table+"trailer\n<< /Size "+strconv.Itoa(len(offsets)+1)+" /Root 1 0 R"+trailer+" >>\nstartxref\n"+strconv.Itoa(start)+"\n%%EOF\n")...)
}

func TestPDFText(t *testing.T) {
	left := PDFTime
	text, err := extractPDF(t.Context(), testPDF(false, true, "Invoice 4471 (paid)", "", `Total: 12\50`), &left)
	if want := "## Page 1\n\nInvoice 4471 (paid)\n\n## Page 2\n\n[This page has no text]\n\n## Page 3\n\nTotal: 12\\50"; err != nil || text != want {
		t.Fatalf("got %q, %v; want %q", text, err, want)
	}
	// A file that only limits printing opens with the empty password, as in a viewer.
	if text, err := extractPDF(t.Context(), testPDF(true, true, "Board minutes"), &left); err != nil || text != "## Page 1\n\nBoard minutes" {
		t.Fatalf("an encrypted file that opens without a password: %q, %v", text, err)
	}
	many := make([]string, pdfPages+1)
	for i := range many {
		many[i] = "x"
	}
	// 1,000 pages of 10,000 bytes each are more than the 8 MiB.
	long := make([]string, 1000)
	for i := range long {
		long[i] = strings.Repeat("word ", 2000)
	}
	for name, test := range map[string]struct {
		file []byte
		want error
	}{
		"a password":            {testPDF(true, false, "Board minutes"), errPDFPassword},
		"pages without text":    {testPDF(false, true, "", " "), errPDFScanned},
		"more pages":            {testPDF(false, true, many...), errPDFPages},
		"more text":             {testPDF(false, true, long...), errPDFText},
		"a truncated file":      {testPDF(false, true, "Invoice")[:60], errPDFUnreadable},
		"bytes that are no PDF": {[]byte("%PDF-1.7\nnothing that a reader can parse"), errPDFUnreadable},
		"no bytes":              {nil, errPDFUnreadable},
	} {
		left := PDFTime
		if text, err := extractPDF(t.Context(), test.file, &left); err != test.want || text != "" {
			t.Errorf("%s: got %.40q, %v; want %v", name, text, err, test.want)
		}
	}
}

// structuredPDF writes numbered objects, 1 being the catalog, and places them with a cross-reference stream as most
// programs write it: compressed rows behind the PNG predictor Up. held places objects that an object stream holds: the
// number of the stream and the index in it.
func structuredPDF(objects map[int]string, held map[int][2]int) []byte {
	var out bytes.Buffer
	out.WriteString("%PDF-1.5\n")
	row := func(kind byte, second, third int) []byte {
		return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint32([]byte{kind}, uint32(second)), uint16(third))
	}
	rows := map[int][]byte{0: row(0, 0, 65535)}
	for _, number := range slices.Sorted(maps.Keys(objects)) {
		rows[number] = row(1, out.Len(), 0)
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", number, objects[number])
	}
	for number, place := range held {
		rows[number] = row(2, place[0], place[1])
	}
	index, data, above := "", []byte{}, make([]byte, 7)
	for _, number := range slices.Sorted(maps.Keys(rows)) {
		index += strconv.Itoa(number) + " 1 "
		data = append(data, 2)
		for i, value := range rows[number] {
			data = append(data, value-above[i])
		}
		above = rows[number]
	}
	start := out.Len()
	fmt.Fprintf(&out, "99 0 obj\n%s\nendobj\nstartxref\n%d\n%%%%EOF\n", pdfStream(
		"/Type /XRef /Size 100 /W [1 4 2] /Index ["+index+"] /Root 1 0 R /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 7 >>",
		deflated(string(data))), start)
	return out.Bytes()
}

func pdfStream(dictionary, data string) string {
	return "<< " + dictionary + " /Length " + strconv.Itoa(len(data)) + " >>\nstream\n" + data + "\nendstream"
}

func deflated(data string) string {
	var out bytes.Buffer
	writer := zlib.NewWriter(&out)
	_, _ = writer.Write([]byte(data))
	_ = writer.Close()
	return out.String()
}

// A PDF can state sizes that it does not have, hold itself, or repeat without end. The reader ends by itself with
// what it can read, long before its limits. New API tests the same tricks with streams and maps.
func TestHostilePDFsEndByThemselves(t *testing.T) {
	const (
		huge  = "9223372036854775807"
		tree  = "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"
		page  = "<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> /XObject << /X10 10 0 R >> >> >>"
		font  = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
		hello = "BT /F1 12 Tf 72 712 Td (Hello) Tj ET"
	)
	// objectStream holds the page tree, the page and the font. count is its /N, and more joins its dictionary.
	objectStream := func(count, more string) string {
		header := fmt.Sprintf("2 0 3 %d 5 %d 8 %d ", len(tree)+1, len(tree+page)+2, len(tree+page+font)+3)
		return pdfStream("/Type /ObjStm /N "+count+" /First "+strconv.Itoa(len(header))+more, header+tree+"\n"+page+"\n"+font+"\n3")
	}
	inStream := map[int][2]int{2: {6, 0}, 3: {6, 1}, 5: {6, 2}}
	form := func(next int, content string) string {
		return pdfStream(fmt.Sprintf("/Type /XObject /Subtype /Form /BBox [0 0 9 9] /Resources << /XObject << /X%d %d 0 R >> >>", next, next), content)
	}
	doubling := map[int]string{4: pdfStream("", hello+" /X10 Do")}
	for number := 10; number < 60; number++ {
		doubling[number] = form(number+1, fmt.Sprintf("/X%d Do /X%d Do", number+1, number+1))
	}
	for name, test := range map[string]struct {
		// objects replace those of a file with one page that says Hello, "" removing one.
		objects map[int]string
		held    map[int][2]int
		text    string
		want    error
	}{
		"objects in a stream":                {map[int]string{2: "", 3: "", 5: "", 6: objectStream("3", "")}, inStream, "Hello", nil},
		"a stream of fewer objects":          {map[int]string{2: "", 3: "", 5: "", 6: objectStream(huge, "")}, inStream, "", errPDFUnreadable},
		"a stream that holds its count":      {map[int]string{2: "", 3: "", 5: "", 6: objectStream("8 0 R", "")}, map[int][2]int{2: {6, 0}, 3: {6, 1}, 5: {6, 2}, 8: {6, 3}}, "", errPDFUnreadable},
		"streams that hold each other":       {map[int]string{2: "", 3: "", 5: "", 6: objectStream("3", ""), 7: objectStream("3", "")}, map[int][2]int{2: {6, 0}, 3: {6, 1}, 5: {6, 2}, 6: {7, 0}, 7: {6, 0}}, "", errPDFUnreadable},
		"a stream that extends itself":       {map[int]string{2: "", 3: "", 5: "", 6: objectStream("3", " /Extends 6 0 R")}, inStream, "Hello", nil},
		"rows of a trillion columns":         {map[int]string{4: pdfStream("/Filter /FlateDecode /DecodeParms 6 0 R", deflated(hello)), 6: "<< /Predictor 12 /Columns 1099511627776 >>"}, nil, "", errPDFScanned},
		"5,000 filters":                      {map[int]string{4: pdfStream("/Filter ["+strings.Repeat("/FlateDecode ", 5000)+"]", deflated(hello))}, nil, "", errPDFScanned},
		"one part that cannot be read":       {map[int]string{4: "[6 0 R 7 0 R]", 6: pdfStream("/Filter /FlateDecode", "none"), 7: pdfStream("", hello)}, nil, "Hello", nil},
		"a character map of every code":      {map[int]string{5: strings.Replace(font, "/Type1", "/Type0 /Encoding /Identity-H /ToUnicode 6 0 R", 1), 6: pdfStream("", "1 beginbfrange <00000000> <FFFFFFFF> <0041> endbfrange")}, nil, "\u48a6\u6cad", nil},
		"a tree that holds itself":           {map[int]string{2: "<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>", 3: ""}, nil, "", errPDFUnreadable},
		"a tree that counts no more":         {map[int]string{2: strings.Replace(tree, "/Count 1", "/Count "+huge, 1)}, nil, "Hello", nil},
		"a form that draws itself":           {map[int]string{4: pdfStream("", hello+" /X10 Do"), 10: form(10, "/X10 Do /X10 Do")}, nil, "Hello", nil},
		"forms that double 50 times":         {doubling, nil, "Hello", nil},
		"100,000 dictionaries in each other": {map[int]string{4: strings.Repeat("<< /A ", 100_000) + "1" + strings.Repeat(" >>", 100_000)}, nil, "", errPDFScanned},
	} {
		objects := map[int]string{1: "<< /Type /Catalog /Pages 2 0 R >>", 2: tree, 3: page, 4: pdfStream("", hello), 5: font}
		maps.Copy(objects, test.objects)
		maps.DeleteFunc(objects, func(_ int, body string) bool { return body == "" })
		left, want := PDFTime, ""
		if test.want == nil {
			want = "## Page 1\n\n" + test.text
		}
		if text, err := extractPDF(t.Context(), structuredPDF(objects, test.held), &left); err != test.want || text != want {
			t.Errorf("%s: got %q, %v; want %q, %v", name, text, err, want, test.want)
		}
		if spent := PDFTime - left; spent > time.Second {
			t.Errorf("%s takes %v of processor time", name, spent)
		}
	}
}

// The PDFs of one request share their processor time, so that many files cost no more than one,
// and a request that has ended reads none.
func TestPDFsOfARequestShareTheirTime(t *testing.T) {
	file := testPDF(false, true, "Invoice 4471")
	left := time.Nanosecond
	if text, err := extractPDF(t.Context(), file, &left); err != nil || text == "" || left >= 0 {
		t.Fatalf("the file that the time allows: %q, %v, %s left", text, err, left)
	}
	if text, err := extractPDF(t.Context(), file, &left); err != errPDFSeconds || text != "" {
		t.Fatalf("a file after the time is used: %q, %v", text, err)
	}
	payload := base64.StdEncoding.EncodeToString(file)
	part := `{"type":"input_file","file_data":"data:application/pdf;base64,` + payload + `","filename":"a.pdf"}`
	fields := func() map[string]json.RawMessage {
		return map[string]json.RawMessage{"input": json.RawMessage(`[{"role":"user","content":[` + part + "," + part + `]}]`)}
	}
	extract := func(filetype.Type) bool { return true }
	left = time.Nanosecond
	_, err := Process(fields(), true, Options{Extract: extract, PDFTime: &left})
	var refused *PartError
	if !errors.As(err, &refused) || refused.Path != "input[0].content[1]" || !strings.Contains(refused.Reason, "20 seconds") {
		t.Fatalf("the second file of a request without time: %v", err)
	}
	if stats, err := Process(fields(), true, Options{Extract: extract}); err != nil || stats.Extracted != 2 {
		t.Fatalf("two files within the time: %+v, %v", stats, err)
	}

	gone, leave := context.WithCancel(t.Context())
	leave()
	left = PDFTime
	if text, err := extractPDF(gone, file, &left); !errors.Is(err, context.Canceled) || text != "" {
		t.Fatalf("a request that has ended: %q, %v", text, err)
	}
	left = PDFTime
	_, err = Process(fields(), true, Options{Extract: extract, ReadPDF: func(read func(context.Context)) error {
		read(gone)
		return nil
	}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("a request that has ended: %v", err)
	}
}

// A text takes more room as a JSON string, which the request reserves before it writes one.
func TestJSONGrowthBoundsTheEncodedText(t *testing.T) {
	for _, text := range []string{"", "plain", "a\"b\\c", "\x01\x02\x1f", "line\nbreak\ttab", "é\u2028\U0001F600"} {
		encoded, err := json.Marshal(text)
		if err != nil || len(encoded)-len(`""`)-len(text) > jsonGrowth(text) {
			t.Errorf("%q grows by %d, bound %d, %v", text, len(encoded)-2-len(text), jsonGrowth(text), err)
		}
	}
}

// The reader is untrusted once it has parsed a file, so the gateway checks its output against
// the bounds that it was given.
func TestPDFReaderOutputIsChecked(t *testing.T) {
	frame := func(text string) string {
		return string(binary.LittleEndian.AppendUint32(nil, uint32(len(text)))) + text
	}
	for name, test := range map[string]struct {
		out  string
		want error
	}{
		"more pages than the bound": {strings.Repeat(frame("x"), pdfPages+1), errPDFPages},
		"more text than the bound":  {frame(strings.Repeat("x", pdfTextBytes/2)) + frame(strings.Repeat("x", pdfTextBytes/2+1)), errPDFText},
		"a length without its text": {string([]byte{0xff, 0xff, 0xff, 0x7f}) + "x", errPDFText},
		"a page that ends early":    {frame("whole") + frame("cut")[:5], errPDFUnreadable},
		"a length that ends early":  {frame("whole") + "\x01\x00", errPDFUnreadable},
		"text that is not UTF-8":    {frame("\xff\xfe"), errPDFUnreadable},
		"no pages":                  {"", errPDFUnreadable},
	} {
		if text, err := pdfPagesText(strings.NewReader(test.out)); err != test.want || text != "" {
			t.Errorf("%s: got %d bytes, %v; want %v", name, len(text), err, test.want)
		}
	}
}

// The reader gives up its system calls before it reads the file: the kernel reports the filter
// while the reader still waits for its first byte.
func TestPDFReaderConfinesItselfBeforeItReadsTheFile(t *testing.T) {
	reader := exec.Command(pdfReader(), strconv.Itoa(pdfPages), strconv.Itoa(pdfTextBytes), strconv.Itoa(pdfMemoryBytes), strconv.Itoa(pdfSeconds))
	in, err := reader.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	reader.Stdout = &out
	if err := reader.Start(); err != nil {
		t.Fatalf("%v. Tests need the reader that stogas/scripts/go.sh builds, named by STOGAS_PDFTEXT", err)
	}
	defer func() { _ = reader.Process.Kill() }()
	status := ""
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		raw, err := os.ReadFile("/proc/" + strconv.Itoa(reader.Process.Pid) + "/status")
		if err != nil {
			t.Fatal(err)
		}
		if status = string(raw); strings.Contains(status, "Seccomp:\t2") {
			break
		}
	}
	// Mode 2 is a filter. Without new privileges, no program that the reader could start gets
	// more rights than it has, and it can start none.
	if !strings.Contains(status, "Seccomp:\t2") || !strings.Contains(status, "NoNewPrivs:\t1") {
		t.Fatalf("the waiting reader is not confined:\n%s", status)
	}
	limits, err := os.ReadFile("/proc/" + strconv.Itoa(reader.Process.Pid) + "/limits")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Max address space " + strconv.Itoa(pdfMemoryBytes) + " " + strconv.Itoa(pdfMemoryBytes),
		"Max cpu time " + strconv.Itoa(pdfSeconds) + " " + strconv.Itoa(pdfSeconds+1),
		"Max core file size 0 0",
	} {
		if !strings.Contains(strings.Join(strings.Fields(string(limits)), " "), want) {
			t.Fatalf("the waiting reader lacks the limit %q:\n%s", want, limits)
		}
	}
	if _, err := in.Write(testPDF(false, true, "Read under the filter")); err != nil {
		t.Fatal(err)
	}
	in.Close()
	if err := reader.Wait(); err != nil {
		t.Fatal(err)
	}
	if text, err := pdfPagesText(&out); err != nil || text != "## Page 1\n\nRead under the filter" {
		t.Fatalf("got %q, %v", text, err)
	}
}

// Extracted text holds no NUL, as a text file that becomes text holds none.
func TestPDFTextLeavesOutNUL(t *testing.T) {
	frame := func(text string) string {
		return string(binary.LittleEndian.AppendUint32(nil, uint32(len(text)))) + text
	}
	if text, err := pdfPagesText(strings.NewReader(frame("To\x00tal") + frame("\x00"))); err != nil || text != "## Page 1\n\nTotal\n\n## Page 2\n\n[This page has no text]" {
		t.Fatalf("got %q, %v", text, err)
	}
}

// Whatever the reader writes, the gateway returns pages within the bounds or a refusal.
func FuzzPDFReaderOutput(f *testing.F) {
	f.Add([]byte("\x05\x00\x00\x00hello\x00\x00\x00\x00"))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{2, 0, 0, 0, 0xff, 0xfe})
	f.Fuzz(func(t *testing.T, out []byte) {
		text, err := pdfPagesText(bytes.NewReader(out))
		switch {
		case err != nil && text != "":
			t.Fatalf("a refusal came with text: %v", err)
		case err == nil && (!utf8.ValidString(text) || !strings.HasPrefix(text, "## Page 1\n\n") || len(text) > 2*len(out)+64*pdfPages):
			t.Fatalf("pages outside the bounds: %.80q", text)
		}
	})
}
