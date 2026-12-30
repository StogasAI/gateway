package inputfiles

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/inputfiles/filetype"
)

// families extracts every file of the families.
func families(extracted ...filetype.Family) func(filetype.Type) bool {
	return func(file filetype.Type) bool { return slices.Contains(extracted, file.Family) }
}

func TestInlineExtractionRejectsMalformedOrUninspectableText(t *testing.T) {
	for _, tc := range []struct{ name, data, extra string }{
		{"invalid base64", "?", ""},
		{"noncanonical base64", "Zh==", ""},
		{"invalid UTF-8", "/w==", ""},
		{"NUL", "YQBi", ""},
		{"ambiguous source", "aGk=", `,"file_id":"file-private"`},
		{"type mismatch", "aGk=", `,"file_type":"application/pdf"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := map[string]json.RawMessage{"input": json.RawMessage(`[{"role":"user","content":[{"type":"input_file","file_data":"data:text/plain;base64,` + tc.data + `"` + tc.extra + `}]}]`)}
			before := string(fields["input"])
			if _, err := Process(fields, true, Options{Extract: families(filetype.Text)}); err == nil {
				t.Fatal("invalid text attachment accepted")
			}
			if string(fields["input"]) != before {
				t.Fatal("failed transformation mutated the request")
			}
		})
	}
}

func TestExtractionReservesMemoryBeforeReplacement(t *testing.T) {
	fields := map[string]json.RawMessage{"messages": json.RawMessage(`[{"role":"user","content":[{"type":"file","file":{"file_data":"data:text/plain;base64,aGk="}}]}]`)}
	before := string(fields["messages"])
	capacity := errors.New("capacity")
	_, err := Process(fields, false, Options{Extract: families(filetype.Text), Reserve: func(bytes int) error {
		if bytes < 2 {
			t.Fatal("decoded expansion was not admitted")
		}
		return capacity
	}})
	if !errors.Is(err, capacity) || string(fields["messages"]) != before {
		t.Fatal("capacity failure allocated a replacement or lost its error")
	}
}

func TestExtractionPreservesOrderAndLeavesDocumentsOpaque(t *testing.T) {
	fields := map[string]json.RawMessage{"input": json.RawMessage(`[{"role":"user","content":[{"type":"input_text","text":"before"},{"type":"input_file","file_data":"data:text/plain;base64,aGk=","filename":"note.txt"},{"type":"input_file","file_data":"data:application/pdf;base64,JVBERg=="},{"type":"input_text","text":"after"}]}]`)}
	stats, err := Process(fields, true, Options{Extract: families(filetype.Text)})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Count != 2 || stats.InlineBytes != 6 || stats.Opaque != "input[0].content[2]" || stats.Extracted != 1 {
		t.Fatalf("wrong quantities: %+v", stats)
	}
	// Decode the public field names, independently of the processor's maps.
	var result []map[string]json.RawMessage
	if err := json.Unmarshal(fields["input"], &result); err != nil {
		t.Fatal(err)
	}
	var blocks []struct {
		Type     string `json:"type"`
		Text     string `json:"text"`
		FileData string `json:"file_data"`
	}
	if err := json.Unmarshal(result[0]["content"], &blocks); err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 4 || blocks[0].Text != "before" || blocks[1].Text != "note.txt (text/plain)\nhi" || blocks[2].Type != "input_file" || blocks[2].FileData != "data:application/pdf;base64,JVBERg==" || blocks[3].Text != "after" {
		t.Fatal("attachment conversion changed order or binary content")
	}
	if !strings.Contains(string(result[0]["role"]), "user") {
		t.Fatal("attachment changed message role")
	}
}

func TestDescribeReplacesOnlyInlineAttachments(t *testing.T) {
	const digest = `"sha512":"9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043"`
	for _, tc := range []struct {
		name, field, body, want string
		responses               bool
	}{
		{
			name:  "chat",
			field: "messages",
			body:  `[{"role":"user","content":[{"type":"text","text":"aGVsbG8="},{"type":"image_url","image_url":{"url":"data:image/PNG;base64,aGVsbG8=","detail":"low"}},{"type":"image_url","image_url":{"url":"https://example.com/a.png"}},{"type":"input_audio","input_audio":{"data":"aGVsbG8=","format":"wav"}},{"type":"file","file":{"file_data":"aGVsbG8=","filename":"a.pdf"}},{"type":"file","file":{"file_id":"file-1"}}]}]`,
			want:  `[{"role":"user","content":[{"type":"text","text":"aGVsbG8="},{"type":"image_url","image_url":{"url":{"media_type":"image/png","size":5,` + digest + `},"detail":"low"}},{"type":"image_url","image_url":{"url":"https://example.com/a.png"}},{"type":"input_audio","input_audio":{"data":{"size":5,` + digest + `},"format":"wav"}},{"type":"file","file":{"file_data":{"size":5,` + digest + `},"filename":"a.pdf"}},{"type":"file","file":{"file_id":"file-1"}}]}]`,
		},
		{
			name:      "responses",
			field:     "input",
			responses: true,
			body:      `[{"role":"user","content":[{"type":"input_text","text":"hi"},{"type":"input_image","image_url":"data:image/jpeg;base64,aGVsbG8=","detail":"auto"},{"type":"input_file","file_data":"data:application/pdf;base64,aGVsbG8=","filename":"a.pdf"},{"type":"input_file","file_url":"https://example.com/a.pdf"}]},{"type":"function_call_output","call_id":"c","output":"data:image/png;base64,aGVsbG8="}]`,
			want:      `[{"role":"user","content":[{"type":"input_text","text":"hi"},{"type":"input_image","image_url":{"media_type":"image/jpeg","size":5,` + digest + `},"detail":"auto"},{"type":"input_file","file_data":{"media_type":"application/pdf","size":5,` + digest + `},"filename":"a.pdf"},{"type":"input_file","file_url":"https://example.com/a.pdf"}]},{"type":"function_call_output","call_id":"c","output":"data:image/png;base64,aGVsbG8="}]`,
		},
		{
			// A computer_call_output holds its screenshot as one object.
			name:      "computer screenshots",
			field:     "input",
			responses: true,
			body:      `[{"type":"computer_call_output","call_id":"a","output":{"type":"computer_screenshot","image_url":"data:image/png;base64,aGVsbG8=","detail":"original"}},{"type":"computer_call_output","call_id":"b","output":{"type":"computer_screenshot","image_url":"https://example.com/a.png"}},{"type":"computer_call_output","call_id":"c","output":{"type":"computer_screenshot","file_id":"file-1"}}]`,
			want:      `[{"type":"computer_call_output","call_id":"a","output":{"type":"computer_screenshot","image_url":{"media_type":"image/png","size":5,` + digest + `},"detail":"original"}},{"type":"computer_call_output","call_id":"b","output":{"type":"computer_screenshot","image_url":"https://example.com/a.png"}},{"type":"computer_call_output","call_id":"c","output":{"type":"computer_screenshot","file_id":"file-1"}}]`,
		},
		{
			// A video that the model read holds frames and audio, or a text that says why it has none.
			name:      "video reads",
			field:     "input",
			responses: true,
			body:      `[{"role":"user","content":[{"type":"input_video_reference","execution":"server","file_id":"file-1"}]},{"type":"video_read_call_output","call_id":"a","output":{"frames":[{"timestamp_seconds":1,"image_url":"data:image/jpeg;base64,aGVsbG8="},{"timestamp_seconds":1.5,"image_url":"data:image/png;base64,aGVsbG8="}],"audio":{"start_seconds":1,"audio_url":"data:audio/wav;base64,aGVsbG8="},"prompt_cache_breakpoint":{"mode":"explicit"}}},{"type":"video_read_call_output","call_id":"b","output":"data:image/png;base64,aGVsbG8="}]`,
			want:      `[{"role":"user","content":[{"type":"input_video_reference","execution":"server","file_id":"file-1"}]},{"type":"video_read_call_output","call_id":"a","output":{"frames":[{"timestamp_seconds":1,"image_url":{"media_type":"image/jpeg","size":5,` + digest + `}},{"timestamp_seconds":1.5,"image_url":{"media_type":"image/png","size":5,` + digest + `}}],"audio":{"start_seconds":1,"audio_url":{"media_type":"audio/wav","size":5,` + digest + `}},"prompt_cache_breakpoint":{"mode":"explicit"}}},{"type":"video_read_call_output","call_id":"b","output":"data:image/png;base64,aGVsbG8="}]`,
		},
		{
			// A PDF that Claude fetched in an earlier turn, and a page, which is text.
			name:      "fetched documents",
			field:     "input",
			responses: true,
			body:      `[{"type":"web_fetch_call","id":"a","web_fetch_document":{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"aGVsbG8="}}},{"type":"web_fetch_call","id":"b","web_fetch_document":{"type":"document","source":{"type":"text","media_type":"text/plain","data":"aGVsbG8="}}},{"type":"web_fetch_call","id":"c","web_fetch_error_code":"url_not_allowed"},{"role":"user","content":"web_fetch_document"}]`,
			want:      `[{"type":"web_fetch_call","id":"a","web_fetch_document":{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":{"media_type":"application/pdf","size":5,` + digest + `}}}},{"type":"web_fetch_call","id":"b","web_fetch_document":{"type":"document","source":{"type":"text","media_type":"text/plain","data":"aGVsbG8="}}},{"type":"web_fetch_call","id":"c","web_fetch_error_code":"url_not_allowed"},{"role":"user","content":"web_fetch_document"}]`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := map[string]json.RawMessage{tc.field: json.RawMessage(tc.body), "model": json.RawMessage(`"m"`)}
			described, err := Describe(fields, tc.responses)
			if err != nil {
				t.Fatal(err)
			}
			var got, want any
			if err := json.Unmarshal(described[tc.field], &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("described %s", described[tc.field])
			}
			if string(fields[tc.field]) != tc.body || string(described["model"]) != `"m"` {
				t.Fatal("description changed the request or dropped a field")
			}
		})
	}
}

func TestExtractionKeepsTheFilesMetadataAndOnlyTextTypes(t *testing.T) {
	for _, tc := range []struct{ name, block, want string }{
		{"name and type", `{"type":"file","file":{"filename":"orders.csv","file_data":"data:text/csv;base64,aWQKMQ=="}}`, `{"type":"text","text":"orders.csv (text/csv)\nid\n1"}`},
		{"type alone", `{"type":"file","file":{"file_data":"data:application/yaml;base64,YTogMQ=="}}`, `{"type":"text","text":"(application/yaml)\na: 1"}`},
		{"cache marker", `{"type":"file","file":{"file_data":"data:application/toml;base64,YSA9IDE="},"cache_control":{"type":"ephemeral"}}`, `{"cache_control":{"type":"ephemeral"},"type":"text","text":"(application/toml)\na = 1"}`},
		{"blank name", `{"type":"file","file":{"filename":" ","file_data":"data:application/yaml;base64,YTogMQ=="}}`, `{"type":"text","text":"(application/yaml)\na: 1"}`},
		{"RTF stays a file", `{"type":"file","file":{"file_data":"data:application/rtf;base64,e1xydGYxfQ=="}}`, `{"type":"file","file":{"file_data":"data:application/rtf;base64,e1xydGYxfQ=="}}`},
		{"Protocol Buffers stay a file", `{"type":"file","file":{"file_data":"data:application/x-protobuf;base64,CAE="}}`, `{"type":"file","file":{"file_data":"data:application/x-protobuf;base64,CAE="}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := map[string]json.RawMessage{"messages": json.RawMessage(`[{"role":"user","content":[` + tc.block + `]}]`)}
			if _, err := Process(fields, false, Options{Extract: families(filetype.Text)}); err != nil {
				t.Fatal(err)
			}
			var got, want any
			_ = json.Unmarshal(fields["messages"], &got)
			_ = json.Unmarshal([]byte(`[{"role":"user","content":[`+tc.want+`]}]`), &want)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %s", fields["messages"])
			}
		})
	}
}

// Windows PowerShell writes UTF-16 and Excel either encoding, each with a byte order mark, which is no part of the
// text. Without one, UTF-16 is not certain, so it is no text.
func TestTextFilesAreReadInTheEncodingOfTheirMark(t *testing.T) {
	for name, tc := range map[string]struct {
		file, want string
	}{
		"UTF-8":                         {"id\n1", "id\n1"},
		"UTF-8 with a mark":             {"\xef\xbb\xbfid\n1", "id\n1"},
		"little-endian UTF-16":          {"\xff\xfeh\x00i\x00\x3d\xd8\x00\xde", "hi😀"},
		"big-endian UTF-16":             {"\xfe\xff\x00h\x00i\xd8\x3d\xde\x00", "hi😀"},
		"half a character":              {"\xff\xfea\x00\x3d\xd8b\x00", "a\ufffdb"},
		"a mark alone":                  {"\xff\xfe", ""},
		"UTF-16 without a mark":         {"h\x00i\x00", "-"},
		"UTF-16 with a NUL":             {"\xff\xfeh\x00\x00\x00", "-"},
		"UTF-32":                        {"\xff\xfe\x00\x00h\x00\x00\x00", "-"},
		"UTF-8 with a mark and a NUL":   {"\xef\xbb\xbfa\x00", "-"},
		"another encoding":              {"caf\xe9", "-"},
		"another encoding after a mark": {"\xef\xbb\xbfcaf\xe9", "-"},
	} {
		request := func(file string) map[string]json.RawMessage {
			return map[string]json.RawMessage{"input": json.RawMessage(`[{"role":"user","content":[{"type":"input_file","file_data":"` + file + `","filename":"a"}]}]`)}
		}
		var got []struct {
			Content []struct{ Type, Text string } `json:"content"`
		}
		fields := request("data:text/csv;base64," + encoded(tc.file))
		stats, err := Process(fields, true, Options{Extract: families(filetype.Text)})
		_ = json.Unmarshal(fields["input"], &got)
		if tc.want == "-" {
			if err == nil || err.Error() != "input[0].content[0] is not text in UTF-8, or in UTF-16 with a byte order mark, which text extraction requires" {
				t.Errorf("%s: got %v, %v", name, got, err)
			}
			// A file that names no type may be any data, and stays a file.
			fields = request(encoded(tc.file))
			if stats, err = Process(fields, true, Options{Extract: families(filetype.Text)}); err != nil || stats.Extracted != 0 || stats.Opaque == "" {
				t.Errorf("%s without a type: %+v, %v", name, stats, err)
			}
			// The provider judges by itself what it reads as a file.
			fields = request("data:text/csv;base64," + encoded(tc.file))
			before := string(fields["input"])
			kept := Options{File: func(string) (string, bool) { return "", true }}
			if stats, err = Process(fields, true, kept); err != nil || stats.Opaque == "" || string(fields["input"]) != before {
				t.Errorf("%s kept: %+v, %v", name, stats, err)
			}
			// It gets no text but in UTF-8, in which a NUL is a character like any other.
			kept.AsText = true
			if _, err = Process(fields, true, kept); (err == nil) != utf8.ValidString(tc.file) || err != nil && err.Error() != "input[0].content[0] is not text in UTF-8, or in UTF-16 with a byte order mark, which the selected model requires" {
				t.Errorf("%s as text: %v", name, err)
			}
			continue
		}
		if err != nil || got[0].Content[0].Text != "a (text/csv)\n"+tc.want || stats.InlineBytes != len(tc.file) {
			t.Errorf("%s: got %q, %+v, %v", name, got, stats, err)
		}
		// A file that stays one is in UTF-8 afterwards, which every provider reads, and one in UTF-8 is as it was.
		for source, declared := range map[string]string{"data:text/csv;base64,": "text/csv", "data:application/octet-stream;base64,": "application/octet-stream", "": "text/plain"} {
			sent, text := source+encoded(tc.file), tc.file
			if strings.HasPrefix(tc.file, "\xff") || strings.HasPrefix(tc.file, "\xfe") {
				sent, text = "data:"+declared+";base64,"+encoded(tc.want), tc.want
			}
			var texts []string
			fields = request(source + encoded(tc.file))
			stats, err = Process(fields, true, Options{File: func(string) (string, bool) { return "", true }, Text: func(text string) { texts = append(texts, text) }})
			if err != nil || stats.Opaque != "" || !slices.Equal(texts, []string{text}) || !strings.Contains(string(fields["input"]), `"file_data":"`+sent+`"`) {
				t.Errorf("%s kept as %q: %q, %+v, %v in %s", name, source, texts, stats, err, fields["input"])
			}
		}
	}
}

func TestKeptTextFilesStayFilesAndGiveTheirText(t *testing.T) {
	fields := map[string]json.RawMessage{"input": json.RawMessage(`[{"role":"user","content":[` +
		`{"type":"input_file","file_data":"data:text/plain;base64,aGk=","filename":"a.txt"},` +
		`{"type":"input_file","file_data":"data:text/plain;base64,aGk=","filename":"b.txt"},` +
		`{"type":"input_file","file_data":"aGk=","filename":"c.zig","prompt_cache_breakpoint":{"mode":"explicit"}}]}]`)}
	var asked, texts []string
	stats, err := Process(fields, true, Options{Extract: families(filetype.Text), File: func(path string) (string, bool) {
		asked = append(asked, path)
		if path == "input[0].content[2]" {
			return "text/plain", true
		}
		return "", path == "input[0].content[0]"
	}, Text: func(text string) { texts = append(texts, text) }})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(asked, []string{"input[0].content[0]", "input[0].content[1]", "input[0].content[2]"}) || !reflect.DeepEqual(texts, []string{"hi", "hi"}) ||
		stats.Opaque != "" || stats.InlineBytes != 6 || stats.Extracted != 1 {
		t.Fatalf("asked %v, texts %v, stats %+v", asked, texts, stats)
	}
	var got, want any
	_ = json.Unmarshal(fields["input"], &got)
	_ = json.Unmarshal([]byte(`[{"role":"user","content":[`+
		`{"type":"input_file","file_data":"data:text/plain;base64,aGk=","filename":"a.txt"},`+
		`{"type":"input_text","text":"b.txt (text/plain)\nhi"},`+
		`{"type":"input_file","file_data":"data:text/plain;base64,aGk=","filename":"c.zig","prompt_cache_breakpoint":{"mode":"explicit"}}]}]`), &want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %s", fields["input"])
	}
}

func encoded(data string) string { return base64.StdEncoding.EncodeToString([]byte(data)) }

const (
	pngBytes  = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
	jpegBytes = "\xff\xd8\xff\xe0\x00\x10JFIF"
	pdfBytes  = "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"
	zipBytes  = "PK\x03\x04\x14\x00\x00\x00"
	wavBytes  = "RIFF\x24\x00\x00\x00WAVEfmt "
	oleBytes  = "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1\x00\x00"
	heicBytes = "\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic"
	mp4Bytes  = "\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp42"
	mkvBytes  = "\x1a\x45\xdf\xa3\x01\x00\x00\x00"
)

func TestMediaTypesFollowTheContent(t *testing.T) {
	for _, tc := range []struct {
		name, kind, declared, payload string
		want                          MediaType
		err                           string
	}{
		{"declared image", "image_url", "image/png", encoded(pngBytes), MediaType{"image", "image/png"}, ""},
		{"image of another type", "image_url", "image/jpeg", encoded(pngBytes), MediaType{"image", "image/png"}, ""},
		{"another name of JPEG", "input_image", "image/jpg", encoded(jpegBytes), MediaType{"image", "image/jpeg"}, ""},
		{"any image", "computer_screenshot", "image/*", encoded(jpegBytes), MediaType{"image", "image/jpeg"}, ""},
		{"image of an unknown type", "image_url", "application/octet-stream", encoded(jpegBytes), MediaType{"image", "image/jpeg"}, ""},
		{"image part with a document that is an image", "image_url", "application/pdf", encoded(pngBytes), MediaType{"image", "image/png"}, ""},
		{"file with another name of JPEG", "file", "image/jpg", encoded(jpegBytes), MediaType{"image", "image/jpg"}, ""},
		{"file of another image type", "file", "image/png", encoded(jpegBytes), MediaType{}, "declares image/png, but its content is image/jpeg"},
		{"bitmap", "image_url", "image/x-ms-bmp", encoded("BM\x00\x01\x02"), MediaType{"image", "image/x-ms-bmp"}, ""},
		{"image that is text", "input_image", "image/png", encoded("hello"), MediaType{}, "declares image/png, but its content is text/plain"},
		{"SVG", "image_url", "image/svg+xml", encoded(`<?xml version="1.0"?><svg/>`), MediaType{"image", "image/svg+xml"}, ""},
		{"image part with a document", "image_url", "application/pdf", encoded(pdfBytes), MediaType{}, "is an image part, but its type is application/pdf"},
		{"text that is a PDF", "file", "text/plain", encoded(pdfBytes), MediaType{}, "declares text/plain, but its content is application/pdf"},
		{"text that is binary", "file", "text/csv", encoded(oleBytes), MediaType{}, "declares text/csv, but its content is application/octet-stream"},
		{"text", "input_file", "text/csv", encoded("a,b\n1,2"), MediaType{"text", "text/csv"}, ""},
		{"Word document", "file", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", encoded(zipBytes), MediaType{"application", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"}, ""},
		{"PDF that is an archive", "file", "application/pdf", encoded(zipBytes), MediaType{}, "declares application/pdf, but its content is application/zip"},
		{"Word 97 document", "file", "application/msword", encoded(oleBytes), MediaType{"application", "application/msword"}, ""},
		{"Word 97 document that is other data", "file", "application/msword", encoded("\x00\x01binary"), MediaType{}, "declares application/msword, but its content is application/octet-stream"},
		{"image that is other data", "image_url", "image/png", encoded(oleBytes), MediaType{}, "declares image/png, but its content is application/octet-stream"},
		{"HEIC", "image_url", "image/heic", encoded(heicBytes), MediaType{"image", "image/heic"}, ""},
		{"HEIC that is other data", "image_url", "image/heic", encoded("\x00\x00\x00\x14ftypisom\x00\x00\x00\x00isom"), MediaType{}, "declares image/heic, but its content is application/octet-stream"},
		{"MKV", "file", "video/x-matroska", encoded(mkvBytes), MediaType{"video", "video/x-matroska"}, ""},
		{"MOV that plays as MP4 too", "file", "video/quicktime", encoded(mp4Bytes), MediaType{"video", "video/quicktime"}, ""},
		{"MP4 that is an MKV", "file", "video/mp4", encoded(mkvBytes), MediaType{}, "declares video/mp4, but its content is video/webm"},
		{"M4A", "file", "audio/mp4", encoded("\x00\x00\x00\x14ftypM4A \x00\x00\x00\x00M4A "), MediaType{"audio", "audio/mp4"}, ""},
		{"MP3 without a tag", "file", "audio/mpeg", encoded("\xff\xfb\x90\x64\x00\x00"), MediaType{"audio", "audio/mpeg"}, ""},
		{"RTF", "file", "application/rtf", encoded(`{\rtf1\ansi hello}`), MediaType{"application", "application/rtf"}, ""},
		{"binary format without a signature", "file", "application/x-protobuf", encoded("\x08\x96\x01\x12\x00"), MediaType{"application", "application/x-protobuf"}, ""},
		{"undeclared", "file", "", encoded(pdfBytes), MediaType{"application", "application/pdf"}, ""},
		{"undeclared binary", "file", "application/octet-stream", encoded(oleBytes), MediaType{}, ""},
		{"WAV", "input_audio", "audio/wav", encoded(wavBytes), MediaType{"audio", "audio/wav"}, ""},
		{"raw samples that start as an icon does", "input_audio", "audio/pcm", encoded("\x00\x00\x01\x00\xff\xff\x00\x00"), MediaType{"audio", "audio/pcm"}, ""},
		{"raw samples as an image", "input_image", "audio/pcm", encoded("\x00\x00\x01\x00\xff\xff\x00\x00"), MediaType{}, "is an image part, but its type is audio/pcm"},
		{"a video that the provider holds", "input_video_reference", "", "", MediaType{Class: "video"}, ""},
		{"image URL", "image_url", "", "", MediaType{Class: "image"}, ""},
		{"document URL", "input_file", "", "", MediaType{}, ""},
		{"invalid base64", "file", "text/plain", "a", MediaType{}, "has invalid base64"},
		{"case", "image_url", "IMAGE/PNG", encoded(pngBytes), MediaType{"image", "image/png"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveMediaType(tc.kind, tc.declared, "", tc.payload)
			message := ""
			if err != nil {
				message = err.Error()
			}
			if message != tc.err || got != tc.want {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
}

// A policy's lists check a file that declares no type by its name, as a provider reads it, so no text before
// a PDF lets it pass a list of text types.
func TestMediaTypesFollowANameWhereNoTypeIsDeclared(t *testing.T) {
	const word = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	for _, tc := range []struct {
		name, declared, filename, content string
		want                              MediaType
		err                               string
	}{
		{"a PDF behind a text", "", "a.pdf", "Notes\n%PDF-1.7\n", MediaType{}, "has a filename for application/pdf, but its content is text/plain"},
		{"the same as binary data", "application/octet-stream", "a.PDF", "Notes\n%PDF-1.7\n", MediaType{}, "has a filename for application/pdf, but its content is text/plain"},
		{"a PDF", "", "a.pdf", pdfBytes, MediaType{"application", "application/pdf"}, ""},
		{"a PDF called an image", "", "a.png", pdfBytes, MediaType{}, "has a filename for image/png, but its content is application/pdf"},
		{"a Word document", "", "a.docx", zipBytes, MediaType{"application", word}, ""},
		{"a video", "application/octet-stream", "a.mov", mp4Bytes, MediaType{"video", "video/quicktime"}, ""},
		{"JSON", "", "a.json", `{"a":1}`, MediaType{"application", "application/json"}, ""},
		{"a name that tells nothing", "", "a.zig", "const a = 1;", MediaType{"text", "text/plain"}, ""},
		{"no name", "", "", pdfBytes, MediaType{"application", "application/pdf"}, ""},
		{"a declared type outranks the name", "text/csv", "a.pdf", "a,b\n1,2", MediaType{"text", "text/csv"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveMediaType("file", tc.declared, tc.filename, encoded(tc.content))
			message := ""
			if err != nil {
				message = err.Error()
			}
			if message != tc.err || got != tc.want {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
}

// A file that states no type has the one of its name, and only then.
func TestFilesTakeTheTypeOfTheirNameWhereTheyStateNone(t *testing.T) {
	for _, tc := range []struct{ declared, filename, want string }{
		{"", "talk.MP4", "video/mp4"},
		{"", "folder.v2/report.final.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
		{"application/octet-stream", "a.csv", "text/csv"},
		{"Application/Octet-Stream", "a.png", "image/png"},
		{"text/csv", "a.pdf", "text/csv"},
		{"", "https://example.com/a.mp3", "audio/mpeg"},
		// Nothing tells the type of these.
		{"", "", ""},
		{"", "pdf", ""},
		{"", "https://example.com", ""},
		{"application/octet-stream", "a.bin", "application/octet-stream"},
	} {
		if got := FileMediaType(tc.declared, "", tc.filename); got != tc.want {
			t.Errorf("%q called %q is %q, want %q", tc.declared, tc.filename, got, tc.want)
		}
	}
}

// An inline attachment counts as what its type says that a provider reads: an image in a file as an image, and an image
// part that declares a video or a PDF as a file of unknown length.
func TestAttachmentsCountAsWhatTheirTypeSays(t *testing.T) {
	const at = "messages[0].content[0]"
	image, other := Stats{Count: 1, Images: []int{0}, Opaque: at}, Stats{Count: 1, Unmeasured: 1, Opaque: at}
	for _, tc := range []struct {
		name, part string
		want       Stats
	}{
		{"an image", `{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}`, image},
		{"an image of no type", `{"type":"image_url","image_url":{"url":"data:application/octet-stream;base64,AAAA"}}`, image},
		{"a video in an image part", `{"type":"image_url","image_url":{"url":"data:video/mp4;base64,AAAA"}}`, other},
		{"a PDF in an image part", `{"type":"image_url","image_url":{"url":"data:application/pdf;base64,AAAA"}}`, other},
		{"an image in a file", `{"type":"file","file":{"file_data":"data:image/png;base64,AAAA"}}`, image},
		{"an image that only its name tells", `{"type":"file","file":{"filename":"a.PNG","file_data":"AAAA"}}`, image},
		{"a binary file whose name tells an image", `{"type":"file","file":{"filename":"a.webp","file_data":"data:application/octet-stream;base64,AAAA"}}`, image},
		{"audio that only its name tells", `{"type":"file","file":{"filename":"a.ogg","file_data":"AAAA"}}`, other},
		{"a video in a file", `{"type":"file","file":{"file_data":"data:video/mp4;base64,AAAA"}}`, other},
		{"a video that only its name tells", `{"type":"file","file":{"filename":"a.mp4","file_data":"AAAA"}}`, other},
		{"a file whose type outranks its name", `{"type":"file","file":{"filename":"a.png","file_data":"data:application/pdf;base64,AAAA"}}`, other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stats, err := Process(map[string]json.RawMessage{"messages": json.RawMessage(`[{"role":"user","content":[` + tc.part + `]}]`)}, false, Options{})
			if stats.InlineBytes = 0; err != nil || !reflect.DeepEqual(stats, tc.want) {
				t.Fatalf("stats are %+v, %v, want %+v", stats, err, tc.want)
			}
		})
	}
}

// Anthropic refuses an inline image that declares another type than its bytes show, and OpenAI one whose type
// is in capitals or has a parameter, so every image goes out under the type of its bytes.
func TestAnImageGoesOutUnderTheTypeThatItsBytesShow(t *testing.T) {
	jpeg, gif := encoded(jpegBytes), encoded("GIF89a\x01\x00\x01\x00")
	webp := encoded("RIFF\x24\x00\x00\x00WEBPVP8 ")
	for _, tc := range []struct{ name, sent, want string }{
		{"another name", "data:image/jpg;base64," + jpeg, "data:image/jpeg;base64," + jpeg},
		{"another type", "data:image/png;base64," + jpeg, "data:image/jpeg;base64," + jpeg},
		{"any image", "data:image/*;base64," + webp, "data:image/webp;base64," + webp},
		{"binary data", "data:application/octet-stream;base64," + gif, "data:image/gif;base64," + gif},
		{"capitals", "data:IMAGE/JPEG;base64," + jpeg, "data:image/jpeg;base64," + jpeg},
		{"a parameter", "data:image/jpeg;charset=utf-8;base64," + jpeg, "data:image/jpeg;base64," + jpeg},
		{"the same type", "data:image/png;base64," + encoded(pngBytes), ""},
		{"a type that Claude does not read", "data:image/heic;base64," + encoded(heicBytes), ""},
		{"a text", "data:image/svg+xml;base64," + encoded("<svg/>"), ""},
		{"an unknown image", "data:image/png;base64," + encoded(oleBytes), ""},
		{"a URL", "https://example.com/a.jpg", ""},
	} {
		for _, holder := range []struct {
			name, field string
			responses   bool
			request     string
		}{
			{"Chat Completions", "messages", false, `[{"role":"system","content":"hi"},{"role":"user","content":[{"type":"text","text":"Look."},{"type":"image_url","image_url":{"url":"IMAGE","detail":"high"},"cache_control":{"type":"ephemeral"}}]}]`},
			{"a tool message", "messages", false, `[{"role":"tool","tool_call_id":"call_1","content":[{"type":"image_url","image_url":{"url":"IMAGE"}}]}]`},
			{"Responses", "input", true, `[{"role":"user","content":[{"type":"input_image","image_url":"IMAGE","detail":"low"},{"type":"input_text","text":"Look."}]}]`},
			{"a function's output", "input", true, `[{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_image","image_url":"IMAGE"}]}]`},
			{"a screenshot", "input", true, `[{"type":"computer_call_output","call_id":"call_1","output":{"type":"computer_screenshot","image_url":"IMAGE"}}]`},
			{"a video's frame", "input", true, `[{"type":"video_read_call_output","call_id":"call_1","output":{"frames":[{"timestamp_seconds":1,"image_url":"IMAGE"}]}}]`},
			{"a mask", "tools", true, `[{"type":"image_generation","input_image_mask":{"image_url":"IMAGE"}}]`},
		} {
			t.Run(tc.name+"/"+holder.name, func(t *testing.T) {
				sent := strings.Replace(holder.request, "IMAGE", tc.sent, 1)
				fields, reserved := map[string]json.RawMessage{holder.field: json.RawMessage(sent)}, 0
				stats, err := Process(fields, holder.responses, Options{Reserve: func(size int) error {
					reserved = size
					return nil
				}})
				if err != nil || stats.Count != 1 || len(stats.Images) != 1 {
					t.Fatalf("stats are %+v, %v", stats, err)
				}
				if tc.want == "" {
					if string(fields[holder.field]) != sent || reserved != 0 {
						t.Fatalf("got %s after reserving %d", fields[holder.field], reserved)
					}
					return
				}
				var got, want any
				if err := errors.Join(json.Unmarshal(fields[holder.field], &got), json.Unmarshal([]byte(strings.Replace(holder.request, "IMAGE", tc.want, 1)), &want)); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(got, want) || reserved < len(tc.want)-len("data:;base64,") {
					t.Fatalf("got %s after reserving %d", fields[holder.field], reserved)
				}
			})
		}
	}
	refused := errors.New("no room")
	fields := map[string]json.RawMessage{"input": json.RawMessage(`[{"role":"user","content":[{"type":"input_image","image_url":"data:image/jpg;base64,` + jpeg + `"}]}]`)}
	if _, err := Process(fields, true, Options{Reserve: func(int) error { return refused }}); !errors.Is(err, refused) {
		t.Fatalf("got %v", err)
	}
}

func TestSniffReadsOnlyTheStartOfAPayload(t *testing.T) {
	// Binary bytes after the first 512 leave the type to the first 512.
	payload := encoded(strings.Repeat("a", 600) + oleBytes)
	if got := Sniff(payload); got != "text/plain" {
		t.Fatalf("sniffed %q", got)
	}
	if got := Sniff(encoded(strings.Repeat("a", 500) + oleBytes)); got != "application/octet-stream" {
		t.Fatalf("sniffed %q", got)
	}
}

func TestChecksNameTheAttachmentAndSeeEveryPart(t *testing.T) {
	body := `[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"` + encoded(wavBytes) + `","format":"wav"}},{"type":"image_url","image_url":{"url":"https://example.com/a.png"}},{"type":"file","file":{"file_id":"file-1"}},{"type":"file","file":{"file_data":"data:text/plain;base64,` + encoded(pdfBytes) + `"}}]}]`
	var seen []string
	_, err := Process(map[string]json.RawMessage{"messages": json.RawMessage(body)}, false, Options{Check: func(path string, mediaType MediaType) error {
		seen = append(seen, path+" "+mediaType.String())
		return nil
	}})
	if err == nil || err.Error() != "messages[0].content[3] declares text/plain, but its content is application/pdf" {
		t.Fatalf("got %v", err)
	}
	if !reflect.DeepEqual(seen, []string{"messages[0].content[0] audio/wav", "messages[0].content[1] image/* of unknown type", "messages[0].content[2] unknown type"}) {
		t.Fatalf("checked %v", seen)
	}
	refused := errors.New("refused")
	if _, err := Process(map[string]json.RawMessage{"messages": json.RawMessage(body)}, false, Options{Check: func(string, MediaType) error { return refused }}); !errors.Is(err, refused) {
		t.Fatalf("got %v", err)
	}
}

// A screenshot is an image like any other: its checks name it by the item's output, and it counts
// as an opaque attachment, whose tokens the gateway cannot count.
func TestComputerScreenshotsAreImages(t *testing.T) {
	body := `[{"role":"user","content":"hi"},{"type":"computer_call","call_id":"c","actions":[{"type":"screenshot"}]},{"type":"computer_call_output","call_id":"c","output":{"type":"computer_screenshot","image_url":"data:image/png;base64,` + encoded(pngBytes) + `"}},{"type":"computer_call_output","call_id":"d","output":{"type":"computer_screenshot","file_id":"file-1"}}]`
	var seen []string
	fields := map[string]json.RawMessage{"input": json.RawMessage(body)}
	stats, err := Process(fields, true, Options{Check: func(path string, mediaType MediaType) error {
		seen = append(seen, path+" "+mediaType.String())
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(seen, []string{"input[2].output image/png", "input[3].output image/* of unknown type"}) {
		t.Fatalf("checked %v", seen)
	}
	if stats.Count != 2 || stats.IDs != 1 || stats.InlineBytes != len(pngBytes) || stats.Opaque != "input[2].output" || string(fields["input"]) != body {
		t.Fatalf("stats %+v, body %s", stats, fields["input"])
	}
	for name, output := range map[string]string{
		"two sources":    `{"type":"computer_screenshot","image_url":"https://example.com/a.png","file_id":"file-1"}`,
		"text as a PNG":  `{"type":"computer_screenshot","image_url":"data:image/png;base64,aGVsbG8="}`,
		"invalid base64": `{"type":"computer_screenshot","image_url":"data:image/png;base64,@@@@"}`,
	} {
		t.Run(name, func(t *testing.T) {
			body := `[{"type":"computer_call_output","call_id":"c","output":` + output + `}]`
			_, err := Process(map[string]json.RawMessage{"input": json.RawMessage(body)}, true, Options{Check: func(string, MediaType) error { return nil }})
			var part *PartError
			if !errors.As(err, &part) || part.Path != "input[0].output" {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// What the model sees and hears of a video are images and audio like any other, and a video that the provider holds is
// a file of one account. The name of one that the client holds is no file.
func TestAVideoIsItsFramesAndItsAudio(t *testing.T) {
	jpeg, wav := encoded(jpegBytes), encoded("RIFF\x34\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x40\x1f\x00\x00\x80\x3e\x00\x00\x02\x00\x10\x00data"+strings.Repeat("\x00", 32000))
	body := `[{"role":"user","content":[{"type":"input_video_reference","execution":"client","video_id":"checkout"},{"type":"input_video_reference","execution":"server","file_id":"file-1"}]},` +
		`{"type":"video_read_call","call_id":"a","execution":"client","video_id":"checkout","start_seconds":1,"end_seconds":3,"modalities":["frames","audio"],"frames":{"fps":1}},` +
		`{"type":"video_read_call_output","call_id":"a","output":{"frames":[{"timestamp_seconds":1,"image_url":"data:image/jpeg;base64,` + jpeg + `"},{"timestamp_seconds":2,"image_url":"data:image/jpeg;base64,` + jpeg + `"}],` +
		`"audio":{"start_seconds":1,"audio_url":"data:audio/wav;base64,` + wav + `"}}},` +
		`{"type":"video_read_call_output","call_id":"b","output":"The range is past the end of the video."}]`
	var seen []string
	fields := map[string]json.RawMessage{"input": json.RawMessage(body)}
	stats, err := Process(fields, true, Options{Check: func(path string, mediaType MediaType) error {
		seen = append(seen, path+" "+mediaType.String())
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(seen, []string{"input[0].content[1] video/* of unknown type", "input[2].output.frames[0] image/jpeg", "input[2].output.frames[1] image/jpeg", "input[2].output.audio audio/wav"}) {
		t.Fatalf("checked %v", seen)
	}
	if stats.Count != 4 || stats.IDs != 1 || stats.FileID != "input[0].content[1]" || stats.Unmeasured != 1 || len(stats.Images) != 2 || stats.AudioSeconds != 3 || string(fields["input"]) != body {
		t.Fatalf("stats %+v", stats)
	}
	// OpenAI returns raw samples of a video that state no rate, 24,000 a second. Each counts as one byte at least
	// (audioLength), and anywhere else such samples have no length.
	samples := make([]byte, 2*videoSampleRate)
	source := `"data:audio/pcm;base64,` + base64.StdEncoding.EncodeToString(samples) + `"`
	for item, want := range map[string]Stats{
		`{"type":"video_read_call_output","call_id":"a","output":{"frames":[],"audio":{"start_seconds":0,"audio_url":` + source + `}}}`: {
			Count: 1, InlineBytes: len(samples), Opaque: "input[0].output.audio", AudioSeconds: 2},
		`{"role":"user","content":[{"type":"input_audio","audio_url":` + source + `}]}`: {Count: 1, InlineBytes: len(samples), Opaque: "input[0].content[0]", Unmeasured: 1},
	} {
		if stats, err := Process(map[string]json.RawMessage{"input": json.RawMessage("[" + item + "]")}, true, Options{}); err != nil || !reflect.DeepEqual(stats, want) {
			t.Errorf("%.60s: %+v, %v", item, stats, err)
		}
	}
	for path, output := range map[string]string{
		"input[0].output.frames[1]": `{"frames":[{"timestamp_seconds":1,"image_url":"data:image/jpeg;base64,` + jpeg + `"},{"timestamp_seconds":2,"image_url":"data:image/jpeg;base64,aGVsbG8="}]}`,
		"input[0].output.audio":     `{"audio":{"start_seconds":1,"audio_url":"data:audio/wav;base64,` + jpeg + `"}}`,
	} {
		_, err := Process(map[string]json.RawMessage{"input": json.RawMessage(`[{"type":"video_read_call_output","call_id":"c","output":` + output + `}]`)}, true, Options{Check: func(string, MediaType) error { return nil }})
		if part, ok := errors.AsType[*PartError](err); !ok || part.Path != path {
			t.Errorf("another type at %s got %v", path, err)
		}
	}
}

// The same limits, checks and extraction hold for a file of any role: a model reads the one that an
// assistant's or a system message holds as it reads a user's.
func TestProcessReadsFilesOfEveryRole(t *testing.T) {
	const chatFile, responsesFile = `{"type":"file","file":{"file_data":"data:text/plain;base64,aGk="}}`, `{"type":"input_file","file_data":"data:text/plain;base64,aGk="}`
	for _, role := range []string{"user", "assistant", "system", "developer"} {
		for field, file := range map[string]string{"messages": chatFile, "input": responsesFile} {
			var checked []string
			fields := map[string]json.RawMessage{field: json.RawMessage(`[{"role":"` + role + `","content":[` + file + `]}]`)}
			stats, err := Process(fields, field == "input", Options{Extract: families(filetype.Text), Check: func(path string, _ MediaType) error {
				checked = append(checked, path)
				return nil
			}})
			if err != nil || stats.Count != 1 || stats.Extracted != 1 || !slices.Equal(checked, []string{field + "[0].content[0]"}) || strings.Contains(string(fields[field]), "base64") {
				t.Errorf("a file of %s in %s: stats %+v, checked %v, error %v, body %s", role, field, stats, checked, err, fields[field])
			}
		}
	}
}

// An image generation tool's mask is an image like any other: its checks name it by the tool, and
// an export describes it, as it describes the archive of a hosted shell's inline skill. A mask of
// another kind of tool, which the request's checks refuse, is no attachment.
func TestToolFilesAreFiles(t *testing.T) {
	const digest = `"sha512":"9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043"`
	tools := `[{"type":"image_generation","input_image_mask":{"image_url":"data:image/png;base64,` + encoded(pngBytes) + `"}},` +
		`{"type":"image_generation","input_image_mask":{"file_id":"file-1"}},{"type":"code_interpreter","input_image_mask":{"file_id":"file-2"}}]`
	var seen []string
	fields := map[string]json.RawMessage{"input": json.RawMessage(`"hi"`), "tools": json.RawMessage(tools)}
	stats, err := Process(fields, true, Options{Check: func(path string, mediaType MediaType) error {
		seen = append(seen, path+" "+mediaType.String())
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(seen, []string{"tools[0].input_image_mask image/png", "tools[1].input_image_mask image/* of unknown type"}) {
		t.Fatalf("checked %v", seen)
	}
	if stats.Count != 2 || stats.IDs != 1 || stats.InlineBytes != len(pngBytes) || stats.Opaque != "tools[0].input_image_mask" || string(fields["tools"]) != tools {
		t.Fatalf("stats %+v, tools %s", stats, fields["tools"])
	}
	_, err = Process(map[string]json.RawMessage{"tools": json.RawMessage(`[{"type":"image_generation","input_image_mask":{"image_url":"data:image/png;base64,aGVsbG8="}}]`)}, true,
		Options{Check: func(string, MediaType) error { return nil }})
	var part *PartError
	if !errors.As(err, &part) || part.Path != "tools[0].input_image_mask" {
		t.Fatalf("text as a PNG mask got %v", err)
	}

	tools = `[{"type":"image_generation","input_image_mask":{"image_url":"data:image/png;base64,aGVsbG8="}},` +
		`{"type":"shell","environment":{"type":"container_auto","skills":[{"type":"inline","name":"greet","description":"Greets","source":{"type":"base64","media_type":"application/zip","data":"aGVsbG8="}},` +
		`{"type":"skill_reference","skill_id":"skill_1"}]}}]`
	described, err := Describe(map[string]json.RawMessage{"input": json.RawMessage(`"hi"`), "tools": json.RawMessage(tools)}, true)
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"type":"image_generation","input_image_mask":{"image_url":{"media_type":"image/png","size":5,` + digest + `}}},` +
		`{"type":"shell","environment":{"type":"container_auto","skills":[{"type":"inline","name":"greet","description":"Greets","source":{"type":"base64","media_type":"application/zip","data":{"media_type":"application/zip","size":5,` + digest + `}}},` +
		`{"type":"skill_reference","skill_id":"skill_1"}]}}]`
	var got, expected any
	if err := json.Unmarshal(described["tools"], &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(want), &expected); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("described tools %s", described["tools"])
	}
	// Chat Completions has neither tool.
	if described, err := Describe(map[string]json.RawMessage{"messages": json.RawMessage(`[]`), "tools": json.RawMessage(tools)}, false); err != nil || string(described["tools"]) != tools {
		t.Fatalf("Chat Completions tools described as %s, %v", described["tools"], err)
	}
}
