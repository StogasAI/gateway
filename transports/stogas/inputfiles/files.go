// Package inputfiles inspects declared attachments without fetching remote
// resources. Only opted-in files are expanded: text files, the XML of Office
// files, and the pages of PDFs, which a separate program reads. Content
// sniffing reads no more than a payload's first 512 bytes, and inline audio
// gives its length from its headers.
package inputfiles

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles/filetype"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
	"golang.org/x/text/encoding/unicode"
)

type Stats struct {
	Count       int
	URLs        int
	IDs         int
	InlineBytes int
	// Opaque names the first attachment whose content the gateway does not read, or is "" when
	// there is none: a URL, a file ID, or a file that stays one, unless it is a text file, which
	// Text reads. An Office file or a PDF that stays a file is opaque.
	Opaque string
	// FileID names the first attachment that a provider account holds and the request names by its ID.
	FileID string
	// Images counts the opaque attachments that are images. AudioSeconds is the longest that the
	// inline audio plays whose bytes state it, and Audio counts the other audio.
	// Uncounted names the first opaque attachment that is neither, or is "": a model's author
	// documents the most tokens that one image costs and providers count audio by its length,
	// and no such number exists for a file.
	Images       int
	Audio        int
	AudioSeconds int
	Uncounted    string
	// Extracted counts the files that became prompt text, and ExtractionTime is what reading
	// them took.
	Extracted      int
	ExtractionTime time.Duration
}

// PartError refuses the attachment at Path, such as messages[0].content[1].
type PartError struct {
	Path   string
	Reason string
}

func (e *PartError) Error() string { return e.Path + " " + e.Reason }

// Options say what Process does with a request's attachments.
type Options struct {
	// Extract reports whether an inline file of the type becomes prompt text where it does not
	// stay a file. Nil extracts none.
	Extract func(filetype.Type) bool
	// File reports whether the text file, Office file or PDF at a path, such as
	// messages[0].content[1], stays a file, because the deployment reads it and nothing requires
	// its text, and the media type that a text file must declare for the deployment, or "" for
	// its own. Nil keeps no such file.
	File func(path string) (mediaType string, ok bool)
	// Text receives the text of each text file that stays a file, which the provider reads as
	// prompt text, so that the caller can count it.
	Text func(text string)
	// Check refuses an attachment at a path by its media type (ResolveMediaType). Nil checks nothing,
	// and leaves the content unsniffed.
	Check func(path string, mediaType MediaType) error
	// Reserve admits the worst-case JSON expansion before decoding text or allocating its
	// replacement containers.
	Reserve func(int) error
	// ReadPDF calls read, which waits for the separate program that reads a PDF, once there is room
	// for one more, with the context that ends the program when the request ends. It returns why it
	// did not call read, which Process returns as an ErrPDFBusy. Nil calls it at once.
	ReadPDF func(read func(context.Context)) error
	// PDFTime is the processor time that the PDFs of the request have left, which each reader
	// takes its own from. Nil gives the files of this call PDFTime.
	PDFTime *time.Duration
}

// Process borrows unchanged JSON.
func Process(fields map[string]json.RawMessage, responses bool, options Options) (Stats, error) {
	p := processor{Options: options}
	if p.PDFTime == nil {
		left := PDFTime
		p.PDFTime = &left
	}
	if err := replaceBlocks(fields, responses, func(path string, block map[string]json.RawMessage) (json.RawMessage, error) {
		return p.block(path, block, responses)
	}); err != nil {
		return Stats{}, err
	}
	return p.stats, nil
}

// Describe returns a copy of a validated request whose inline files are replaced by their declared
// media type and the size and SHA-512 of their decoded bytes: its attachments, and on Responses the
// archive of each inline skill of a hosted shell. URLs, provider file IDs and other values are
// borrowed.
func Describe(fields map[string]json.RawMessage, responses bool) (map[string]json.RawMessage, error) {
	described := maps.Clone(fields)
	err := replaceBlocks(described, responses, func(_ string, block map[string]json.RawMessage) (json.RawMessage, error) {
		parent, key := "", ""
		switch kind := stringField(block, "type"); {
		case !responses && kind == "image_url":
			parent, key = "image_url", "url"
		case !responses && kind == "input_audio":
			parent, key = "input_audio", "data"
		case !responses && kind == "file":
			parent, key = "file", "file_data"
		case responses && (kind == "input_image" || kind == "computer_screenshot"):
			key = "image_url"
		case responses && kind == "input_file":
			key = "file_data"
		case responses && kind == "input_audio":
			key = "audio_url"
		default:
			return nil, nil
		}
		holder := block
		if parent != "" {
			var err error
			if holder, err = rawjson.Object(block[parent]); err != nil {
				return nil, err
			}
		}
		data := stringField(holder, key)
		inline := key == "data" || key == "file_data" || strings.HasPrefix(data, "data:")
		if data == "" || !inline {
			return nil, nil
		}
		var err error
		if holder[key], err = DescribeInline(data, stringField(holder, "file_type")); err != nil {
			return nil, err
		}
		if parent != "" {
			if block[parent], err = sonic.Marshal(holder); err != nil {
				return nil, err
			}
		}
		return sonic.Marshal(block)
	})
	if err != nil {
		return nil, err
	}
	if responses {
		if err := describeSkillArchives(described); err != nil {
			return nil, err
		}
	}
	return described, nil
}

// AsWritten returns the parts of a Responses request that core has no type for, which it carries in as_written, to what
// the client wrote.
func AsWritten(fields map[string]json.RawMessage) error {
	if !bytes.Contains(fields["input"], []byte(`"as_written"`)) {
		return nil
	}
	return replaceBlocks(fields, true, func(_ string, block map[string]json.RawMessage) (json.RawMessage, error) {
		if stringField(block, "type") != "as_written" {
			return nil, nil
		}
		return block["as_written"], nil
	})
}

// DescribeInline describes an inline file, a data URL or base64 of the declared type, by its media
// type and the size and SHA-512 of its decoded bytes.
func DescribeInline(data, declared string) (json.RawMessage, error) {
	mediaType, payload, err := ParseInline(data, declared)
	if err != nil {
		return nil, err
	}
	digest := sha512.New()
	size, err := io.Copy(digest, base64.NewDecoder(base64.StdEncoding.Strict(), strings.NewReader(payload)))
	if err != nil {
		return nil, errors.New("inline file has invalid base64")
	}
	return sonic.Marshal(struct {
		MediaType string `json:"media_type,omitempty"`
		Size      int64  `json:"size"`
		SHA512    string `json:"sha512"`
	}{mediaType, size, hex.EncodeToString(digest.Sum(nil))})
}

// describeSkillArchives replaces the archive of each inline skill of a hosted shell with its
// description, and re-encodes the tools when it replaced one.
func describeSkillArchives(fields map[string]json.RawMessage) error {
	raw := fields["tools"]
	if !bytes.Contains(raw, []byte("inline")) {
		return nil
	}
	tools, err := rawjson.Array(raw)
	if err != nil {
		return err
	}
	changed := false
	for i, toolRaw := range tools {
		tool, err := rawjson.Object(toolRaw)
		if err != nil {
			continue
		}
		environment, err := rawjson.Object(tool["environment"])
		if err != nil || stringField(tool, "type") != "shell" {
			continue
		}
		skills, err := rawjson.Array(environment["skills"])
		if err != nil {
			continue
		}
		toolChanged := false
		for j, skillRaw := range skills {
			skill, err := rawjson.Object(skillRaw)
			if err != nil || stringField(skill, "type") != "inline" {
				continue
			}
			source, err := rawjson.Object(skill["source"])
			if err != nil || stringField(source, "data") == "" {
				continue
			}
			if source["data"], err = DescribeInline(stringField(source, "data"), stringField(source, "media_type")); err != nil {
				return err
			}
			if skill["source"], err = sonic.Marshal(source); err != nil {
				return err
			}
			if skills[j], err = sonic.Marshal(skill); err != nil {
				return err
			}
			toolChanged = true
		}
		if !toolChanged {
			continue
		}
		if environment["skills"], err = sonic.Marshal(skills); err != nil {
			return err
		}
		if tool["environment"], err = sonic.Marshal(environment); err != nil {
			return err
		}
		if tools[i], err = sonic.Marshal(tool); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		encoded, err := sonic.Marshal(tools)
		if err != nil {
			return err
		}
		fields["tools"] = encoded
	}
	return nil
}

// ItemParts says where a message or input item holds the parts that can be attachments.
type ItemParts struct {
	// Key names the member that holds them.
	Key string
	// ToolResult says that they are a tool's result, and Instructions that they stand in a system or a
	// developer message.
	ToolResult, Instructions bool
	// Single says that the member holds one part, as the output of a computer_call_output holds its
	// screenshot, rather than an array of parts.
	Single bool
}

// Parts names the member of a message or input item that holds the parts that can be attachments:
// the content of a message of any role, the output of a Responses tool output, where an MCP server's
// call to Claude holds images too, and the screenshot of a computer_call_output. It reports false for
// any other item, whose shape holds no attachment.
func Parts(item map[string]json.RawMessage, responses bool) (ItemParts, bool) {
	if responses {
		switch stringField(item, "type") {
		case "", "message":
		case "function_call_output", "custom_tool_call_output", "mcp_call":
			return ItemParts{Key: "output", ToolResult: true}, true
		case "computer_call_output":
			return ItemParts{Key: "output", Single: true}, true
		default:
			return ItemParts{}, false
		}
	}
	role := stringField(item, "role")
	return ItemParts{Key: "content", ToolResult: role == "tool", Instructions: role == "system" || role == "developer"}, true
}

// Blocks returns the item's parts with the path of each under prefix, such as input[2]: the
// elements of an array, input[2].output[0] and on, or the single part, input[2].output. It returns
// none where the member holds no array, or no object for a single part.
func (p ItemParts) Blocks(item map[string]json.RawMessage, prefix string) ([]json.RawMessage, []string, error) {
	content := bytes.TrimSpace(item[p.Key])
	if p.Single {
		if len(content) == 0 || content[0] != '{' {
			return nil, nil, nil
		}
		return []json.RawMessage{content}, []string{prefix + "." + p.Key}, nil
	}
	if len(content) == 0 || content[0] != '[' {
		return nil, nil, nil
	}
	blocks, err := rawjson.Array(content)
	if err != nil {
		return nil, nil, err
	}
	paths := make([]string, len(blocks))
	for j := range blocks {
		paths[j] = fmt.Sprintf("%s.%s[%d]", prefix, p.Key, j)
	}
	return blocks, paths, nil
}

// replaceBlocks visits the parts of each message and tool result, and on Responses the mask of each
// image generation tool, and re-encodes only the containers whose parts were replaced. It names each
// part by its path, as messages[0].content[1], input[2].output[0] or tools[1].input_image_mask.
func replaceBlocks(fields map[string]json.RawMessage, responses bool, replace func(string, map[string]json.RawMessage) (json.RawMessage, error)) error {
	field := "messages"
	if responses {
		if err := replaceMasks(fields, replace); err != nil {
			return err
		}
		field = "input"
	}
	raw := bytes.TrimSpace(fields[field])
	if len(raw) == 0 || raw[0] != '[' {
		return nil
	}
	items, err := rawjson.Array(raw)
	if err != nil {
		return err
	}
	changed := false
	for i, itemRaw := range items {
		item, err := rawjson.Object(itemRaw)
		if err != nil {
			continue
		}
		parts, ok := Parts(item, responses)
		if !ok {
			continue
		}
		blocks, paths, err := parts.Blocks(item, fmt.Sprintf("%s[%d]", field, i))
		if err != nil {
			return err
		}
		itemChanged := false
		for j, raw := range blocks {
			block, err := rawjson.Object(raw)
			if err != nil {
				continue
			}
			replacement, err := replace(paths[j], block)
			if err != nil {
				return err
			}
			if replacement != nil {
				blocks[j], itemChanged = replacement, true
			}
		}
		if itemChanged {
			if parts.Single {
				item[parts.Key] = blocks[0]
			} else if item[parts.Key], err = sonic.Marshal(blocks); err != nil {
				return err
			}
			if items[i], err = sonic.Marshal(item); err != nil {
				return err
			}
			changed = true
		}
	}
	if changed {
		encoded, err := sonic.Marshal(items)
		if err != nil {
			return err
		}
		fields[field] = encoded
	}
	return nil
}

// replaceMasks visits the mask of each image generation tool as the input_image part that it reads
// as, and re-encodes the tools when a mask was replaced.
func replaceMasks(fields map[string]json.RawMessage, replace func(string, map[string]json.RawMessage) (json.RawMessage, error)) error {
	raw := fields["tools"]
	if !bytes.Contains(raw, []byte("input_image_mask")) {
		return nil
	}
	tools, err := rawjson.Array(raw)
	if err != nil {
		return err
	}
	changed := false
	for i, toolRaw := range tools {
		tool, err := rawjson.Object(toolRaw)
		if err != nil {
			continue
		}
		block, ok := MaskBlock(tool)
		if !ok {
			continue
		}
		replacement, err := replace(fmt.Sprintf("tools[%d].input_image_mask", i), block)
		if err != nil {
			return err
		}
		if replacement == nil {
			continue
		}
		mask, err := rawjson.Object(replacement)
		if err != nil {
			return err
		}
		delete(mask, "type")
		if tool["input_image_mask"], err = sonic.Marshal(mask); err != nil {
			return err
		}
		if tools[i], err = sonic.Marshal(tool); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		encoded, err := sonic.Marshal(tools)
		if err != nil {
			return err
		}
		fields["tools"] = encoded
	}
	return nil
}

// MaskBlock returns the mask of an image generation tool as the input_image part that it reads as,
// an image that a URL, data URLs included, or a provider file ID names, or false for a tool without
// one. Only the image model reads it.
func MaskBlock(tool map[string]json.RawMessage) (map[string]json.RawMessage, bool) {
	if stringField(tool, "type") != "image_generation" {
		return nil, false
	}
	mask, err := rawjson.Object(tool["input_image_mask"])
	if err != nil || mask == nil {
		return nil, false
	}
	block := maps.Clone(mask)
	block["type"] = json.RawMessage(`"input_image"`)
	return block, true
}

type processor struct {
	Options
	stats     Stats
	expansion int
}

func (p *processor) block(path string, block map[string]json.RawMessage, responses bool) (json.RawMessage, error) {
	refuse := func(reason string) error { return &PartError{Path: path, Reason: reason} }
	kind := stringField(block, "type")
	// file holds a document part's members, and picture those of an image part.
	var file, picture map[string]json.RawMessage
	var data, sourceURL, id, audioType string
	document, image, audio := false, false, false
	length := audioLength{}
	switch {
	case !responses && kind == "file":
		var err error
		file, err = rawjson.Object(block["file"])
		if err != nil {
			return nil, refuse("file must be an object")
		}
		document = true
	case responses && kind == "input_file":
		file, document = block, true
	case !responses && kind == "image_url":
		var err error
		picture, err = rawjson.Object(block["image_url"])
		if err != nil {
			return nil, refuse("image_url must be an object")
		}
		sourceURL, id, image = stringField(picture, "url"), stringField(picture, "file_id"), true
	case responses && (kind == "input_image" || kind == "computer_screenshot"):
		picture = block
		sourceURL, id, image = stringField(block, "image_url"), stringField(block, "file_id"), true
	case !responses && kind == "input_audio":
		part, err := rawjson.Object(block["input_audio"])
		if err != nil {
			return nil, refuse("input_audio must be an object")
		}
		data, audio = stringField(part, "data"), true
		audioType = AudioMediaType(stringField(part, "format"))
	case responses && kind == "input_audio":
		sourceURL, id, audio = stringField(block, "audio_url"), stringField(block, "file_id"), true
		// A format describes raw samples, which no header precedes.
		if format, err := rawjson.Object(block["format"]); err == nil {
			_ = sonic.Unmarshal(format["sample_rate"], &length.rawRate)
		}
	default:
		return nil, nil
	}
	if document {
		data, sourceURL, id = stringField(file, "file_data"), stringField(file, "file_url"), stringField(file, "file_id")
	}
	sources := 0
	for _, value := range []string{data, sourceURL, id} {
		if value != "" {
			sources++
		}
	}
	if sources != 1 {
		return nil, refuse("requires exactly one inline payload, URL or provider file ID")
	}
	p.stats.Count++
	if strings.HasPrefix(sourceURL, "data:") {
		data, sourceURL = sourceURL, ""
	}
	mediaType, payload := audioType, ""
	// shown is the type of an inline image that declares another one.
	shown := ""
	if data != "" {
		var err error
		if mediaType, payload, err = ParseInline(data, stringField(file, "file_type")); err != nil {
			return nil, refuse(err.Error())
		}
		if audioType != "" {
			mediaType = audioType
		}
		if image {
			if shown = imageType(payload); shown != "" {
				mediaType = shown
			}
			if strings.HasPrefix(data, "data:"+shown+";base64,") {
				shown = ""
			}
		}
		// Providers read an inline attachment as the type that it states, whatever the part is: a file as
		// an image or audio, and an image part as the video or the PDF that it declares.
		switch class, _, _ := strings.Cut(FileMediaType(mediaType, "", stringField(file, "filename")), "/"); {
		case document:
			image, audio = class == "image", class == "audio"
		case image:
			image = class == "image" || Untyped(mediaType)
		}
	}
	if p.Check != nil {
		resolved, err := ResolveMediaType(kind, mediaType, stringField(file, "filename"), payload)
		if err != nil {
			return nil, refuse(err.Error())
		}
		if err := p.Check(path, resolved); err != nil {
			return nil, err
		}
	}
	if id != "" {
		p.stats.IDs++
		p.stats.FileID = cmp.Or(p.stats.FileID, path)
		p.opaque(path, image, audio)
		return nil, nil
	}
	if sourceURL != "" {
		// A provider reads a URL of another kind, such as gs://, with the rights of the account that the
		// request runs on. A customer names such a file by its ID.
		if scheme, _, _ := strings.Cut(sourceURL, "://"); !strings.EqualFold(scheme, "https") && !strings.EqualFold(scheme, "http") {
			return nil, refuse("requires an HTTP(S) URL or base64 data URL")
		}
		p.stats.URLs++
		p.opaque(path, image, audio)
		return nil, nil
	}
	if document && data != "" {
		fileType := Extractable(mediaType, payload, stringField(file, "filename"))
		declares, kept := "", false
		if fileType.Family != "" && p.File != nil {
			declares, kept = p.File(path)
		}
		extract := fileType.Family != "" && p.Extract != nil && p.Extract(fileType)
		switch {
		case fileType.Family == filetype.Text && (kept || extract):
			replacement, text, err := p.text(path, block, file, responses, mediaType, payload, declares, kept)
			if text || err != nil {
				return replacement, err
			}
		case fileType.Family != filetype.Text && !kept && extract:
			return p.document(path, block, file, responses, mediaType, payload, fileType)
		}
	}
	// A bounded decoder validates and counts binary input without retaining a
	// second decoded file. No image or media decoder runs here: audio gives its length from its
	// headers alone.
	sink := io.Discard
	if audio {
		sink = &length
	}
	count, err := io.Copy(sink, base64.NewDecoder(base64.StdEncoding.Strict(), strings.NewReader(payload)))
	if err != nil {
		return nil, refuse("has invalid base64")
	}
	p.stats.InlineBytes += int(count)
	if seconds, ok := length.seconds(); audio && ok {
		p.stats.AudioSeconds += seconds
		if p.stats.Opaque == "" {
			p.stats.Opaque = path
		}
		return nil, nil
	}
	p.opaque(path, image, audio)
	if shown == "" {
		return nil, nil
	}
	if err := p.reserve(len(data) + len(shown)); err != nil {
		return nil, err
	}
	if responses {
		return withDataURL(block, picture, "", "image_url", shown, payload)
	}
	return withDataURL(block, picture, "image_url", "url", shown, payload)
}

// reserve admits size more bytes of what replaces the attachments.
func (p *processor) reserve(size int) error {
	p.expansion += size
	if p.Reserve == nil {
		return nil
	}
	return p.Reserve(p.expansion)
}

// withDataURL returns the block whose member parent, or the block itself for "", is holder, with a payload under
// key in a data URL of the media type.
func withDataURL(block, holder map[string]json.RawMessage, parent, key, mediaType, payload string) (json.RawMessage, error) {
	var err error
	if holder[key], err = sonic.Marshal("data:" + mediaType + ";base64," + payload); err != nil {
		return nil, err
	}
	if parent != "" {
		if block[parent], err = sonic.Marshal(holder); err != nil {
			return nil, err
		}
	}
	return sonic.Marshal(block)
}

// text reads the inline text file of a block. A kept file stays a file: its text goes to Text,
// and it declares fileType where that is not "". Any other file becomes a text block, except
// one that names no text type and is not text (plainText), which stays an opaque file: text then
// reports false.
func (p *processor) text(path string, block, file map[string]json.RawMessage, responses bool, mediaType, payload, fileType string, kept bool) (json.RawMessage, bool, error) {
	refuse := func(reason string) (json.RawMessage, bool, error) {
		return nil, false, &PartError{Path: path, Reason: reason}
	}
	started := time.Now()
	// The request lease covers the decoded text beside the encoded file, and what replaces the
	// file: a data URL of the same payload, or text, where every UTF-8 byte may require six
	// JSON bytes.
	size := base64.StdEncoding.DecodedLen(len(payload))
	switch {
	case !kept:
		size *= 6
	case fileType != "":
		size += len(payload) + len(fileType) + len("data:;base64,")
	}
	if err := p.reserve(size); err != nil {
		return nil, false, err
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(payload)
	if err != nil {
		return refuse("has invalid base64")
	}
	if kept {
		p.stats.InlineBytes += len(decoded)
		// The provider decides whether and how it reads text in another encoding, which the
		// gateway cannot count.
		if !utf8Text(decoded) {
			p.opaque(path, false, false)
		} else if p.Text != nil {
			p.Text(string(decoded))
		}
		if fileType == "" {
			return nil, true, nil
		}
		delete(file, "file_type")
		parent := "file"
		if responses {
			parent = ""
		}
		replacement, err := withDataURL(block, file, parent, "file_data", fileType, payload)
		return replacement, true, err
	}
	text, valid := plainText(decoded)
	// Only a text type says more of the file than its name.
	if !filetype.IsText(mediaType) {
		mediaType = ""
	}
	switch {
	case valid:
	case mediaType != "":
		return refuse("is not UTF-8 text, or UTF-16 text with a byte order mark, without NUL characters, which text extraction requires")
	default:
		return nil, false, nil
	}
	p.stats.InlineBytes += len(decoded)
	replacement, err := textBlock(path, block, file, responses, mediaType, text)
	p.extracted(started)
	return replacement, true, err
}

// utf8Text reports whether the bytes of a file are UTF-8 text. NUL is valid UTF-8, but it marks binary data.
func utf8Text(file []byte) bool { return utf8.Valid(file) && bytes.IndexByte(file, 0) < 0 }

// plainText returns the text of a file in UTF-8, or in UTF-16 where a byte order mark says so, as Windows
// PowerShell and Excel write it. The mark is no part of the text. It reports false for any other bytes.
func plainText(file []byte) (string, bool) {
	switch {
	case bytes.HasPrefix(file, []byte("\xff\xfe")), bytes.HasPrefix(file, []byte("\xfe\xff")):
		// The mark makes the encoding certain, so what is no character in it becomes U+FFFD, as in a browser.
		file, _ = unicode.UTF16(unicode.LittleEndian, unicode.ExpectBOM).NewDecoder().Bytes(file)
	default:
		file = bytes.TrimPrefix(file, []byte("\xef\xbb\xbf"))
	}
	return string(file), utf8Text(file)
}

// jsonGrowth bounds how many bytes longer a text is as a JSON string: an escape of a control
// character has five more, that of a quote or a backslash one, and that of a line or paragraph
// separator, which some encoders escape, three.
func jsonGrowth(text string) int {
	growth := 0
	for index := range len(text) {
		switch character := text[index]; {
		case character < 0x20:
			growth += 5
		case character == '"' || character == '\\':
			growth++
		case character == 0xe2 && strings.HasPrefix(text[index+1:], "\x80") && index+2 < len(text) && text[index+2]|1 == 0xa9:
			growth += 3
		}
	}
	return growth
}

// extracted records a file that became prompt text.
func (p *processor) extracted(started time.Time) {
	p.stats.Extracted++
	p.stats.ExtractionTime += time.Since(started)
}

// document reads the inline Office file or PDF of a block and returns the text block that
// replaces it.
func (p *processor) document(path string, block, file map[string]json.RawMessage, responses bool, mediaType, payload string, fileType filetype.Type) (json.RawMessage, error) {
	refuse := func(reason string) (json.RawMessage, error) { return nil, &PartError{Path: path, Reason: reason} }
	started := time.Now()
	// The request lease covers the decoded file, and then what the extraction keeps.
	if err := p.reserve(base64.StdEncoding.DecodedLen(len(payload))); err != nil {
		return nil, err
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(payload)
	if err != nil {
		return refuse("has invalid base64")
	}
	var text string
	if fileType.Family == filetype.PDF {
		asked := time.Now()
		read := func(request context.Context) {
			// Waiting for room is not extraction.
			started = started.Add(time.Since(asked))
			if text, err = extractPDF(request, decoded, p.PDFTime); err == nil {
				err = p.reserve(len(text))
			}
		}
		if p.ReadPDF == nil {
			read(context.Background())
		} else if full := p.ReadPDF(read); full != nil {
			return nil, fmt.Errorf("%w: %w", ErrPDFBusy, full)
		}
	} else {
		text, err = extractOffice(decoded, officeMediaTypes[fileType.MediaType], p.reserve)
	}
	var capacity capacityError
	var reason readError
	switch {
	case errors.As(err, &capacity):
		return nil, capacity.error
	case errors.As(err, &reason):
		return refuse(string(reason))
	case err != nil:
		return nil, err
	}
	// The text takes more room as a JSON string.
	if err := p.reserve(jsonGrowth(text)); err != nil {
		return nil, err
	}
	p.stats.InlineBytes += len(decoded)
	// Only a type that names the format says more than the filename.
	if !strings.EqualFold(mediaType, fileType.MediaType) {
		mediaType = ""
	}
	replacement, err := textBlock(path, block, file, responses, mediaType, text)
	p.extracted(started)
	return replacement, err
}

// textBlock builds the text block that replaces a file part: the file's text below a first line
// that keeps what the part said of the file, its name and its media type. mediaType is "" for a
// type that says nothing of the format.
func textBlock(path string, block, file map[string]json.RawMessage, responses bool, mediaType, text string) (json.RawMessage, error) {
	refuse := func(reason string) (json.RawMessage, error) { return nil, &PartError{Path: path, Reason: reason} }
	// Reject extra members rather than silently removing request semantics. Sorted keys name
	// the same member each time.
	for _, key := range slices.Sorted(maps.Keys(file)) {
		if key != "type" && key != "file_data" && key != "filename" && key != "file_type" && key != "cache_control" && key != "prompt_cache_breakpoint" ||
			!responses && (key == "type" || key == "cache_control" || key == "prompt_cache_breakpoint") {
			return refuse("has " + key + ", which text extraction cannot keep")
		}
	}
	for _, key := range slices.Sorted(maps.Keys(block)) {
		if !responses && key != "type" && key != "file" && key != "cache_control" && key != "prompt_cache_breakpoint" {
			return refuse("has " + key + ", which text extraction cannot keep")
		}
	}
	if raw, exists := file["filename"]; exists {
		var name string
		if err := sonic.Unmarshal(raw, &name); err != nil || strings.TrimSpace(name) == "" {
			return refuse("filename must be a non-empty string")
		}
	}
	header := ""
	if mediaType != "" {
		header = "(" + mediaType + ")"
	}
	if name := stringField(file, "filename"); name != "" {
		header = strings.TrimSpace(name + " " + header)
	}
	if header != "" {
		text = header + "\n" + text
	}
	replacement := map[string]json.RawMessage{}
	for _, key := range []string{"cache_control", "prompt_cache_breakpoint"} {
		if raw, ok := block[key]; ok {
			replacement[key] = raw
		}
	}
	replacement["type"] = json.RawMessage(`"text"`)
	if responses {
		replacement["type"] = json.RawMessage(`"input_text"`)
	}
	var err error
	if replacement["text"], err = sonic.Marshal(text); err != nil {
		return nil, err
	}
	return sonic.Marshal(replacement)
}

func (p *processor) opaque(path string, image, audio bool) {
	if p.stats.Opaque == "" {
		p.stats.Opaque = path
	}
	switch {
	case image:
		p.stats.Images++
	case audio:
		p.stats.Audio++
	case p.stats.Uncounted == "":
		p.stats.Uncounted = path
	}
}

// ParseInline borrows the base64 payload and normalizes its declared media
// type. It does not decode content or infer a format from a filename.
func ParseInline(data, declared string) (string, string, error) {
	mediaType := ""
	if declared != "" {
		var err error
		mediaType, _, err = mime.ParseMediaType(declared)
		if err != nil {
			return "", "", errors.New("file_type has an invalid media type")
		}
	}
	if !strings.HasPrefix(data, "data:") {
		return mediaType, data, nil
	}
	header, payload, ok := strings.Cut(data[5:], ",")
	if !ok || !strings.HasSuffix(header, ";base64") {
		return "", "", errors.New("inline data URLs must use base64")
	}
	parsed, _, err := mime.ParseMediaType(strings.TrimSuffix(header, ";base64"))
	if err != nil {
		return "", "", errors.New("inline data URL has an invalid media type")
	}
	if mediaType != "" && mediaType != parsed {
		return "", "", errors.New("file_type conflicts with the inline data URL")
	}
	return parsed, payload, nil
}

// Sonic reads a multi-megabyte base64 string about three times faster than
// encoding/json. Values were already validated when they were borrowed.
func stringField(fields map[string]json.RawMessage, key string) string {
	var value string
	_ = sonic.Unmarshal(fields[key], &value)
	return value
}

// AudioMediaType names the media type of a Chat audio part's format, such as wav.
func AudioMediaType(format string) string {
	switch format = strings.ToLower(format); format {
	case "":
		return ""
	case "mp3":
		return "audio/mpeg"
	}
	return "audio/" + format
}
