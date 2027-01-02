// Package inputfiles inspects declared attachments without fetching remote
// resources. Only opted-in files are expanded: text files, the XML of Office
// files, and the pages of PDFs, which a separate program reads. Content
// sniffing reads no more than a payload's first 512 bytes, and an inline image
// gives its size and inline audio its length from their headers.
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
	// Images measures each opaque attachment that is an image, in squares of ImageSquare pixels, with 0 for
	// one whose size the request does not show: a URL, a file ID, or a format that is not read here.
	Images []int
	// AudioSeconds is the longest that the inline audio plays whose bytes state it.
	AudioSeconds int
	// Unmeasured counts the other opaque attachments, whose length the request does not show: documents,
	// videos, and audio that states no length.
	Unmeasured int
	// Extracted counts the files that became prompt text, and ExtractionTime is what reading
	// them took.
	Extracted      int
	ExtractionTime time.Duration
}

// Measured reports whether the request shows how long each attachment is.
func (s Stats) Measured() bool { return s.Unmeasured == 0 && !slices.Contains(s.Images, 0) }

// PartError refuses the attachment at Path, such as messages[0].content[1].
type PartError struct {
	Path   string
	Reason string
}

func (e *PartError) Error() string { return "'" + e.Path + "' " + e.Reason }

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
	// AsText says that such a file reaches the provider as text, as it does Claude, so that one in
	// an encoding that is not certain cannot go on.
	AsText bool
	// Check refuses an attachment at a path by its media type (ResolveMediaType). Nil checks nothing,
	// and leaves the content unsniffed.
	Check func(path string, mediaType MediaType) error
	// Reserve admits the worst-case JSON expansion before decoding text or allocating its
	// replacement containers.
	Reserve func(int) error
	// ReadPDF calls read, which waits for the separate program that reads a PDF, once there is room
	// for one more, with the context that ends the program when the request ends. It may end that
	// context earlier to make room for other files, and then calls read again. It returns why it did
	// not do so, which Process returns as an ErrPDFBusy. Nil calls read once and at once.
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
	if err := VisitParts(fields, responses, func(part Part) (json.RawMessage, error) {
		return p.block(part, responses)
	}); err != nil {
		return Stats{}, err
	}
	return p.stats, nil
}

// Describe returns a copy of a validated request whose inline files are replaced by their declared
// media type and the size and SHA-512 of their decoded bytes: its attachments, and on Responses the
// archive of each inline skill of a hosted shell. URLs, provider file IDs and other values are borrowed.
func Describe(fields map[string]json.RawMessage, responses bool) (map[string]json.RawMessage, error) {
	described := maps.Clone(fields)
	err := VisitParts(described, responses, func(part Part) (json.RawMessage, error) {
		block, parent, key := part.Fields, "", ""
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
			if block[parent], err = rawjson.Encode(holder); err != nil {
				return nil, err
			}
		}
		return rawjson.Encode(block)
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
	if !rawjson.Holds(fields["input"], "as_written") {
		return nil
	}
	return VisitParts(fields, true, func(part Part) (json.RawMessage, error) {
		if stringField(part.Fields, "type") != "as_written" {
			return nil, nil
		}
		return part.Fields["as_written"], nil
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
	if !rawjson.Holds(raw, "inline") {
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
			if skill["source"], err = rawjson.Encode(source); err != nil {
				return err
			}
			if skills[j], err = rawjson.Encode(skill); err != nil {
				return err
			}
			toolChanged = true
		}
		if !toolChanged {
			continue
		}
		if environment["skills"], err = rawjson.Encode(skills); err != nil {
			return err
		}
		if tool["environment"], err = rawjson.Encode(environment); err != nil {
			return err
		}
		if tools[i], err = rawjson.Encode(tool); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		encoded, err := rawjson.Encode(tools)
		if err != nil {
			return err
		}
		fields["tools"] = encoded
	}
	return nil
}

// Part is a part of a message or of a tool's result that can be an attachment, or the mask of an image generation
// tool, which only the image model reads.
type Part struct {
	// Path names it in errors, as messages[0].content[1], input[2].output[0] or tools[1].input_image_mask.
	Path   string
	Fields map[string]json.RawMessage
	// ToolResult says that a tool returned it, Instructions that it stands in a system or a developer message, Video
	// that it is a frame or the audio of a video that the model read, and Fetched that Claude fetched it, so that only
	// Claude gets it.
	ToolResult, Instructions, Video, Fetched bool
}

// videoSampleRate is the rate of the raw samples that OpenAI returns from a video, which it takes back as they were
// (https://developers.openai.com/api/docs/guides/tools-video-understanding, capture openai/video-read).
const videoSampleRate = 24_000

// VisitParts shows visit each part of a request that can be an attachment, and puts what it returns, if anything, in
// the part's place. Only the containers of a replaced part are encoded again.
func VisitParts(fields map[string]json.RawMessage, responses bool, visit func(Part) (json.RawMessage, error)) error {
	replace := func(name string, edit edit) error {
		replacement, err := edit(fields[name], name)
		if replacement != nil {
			fields[name] = replacement
		}
		return err
	}
	v := visitor(visit)
	if !responses {
		return replace("messages", each(object(v.message)))
	}
	if rawjson.Holds(fields["tools"], "input_image_mask") {
		if err := replace("tools", each(object(v.tool))); err != nil {
			return err
		}
	}
	return replace("input", each(object(v.item)))
}

type visitor func(Part) (json.RawMessage, error)

func (v visitor) message(message map[string]json.RawMessage, path string) (json.RawMessage, error) {
	role := stringField(message, "role")
	return editMembers(message, path, member{"content", each(v.part(Part{ToolResult: role == "tool", Instructions: role == "system" || role == "developer"}, ""))})
}

// item reads an item of a Responses input. An MCP server's call to Claude holds images as a tool's result does. The
// frames and the audio of a video that the model read are parts whose types their places say, and a read that failed
// has a text in their place. What Claude fetched is a file in a form of its own.
func (v visitor) item(item map[string]json.RawMessage, path string) (json.RawMessage, error) {
	switch stringField(item, "type") {
	case "", "message":
		return v.message(item, path)
	case "function_call_output", "custom_tool_call_output", "mcp_call":
		return editMembers(item, path, member{"output", each(v.part(Part{ToolResult: true}, ""))})
	case "computer_call_output":
		return editMembers(item, path, member{"output", v.part(Part{}, "")})
	case "video_read_call_output":
		return editMembers(item, path, member{"output", object(func(output map[string]json.RawMessage, path string) (json.RawMessage, error) {
			return editMembers(output, path, member{"frames", each(v.part(Part{Video: true}, "input_image"))}, member{"audio", v.part(Part{Video: true}, "input_audio")})
		})})
	case "web_fetch_call":
		return editMembers(item, path, member{"web_fetch_document", object(v.fetched)})
	}
	return nil, nil
}

// fetched shows visit a document that Claude fetched in an earlier turn as the file that it is, and writes the file or
// the text that visit returns in the document's own form. Only the client says what Claude fetched, so every source that
// Anthropic takes counts, also a URL and a file ID, which no fetch returns. A page is text, which is no attachment.
func (v visitor) fetched(document map[string]json.RawMessage, path string) (json.RawMessage, error) {
	source, err := rawjson.Object(document["source"])
	if err != nil {
		return nil, nil
	}
	file := map[string]json.RawMessage{"type": json.RawMessage(`"input_file"`)}
	for member, name := range map[string]string{"data": "file_data", "media_type": "file_type", "url": "file_url", "file_id": "file_id"} {
		if value := source[member]; value != nil {
			file[name] = value
		}
	}
	if kind := stringField(source, "type"); kind == "text" || len(file) == 1 {
		return nil, nil
	}
	replacement, err := v(Part{Path: path, Fields: file, Fetched: true})
	if replacement == nil || err != nil {
		return nil, err
	}
	if file, err = rawjson.Object(replacement); err != nil {
		return nil, err
	}
	switch text := file["text"]; {
	case text != nil:
		source = map[string]json.RawMessage{"type": json.RawMessage(`"text"`), "media_type": json.RawMessage(`"text/plain"`), "data": text}
	case bytes.HasPrefix(file["file_data"], []byte(`"data:`)):
		mediaType, payload, err := ParseInline(stringField(file, "file_data"), "")
		if err != nil {
			return nil, err
		}
		for member, value := range map[string]string{"media_type": mediaType, "data": payload} {
			if source[member], err = sonic.Marshal(value); err != nil {
				return nil, err
			}
		}
	default:
		source["data"] = file["file_data"]
	}
	if document["source"], err = rawjson.Encode(source); err != nil {
		return nil, err
	}
	return rawjson.Encode(document)
}

func (v visitor) tool(tool map[string]json.RawMessage, path string) (json.RawMessage, error) {
	if stringField(tool, "type") != "image_generation" {
		return nil, nil
	}
	return editMembers(tool, path, member{"input_image_mask", v.part(Part{}, "input_image")})
}

// part shows visit a part, whose type is kind where it has none of its own.
func (v visitor) part(part Part, kind string) edit {
	return object(func(fields map[string]json.RawMessage, path string) (json.RawMessage, error) {
		if part.Path, part.Fields = path, fields; kind == "" {
			return v(part)
		}
		fields["type"] = json.RawMessage(`"` + kind + `"`)
		replacement, err := v(part)
		if replacement == nil || err != nil {
			return nil, err
		}
		if fields, err = rawjson.Object(replacement); err != nil {
			return nil, err
		}
		delete(fields, "type")
		return rawjson.Encode(fields)
	})
}

// edit returns what replaces the JSON value at a path, or nothing.
type edit func(raw json.RawMessage, path string) (json.RawMessage, error)

// object edits an object, and no other value.
func object(edit func(object map[string]json.RawMessage, path string) (json.RawMessage, error)) edit {
	return func(raw json.RawMessage, path string) (json.RawMessage, error) {
		object, err := rawjson.Object(raw)
		if err != nil {
			return nil, nil
		}
		return edit(object, path)
	}
}

// each edits the elements of an array.
func each(edit edit) edit {
	return func(raw json.RawMessage, path string) (json.RawMessage, error) {
		if rawjson.Kind(raw) != '[' {
			return nil, nil
		}
		values, err := rawjson.Array(raw)
		if err != nil {
			return nil, err
		}
		changed := false
		for index, value := range values {
			replacement, err := edit(value, fmt.Sprintf("%s[%d]", path, index))
			if err != nil {
				return nil, err
			}
			if replacement != nil {
				values[index], changed = replacement, true
			}
		}
		if !changed {
			return nil, nil
		}
		return rawjson.Encode(values)
	}
}

type member struct {
	name string
	edit edit
}

// editMembers edits members of an object.
func editMembers(object map[string]json.RawMessage, path string, members ...member) (json.RawMessage, error) {
	changed := false
	for _, member := range members {
		replacement, err := member.edit(object[member.name], path+"."+member.name)
		if err != nil {
			return nil, err
		}
		if replacement != nil {
			object[member.name], changed = replacement, true
		}
	}
	if !changed {
		return nil, nil
	}
	return rawjson.Encode(object)
}

type processor struct {
	Options
	stats     Stats
	expansion int
}

func (p *processor) block(part Part, responses bool) (json.RawMessage, error) {
	path, block := part.Path, part.Fields
	refuse := func(reason string) error { return &PartError{Path: path, Reason: reason} }
	kind := stringField(block, "type")
	// file holds a document part's members, and picture those of an image part.
	var file, picture map[string]json.RawMessage
	var data, sourceURL, id, audioType string
	document, image, audio := false, false, false
	// needed names the members that can hold the attachment.
	needed := ""
	length := audioLength{}
	switch {
	case !responses && kind == "file":
		file, _ = rawjson.Object(block["file"])
		document = true
	case responses && kind == "input_file":
		file, document = block, true
	case !responses && kind == "image_url":
		picture, _ = rawjson.Object(block["image_url"])
		sourceURL, image, needed = stringField(picture, "url"), true, "image_url.url"
	case responses && (kind == "input_image" || kind == "computer_screenshot"):
		picture = block
		sourceURL, id, image = stringField(block, "image_url"), stringField(block, "file_id"), true
		needed = "exactly one of 'image_url' and 'file_id'"
	case !responses && kind == "input_audio":
		source, _ := rawjson.Object(block["input_audio"])
		data, audio, needed = stringField(source, "data"), true, "input_audio.data"
		audioType = AudioMediaType(stringField(source, "format"))
	case responses && kind == "input_video_reference":
		// It names a video that the client holds, or by its ID one that the provider holds.
		if id = stringField(block, "file_id"); id == "" {
			return nil, nil
		}
	case responses && kind == "input_audio":
		sourceURL, id, audio = stringField(block, "audio_url"), stringField(block, "file_id"), true
		needed = "exactly one of 'audio_url' and 'file_id'"
		if block["input_audio"] != nil { // FoldFiles leaves one that holds nothing, or stands beside another source.
			return nil, refuse("requires " + needed)
		}
		// A format describes raw samples, which no header precedes.
		if format, err := rawjson.Object(block["format"]); err == nil {
			_ = sonic.Unmarshal(format["sample_rate"], &length.rawRate)
		} else if part.Video {
			length.rawRate = videoSampleRate
		}
	default:
		return nil, nil
	}
	if document {
		data, sourceURL, id = stringField(file, "file_data"), stringField(file, "file_url"), stringField(file, "file_id")
		needed = "exactly one of 'file_data', 'file_url' and 'file_id'"
	}
	sources := 0
	for _, value := range []string{data, sourceURL, id} {
		if value != "" {
			sources++
		}
	}
	if sources != 1 {
		return nil, refuse("requires " + needed)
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
		p.opaque(path, image, 0)
		return nil, nil
	}
	if sourceURL != "" {
		// A provider reads a URL of another kind, such as gs://, with the rights of the account that the
		// request runs on. A customer names such a file by its ID.
		if !isWebURL(sourceURL) {
			return nil, refuse("must be an HTTP or HTTPS URL, or a base64 data URL")
		}
		p.stats.URLs++
		p.opaque(path, image, 0)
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
	// second decoded file. No image or media decoder runs here: an image gives its size and audio
	// its length from their headers alone.
	sink := io.Discard
	if audio {
		sink = &length
	}
	count, err := io.Copy(sink, base64.NewDecoder(base64.StdEncoding.Strict(), strings.NewReader(payload)))
	if err != nil {
		return nil, refuse("is not valid base64")
	}
	p.stats.InlineBytes += int(count)
	if seconds, ok := length.seconds(); audio && ok {
		p.stats.AudioSeconds += seconds
		if p.stats.Opaque == "" {
			p.stats.Opaque = path
		}
		return nil, nil
	}
	size := 0
	if image {
		size = imageSquares(payload)
	}
	p.opaque(path, image, size)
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
		if block[parent], err = rawjson.Encode(holder); err != nil {
			return nil, err
		}
	}
	return rawjson.Encode(block)
}

// text reads the inline text file of a block. A kept file stays a file: its text goes to Text,
// and it declares fileType where that is not "". Any other file becomes a text block, except
// one that names no text type and is not text (plainText), which stays an opaque file: text then
// reports false.
func (p *processor) text(path string, block, file map[string]json.RawMessage, responses bool, mediaType, payload, fileType string, kept bool) (json.RawMessage, bool, error) {
	refuse := func(reason string) (json.RawMessage, bool, error) {
		return nil, false, &PartError{Path: path, Reason: reason}
	}
	const encodings = "must be text in UTF-8, or in UTF-16 with a byte order mark"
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
		return refuse("is not valid base64")
	}
	if kept {
		p.stats.InlineBytes += len(decoded)
		text, readable := string(decoded), utf8Text(decoded)
		if markedUTF16(decoded) {
			// Claude takes a text file in UTF-8 alone, and the gateway counts no other text.
			if err := p.reserve(4 * len(decoded)); err != nil {
				return nil, false, err
			}
			if text, readable = plainText(decoded); readable {
				payload, fileType = base64.StdEncoding.EncodeToString([]byte(text)), cmp.Or(fileType, mediaType, "text/plain")
			}
		}
		switch {
		case readable && p.Text != nil:
			p.Text(text)
		case !readable && p.AsText && !utf8.Valid(decoded):
			return refuse(encodings)
		case !readable:
			// The provider decides whether and how it reads the file.
			p.opaque(path, false, 0)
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
		return refuse(encodings)
	default:
		return nil, false, nil
	}
	p.stats.InlineBytes += len(decoded)
	replacement, err := textBlock(block, file, responses, mediaType, text)
	p.extracted(started)
	return replacement, true, err
}

// utf8Text reports whether the bytes of a file are UTF-8 text. NUL is valid UTF-8, but it marks binary data.
func utf8Text(file []byte) bool { return utf8.Valid(file) && bytes.IndexByte(file, 0) < 0 }

// markedUTF16 reports whether a file starts with a byte order mark of UTF-16.
func markedUTF16(file []byte) bool {
	return bytes.HasPrefix(file, []byte("\xff\xfe")) || bytes.HasPrefix(file, []byte("\xfe\xff"))
}

// plainText returns the text of a file in UTF-8, or in UTF-16 where a byte order mark says so, as Windows
// PowerShell and Excel write it. The mark is no part of the text. It reports false for any other bytes.
func plainText(file []byte) (string, bool) {
	switch {
	case markedUTF16(file):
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
		return refuse("is not valid base64")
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
			asked = time.Now()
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
	replacement, err := textBlock(block, file, responses, mediaType, text)
	p.extracted(started)
	return replacement, err
}

// textBlock builds the text block that replaces a file part: the file's text below a first line
// that keeps what the part said of the file, its name and its media type. mediaType is "" for a
// type that says nothing of the format. The detail of a file goes, because it says how closely a model
// looks at a page, and text has none.
func textBlock(block, file map[string]json.RawMessage, responses bool, mediaType, text string) (json.RawMessage, error) {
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
	return rawjson.Encode(replacement)
}

// opaque counts an attachment that the gateway does not read, with the size of an image (imageSquares).
func (p *processor) opaque(path string, image bool, size int) {
	p.stats.Opaque = cmp.Or(p.stats.Opaque, path)
	if image {
		p.stats.Images = append(p.stats.Images, size)
	} else {
		p.stats.Unmeasured++
	}
}

var errDataURL = errors.New("requires a data URL with a media type and base64, such as data:application/pdf;base64,JVBERi0xLjQK")

// ParseInline borrows the base64 payload and normalizes its declared media
// type. It does not decode content or infer a format from a filename.
func ParseInline(data, declared string) (string, string, error) {
	mediaType := ""
	if declared != "" {
		var err error
		mediaType, _, err = mime.ParseMediaType(declared)
		if err != nil {
			return "", "", errors.New("requires a media type in 'file_type', such as application/pdf")
		}
	}
	if !strings.HasPrefix(data, "data:") {
		return mediaType, data, nil
	}
	header, payload, ok := strings.Cut(data[5:], ",")
	if !ok || !strings.HasSuffix(header, ";base64") {
		return "", "", errDataURL
	}
	parsed, _, err := mime.ParseMediaType(strings.TrimSuffix(header, ";base64"))
	if err != nil {
		return "", "", errDataURL
	}
	if mediaType != "" && mediaType != parsed {
		return "", "", fmt.Errorf("has the 'file_type' %s, but its data URL declares %s", mediaType, parsed)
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
