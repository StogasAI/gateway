package exporter

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// Input copies the processed request before its pooled storage is released,
// with each inline attachment replaced by its description. The transport has
// already removed policy and encryption credentials.
func (c *Capture) Input(body map[string]json.RawMessage, responses bool) {
	if !c.Active() {
		return
	}
	defer c.measure(time.Now())
	body, err := inputfiles.Describe(body, responses)
	if err == nil && responses {
		webhookclient.OmitToolCredentials(body)
		err = inputfiles.AsWritten(body)
	}
	if err != nil {
		c.end(&c.engine.failed)
		return
	}
	size := 2
	for key, value := range body {
		size += len(key)*6 + len(value) + 4
	}
	if !c.grow(size) {
		return
	}
	c.request = make([]byte, 0, size)
	c.request = append(c.request, '{')
	for key, value := range body {
		if len(c.request) > 1 {
			c.request = append(c.request, ',')
		}
		name, _ := json.Marshal(key)
		c.request = append(c.request, name...)
		c.request = append(c.request, ':')
		c.request = append(c.request, value...)
	}
	c.request = append(c.request, '}')
}

// Response and Event copy public JSON before response buffers are reused, with each generated
// file replaced by its description.
func (c *Capture) Response(body []byte) {
	if !c.Active() {
		return
	}
	defer c.measure(time.Now())
	body, err := describeGeneratedFiles(body)
	if err != nil {
		c.end(&c.engine.failed)
		return
	}
	if !c.grow(len(body)) {
		return
	}
	clear(c.response)
	c.response = make([]byte, len(body))
	copy(c.response, body)
}
func (c *Capture) Event(body []byte) {
	if !c.Active() || c.failed {
		return
	}
	defer c.measure(time.Now())
	body, err := describeGeneratedFiles(body)
	if err != nil {
		c.end(&c.engine.failed)
		return
	}
	capacity := cap(c.events)
	next := capacity
	if len(c.events) == capacity {
		next = max(1, capacity*2)
	}
	if !c.grow(len(body) + (next-capacity)*24) {
		return
	}
	if next != capacity {
		events := make([][]byte, len(c.events), next)
		copy(events, c.events)
		c.events = events
	}
	owned := make([]byte, len(body))
	copy(owned, body)
	c.events = append(c.events, owned)
}

// Error copies the error that a caller gets in place of a response, and ErrorEvent the one that ends a
// stream, which has no event after it.
func (c *Capture) Error(body []byte) {
	if c.Response(body); c.Active() {
		c.failed = true
	}
}
func (c *Capture) ErrorEvent(body []byte) {
	if c.Event(body); c.Active() {
		c.failed = true
	}
}

// Refused drops a reply that a redaction refused, of which the caller gets only the error.
func (c *Capture) Refused() {
	if !c.held() {
		return
	}
	clear(c.response)
	for _, event := range c.events {
		clear(event)
	}
	c.response, c.events = nil, c.events[:0]
}

// Metadata retains the exact signed object independently of response framing.
func (c *Capture) Metadata(body []byte) {
	if !c.grow(len(body)) {
		return
	}
	clear(c.metadata)
	c.metadata = append([]byte(nil), body...)
}

// withheldContent goes with a record whose content could not be redacted, so that a receiver of content knows
// why it has none.
const withheldContent = `,"content_error":"redaction_failed"`

// redact redacts the content as the request's policies and the destinations of the part say. Content that
// its redactions cannot read, because it needs too much of their work or is nested too deeply, stays out of
// the record. Its error is that of pause.
func (c *Capture) redact(pause func() error) error {
	reader := slices.IndexFunc(c.destinations, func(d destination) bool { return d.content })
	if reader < 0 {
		return nil
	}
	policy, request, err := c.redaction.Policy, c.redaction.Kept, error(nil)
	if own := c.destinations[reader].Redaction; own != nil {
		var matcher *redaction.Policy
		if matcher, err = own.Matcher(); err == nil {
			policy, err = redaction.CombinePolicies([]*redaction.Policy{policy, matcher})
		}
		request = true
		// A delivery that waits for its receiver keeps no matcher.
		for i := range c.destinations {
			c.destinations[i].Redaction = nil
		}
	}
	if err == nil && !policy.Enabled() {
		return nil
	}
	captured := slices.Concat([][]byte{c.request, c.response}, c.events)
	defer func() { c.erase(captured) }()
	scratch, before := c.engine.reserve(c.organization), c.contentBytes()
	defer scratch.release()
	reserve := func(bytes int) error {
		if !scratch.grow(bytes) {
			return errMemory
		}
		return nil
	}
	var stopped error
	if err == nil {
		// The changed content is made beside the captured one.
		err = reserve(before)
	}
	if err == nil {
		exchange := redaction.Exchange{
			Request: c.request, Response: c.response, Events: c.events,
			Format: c.redaction.Format, JSONOutput: c.redaction.JSONOutput, Failed: c.failed,
		}
		err = exchange.Redact(policy, request, reserve, func() error { stopped = pause(); return stopped })
		c.request, c.response, c.events = exchange.Request, exchange.Response, exchange.Events
	}
	switch {
	case stopped != nil:
		return stopped
	case errors.Is(err, errMemory):
		c.end(&c.engine.dropped)
	case err != nil:
		c.request, c.response, c.events, c.withheld = nil, nil, nil, true
	default:
		c.grow(c.contentBytes() - before)
	}
	return nil
}

// erase clears each part of the captured content that the record no longer holds. A redaction leaves a part
// as it is or makes another in its place.
func (c *Capture) erase(captured [][]byte) {
	held := make(map[*byte]bool, len(captured))
	for _, part := range slices.Concat([][]byte{c.request, c.response}, c.events) {
		held[unsafe.SliceData(part)] = true
	}
	for _, part := range captured {
		if !held[unsafe.SliceData(part)] {
			clear(part)
		}
	}
}

// describeGeneratedFiles replaces each file that a reply holds inline with its description, as
// Input does for the files of a request: the files of each call in a Responses response
// (describeCallFiles), a stream event's item or its response, and a stream event's partial image, and
// the images and audio of each choice of a Chat Completions response or chunk. It returns body itself
// when it holds none. The gateway encodes body, which spells each type and member name plainly.
func describeGeneratedFiles(body []byte) ([]byte, error) {
	holds := func(part string) bool { return bytes.Contains(body, []byte(part)) }
	if !holds(`"images"`) && !holds(`"audio"`) && !holds("image_generation_call") &&
		!(holds(`"data:`) && (holds("code_interpreter_call") || holds("mcp_call") || holds("video_read_call_output"))) {
		return body, nil
	}
	fields, err := rawjson.Object(body)
	if err != nil {
		return nil, err
	}
	changed := false
	if stringField(fields, "type") == "response.image_generation_call.partial_image" {
		if changed, err = describeImage(fields, "partial_image_b64"); err != nil {
			return nil, err
		}
	}
	// A buffered response holds its output or its choices, and a stream event its item or its
	// response.
	for _, describe := range []func() (bool, error){
		func() (bool, error) { return describeOutput(fields) },
		func() (bool, error) { return editEach(fields, "choices", describeChoice) },
		func() (bool, error) { return editMember(fields, "item", describeCallFiles) },
		func() (bool, error) { return editMember(fields, "response", describeOutput) },
	} {
		described, err := describe()
		if err != nil {
			return nil, err
		}
		changed = changed || described
	}
	if !changed {
		return body, nil
	}
	return sonic.Marshal(fields)
}

func describeOutput(response map[string]json.RawMessage) (bool, error) {
	return editEach(response, "output", describeCallFiles)
}

// describeCallFiles describes the image of an image generation call, which a call that failed or that
// max_tool_calls stopped has none of, the images and files that a run of code wrote, the images that a tool of
// an MCP server returned to Claude, and the frames and the audio of a video that OpenAI read.
func describeCallFiles(item map[string]json.RawMessage) (bool, error) {
	switch stringField(item, "type") {
	case "image_generation_call":
		return describeImage(item, "result")
	case "code_interpreter_call":
		return editEach(item, "outputs", describeDataURL("url"))
	case "mcp_call":
		return editEach(item, "output", describeDataURL("image_url"))
	case "video_read_call_output":
		return editMember(item, "output", func(video map[string]json.RawMessage) (bool, error) {
			frames, err := editEach(video, "frames", describeDataURL("image_url"))
			if err != nil {
				return false, err
			}
			audio, err := editMember(video, "audio", describeDataURL("audio_url"))
			return frames || audio, err
		})
	}
	return false, nil
}

// describeChoice describes the files of a choice's message, or of a chunk's delta.
func describeChoice(choice map[string]json.RawMessage) (bool, error) {
	message, err := editMember(choice, "message", describeMessageFiles)
	if err != nil {
		return false, err
	}
	delta, err := editMember(choice, "delta", describeMessageFiles)
	return message || delta, err
}

// describeMessageFiles describes what a Chat Completions message holds inline: its audio and its
// generated images.
func describeMessageFiles(message map[string]json.RawMessage) (bool, error) {
	audio, err := editMember(message, "audio", func(audio map[string]json.RawMessage) (bool, error) {
		return describeImage(audio, "data")
	})
	if err != nil {
		return false, err
	}
	images, err := editEach(message, "images", func(image map[string]json.RawMessage) (bool, error) {
		return editMember(image, "image_url", describeDataURL("url"))
	})
	return audio || images, err
}

// describeDataURL describes the file of the data URL in a member. A file at another URL stays as sent.
func describeDataURL(key string) func(map[string]json.RawMessage) (bool, error) {
	return func(source map[string]json.RawMessage) (bool, error) {
		if !strings.HasPrefix(stringField(source, key), "data:") {
			return false, nil
		}
		return describeImage(source, key)
	}
}

// describeImage replaces the inline file in fields[key], base64 or a data URL, with its description.
func describeImage(fields map[string]json.RawMessage, key string) (bool, error) {
	data := stringField(fields, key)
	if data == "" {
		return false, nil
	}
	description, err := inputfiles.DescribeInline(data, "")
	if err != nil {
		return false, err
	}
	fields[key] = description
	return true, nil
}

// editMember applies edit to the object in fields[key], and re-encodes it when edit changed it.
func editMember(fields map[string]json.RawMessage, key string, edit func(map[string]json.RawMessage) (bool, error)) (bool, error) {
	object, err := rawjson.Object(fields[key])
	if err != nil || object == nil {
		return false, nil
	}
	changed, err := edit(object)
	if err != nil || !changed {
		return false, err
	}
	fields[key], err = sonic.Marshal(object)
	return err == nil, err
}

// editEach applies edit to each object of the array in fields[key], and re-encodes those that edit changed.
func editEach(fields map[string]json.RawMessage, key string, edit func(map[string]json.RawMessage) (bool, error)) (bool, error) {
	items, err := rawjson.Array(fields[key])
	if err != nil {
		return false, nil
	}
	changed := false
	for index, raw := range items {
		item, err := rawjson.Object(raw)
		if err != nil {
			continue
		}
		edited, err := edit(item)
		if err != nil {
			return false, err
		}
		if !edited {
			continue
		}
		if items[index], err = sonic.Marshal(item); err != nil {
			return false, err
		}
		changed = true
	}
	if !changed {
		return false, nil
	}
	fields[key], err = sonic.Marshal(items)
	return err == nil, err
}

// stringField returns the string in fields[key], or "".
func stringField(fields map[string]json.RawMessage, key string) string {
	var value string
	_ = sonic.Unmarshal(fields[key], &value)
	return value
}
