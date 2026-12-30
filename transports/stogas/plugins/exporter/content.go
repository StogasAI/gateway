package exporter

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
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
		c.engine.failed.Add(uint64(len(c.destinations)))
		c.Discard()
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
		c.engine.failed.Add(uint64(len(c.destinations)))
		c.Discard()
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
	if !c.Active() {
		return
	}
	defer c.measure(time.Now())
	body, err := describeGeneratedFiles(body)
	if err != nil {
		c.engine.failed.Add(uint64(len(c.destinations)))
		c.Discard()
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

// Metadata retains the exact signed object independently of response framing.
func (c *Capture) Metadata(body []byte) {
	if !c.grow(len(body)) {
		return
	}
	clear(c.metadata)
	c.metadata = append([]byte(nil), body...)
}

// describeGeneratedFiles replaces each file that a reply holds inline with its description, as
// Input does for the files of a request: the files of each call in a Responses response
// (describeCallFiles), a stream event's item or its response, and a stream event's partial image, and
// the images and audio of each choice of a Chat Completions response or chunk. It returns body itself
// when it holds none. The gateway encodes body, which spells each type and member name plainly.
func describeGeneratedFiles(body []byte) ([]byte, error) {
	holds := func(part string) bool { return bytes.Contains(body, []byte(part)) }
	if !holds(`"images"`) && !holds(`"audio"`) && !holds("image_generation_call") && !(holds("code_interpreter_call") && holds(`"data:`)) {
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
// max_tool_calls stopped has none of, and the images and files that a run of code wrote.
func describeCallFiles(item map[string]json.RawMessage) (bool, error) {
	switch stringField(item, "type") {
	case "image_generation_call":
		return describeImage(item, "result")
	case "code_interpreter_call":
		return editEach(item, "outputs", describeDataURL)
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
		return editMember(image, "image_url", describeDataURL)
	})
	return audio || images, err
}

// describeDataURL describes the file of a data URL. A file at another URL stays as sent.
func describeDataURL(source map[string]json.RawMessage) (bool, error) {
	if !strings.HasPrefix(stringField(source, "url"), "data:") {
		return false, nil
	}
	return describeImage(source, "url")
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
