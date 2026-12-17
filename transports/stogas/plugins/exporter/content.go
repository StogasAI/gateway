package exporter

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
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
	if err != nil {
		c.engine.failed.Add(uint64(len(c.destinations)))
		c.Discard()
		return
	}
	if raw, ok := body["tools"]; ok && responses {
		if tools, ok := omitToolCredentials(raw); ok {
			body["tools"] = tools
		} else {
			delete(body, "tools")
		}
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
// Input does for the files of a request: the result of each image generation call in a Responses
// response, a stream event's item or its response, and a stream event's partial image, and the
// images and audio of each choice of a Chat Completions response or chunk. It returns body itself
// when it holds none. The gateway encodes body, which spells each type and member name plainly.
func describeGeneratedFiles(body []byte) ([]byte, error) {
	chat := bytes.Contains(body, []byte(`"images"`)) || bytes.Contains(body, []byte(`"audio"`))
	if !chat && !bytes.Contains(body, []byte("image_generation_call")) {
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
		func() (bool, error) { return describeChoices(fields) },
		func() (bool, error) { return editMember(fields, "item", describeImageCall) },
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

// describeOutput describes the image of each image generation call in a response's output.
func describeOutput(response map[string]json.RawMessage) (bool, error) {
	items, err := rawjson.Array(response["output"])
	if err != nil {
		return false, nil
	}
	changed := false
	for index, raw := range items {
		item, err := rawjson.Object(raw)
		if err != nil {
			continue
		}
		described, err := describeImageCall(item)
		if err != nil {
			return false, err
		}
		if !described {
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
	response["output"], err = sonic.Marshal(items)
	return err == nil, err
}

// describeImageCall describes the image of an image generation call. A call that failed or that
// max_tool_calls stopped has none.
func describeImageCall(item map[string]json.RawMessage) (bool, error) {
	if stringField(item, "type") != "image_generation_call" {
		return false, nil
	}
	return describeImage(item, "result")
}

// describeChoices describes the files of each choice's message, or of a chunk's delta.
func describeChoices(response map[string]json.RawMessage) (bool, error) {
	choices, err := rawjson.Array(response["choices"])
	if err != nil {
		return false, nil
	}
	changed := false
	for index, raw := range choices {
		choice, err := rawjson.Object(raw)
		if err != nil {
			continue
		}
		message, err := editMember(choice, "message", describeMessageFiles)
		if err != nil {
			return false, err
		}
		delta, err := editMember(choice, "delta", describeMessageFiles)
		if err != nil {
			return false, err
		}
		if !message && !delta {
			continue
		}
		if choices[index], err = sonic.Marshal(choice); err != nil {
			return false, err
		}
		changed = true
	}
	if !changed {
		return false, nil
	}
	response["choices"], err = sonic.Marshal(choices)
	return err == nil, err
}

// describeMessageFiles describes what a Chat Completions message holds inline: its audio, and each
// generated image that is a data URL. An image at another URL stays as sent.
func describeMessageFiles(message map[string]json.RawMessage) (bool, error) {
	changed, err := editMember(message, "audio", func(audio map[string]json.RawMessage) (bool, error) {
		return describeImage(audio, "data")
	})
	if err != nil {
		return false, err
	}
	images, err := rawjson.Array(message["images"])
	if err != nil {
		return changed, nil
	}
	described := false
	for index, raw := range images {
		image, err := rawjson.Object(raw)
		if err != nil {
			continue
		}
		inline, err := editMember(image, "image_url", func(source map[string]json.RawMessage) (bool, error) {
			if !strings.HasPrefix(stringField(source, "url"), "data:") {
				return false, nil
			}
			return describeImage(source, "url")
		})
		if err != nil {
			return false, err
		}
		if !inline {
			continue
		}
		if images[index], err = sonic.Marshal(image); err != nil {
			return false, err
		}
		described = true
	}
	if !described {
		return changed, nil
	}
	message["images"], err = sonic.Marshal(images)
	return err == nil, err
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

// stringField returns the string in fields[key], or "".
func stringField(fields map[string]json.RawMessage, key string) string {
	var value string
	_ = sonic.Unmarshal(fields[key], &value)
	return value
}

// omitToolCredentials replaces the authorization and header values of each tool, and keeps only
// the origin of its server URL, where servers also take tokens. A remote MCP tool carries them
// so that the provider can reach its server, and an export must not. It replaces the value of each
// domain secret of a container's network policy too. It reports false when it cannot read the
// tools, and the caller then leaves them out.
func omitToolCredentials(raw json.RawMessage) (json.RawMessage, bool) {
	var tools []map[string]json.RawMessage
	if json.Unmarshal(raw, &tools) != nil {
		return nil, false
	}
	omitted := json.RawMessage(`"[omitted]"`)
	changed := false
	for _, tool := range tools {
		if _, ok := tool["authorization"]; ok {
			tool["authorization"] = omitted
			changed = true
		}
		if value, ok := tool["server_url"]; ok {
			var serverURL string
			if json.Unmarshal(value, &serverURL) != nil {
				return nil, false
			}
			origin, err := json.Marshal(urlOrigin(serverURL))
			if err != nil {
				return nil, false
			}
			tool["server_url"] = origin
			changed = true
		}
		if value, ok := tool["headers"]; ok {
			var headers map[string]json.RawMessage
			if json.Unmarshal(value, &headers) != nil {
				return nil, false
			}
			for name := range headers {
				headers[name] = omitted
			}
			encoded, err := json.Marshal(headers)
			if err != nil {
				return nil, false
			}
			tool["headers"] = encoded
			changed = true
		}
		for _, key := range []string{"container", "environment"} {
			options, omittedSecrets, ok := omitDomainSecrets(tool[key])
			if !ok {
				return nil, false
			}
			if omittedSecrets {
				tool[key] = options
				changed = true
			}
		}
	}
	if !changed {
		return raw, true
	}
	encoded, err := json.Marshal(tools)
	if err != nil {
		return nil, false
	}
	return encoded, true
}

// omitDomainSecrets replaces the value of each domain secret in a container's options. It reports
// whether it replaced any, and false when it cannot read options that hold a network policy.
func omitDomainSecrets(raw json.RawMessage) (json.RawMessage, bool, bool) {
	var options map[string]json.RawMessage
	if json.Unmarshal(raw, &options) != nil || options["network_policy"] == nil {
		// A container's ID or a missing option holds no secret.
		return raw, false, true
	}
	var policy map[string]json.RawMessage
	if json.Unmarshal(options["network_policy"], &policy) != nil {
		return nil, false, false
	}
	if policy["domain_secrets"] == nil {
		return raw, false, true
	}
	var secrets []map[string]json.RawMessage
	if json.Unmarshal(policy["domain_secrets"], &secrets) != nil {
		return nil, false, false
	}
	for _, secret := range secrets {
		// The request checks take a null entry, which holds no secret.
		if secret != nil {
			secret["value"] = json.RawMessage(`"[omitted]"`)
		}
	}
	var err error
	if policy["domain_secrets"], err = json.Marshal(secrets); err != nil {
		return nil, false, false
	}
	if options["network_policy"], err = json.Marshal(policy); err != nil {
		return nil, false, false
	}
	encoded, err := json.Marshal(options)
	return encoded, err == nil, err == nil
}

// urlOrigin returns the scheme, host and port of a URL, or [omitted] when it has none.
func urlOrigin(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "[omitted]"
	}
	return parsed.Scheme + "://" + parsed.Host
}
