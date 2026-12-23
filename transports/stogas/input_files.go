package stogas

import (
	"encoding/json"
	"net/url"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// validateNativeAttachment enforces the gateway's wire and billing surface.
// Provider file-size, page, resolution and tokenization rules remain upstream.
func validateNativeAttachment(state *State, block map[string]json.RawMessage, path string, responses bool) error {
	if state == nil || state.Resolution == nil {
		return catalog.ErrUnsupportedRequest
	}
	kind := rawString(block["type"])
	file := block
	switch kind {
	case "image_url":
		if err := rejectUnsupportedInputKeys(block, path, "type", "image_url", "cache_control", "prompt_cache_breakpoint"); err != nil {
			return err
		}
		var err error
		file, err = rawjson.Object(block["image_url"])
		if err != nil {
			return invalidRequest(path + ".image_url must be an object")
		}
		allowed := []string{"url", "detail"}
		// Chat Completions has no image file IDs. Core's form of it holds that of a Responses image.
		if state.Resolution.Translated() {
			allowed = append(allowed, "file_id")
		}
		if err := rejectUnsupportedInputKeys(file, path+".image_url", allowed...); err != nil {
			return err
		}
	case "input_image":
		if err := rejectUnsupportedInputKeys(block, path, "type", "image_url", "file_id", "detail", "cache_control", "prompt_cache_breakpoint"); err != nil {
			return err
		}
	case "computer_screenshot":
		if err := rejectUnsupportedInputKeys(block, path, "type", "image_url", "file_id", "detail"); err != nil {
			return err
		}
	case "input_audio":
		if responses {
			if err := rejectUnsupportedInputKeys(block, path, "type", "audio_url", "file_id", "format", "prompt_cache_breakpoint"); err != nil {
				return err
			}
			if err := validateResponsesAudioFormat(block["format"], path+".format"); err != nil {
				return err
			}
			break
		}
		if err := rejectUnsupportedInputKeys(block, path, "type", "input_audio", "prompt_cache_breakpoint"); err != nil {
			return err
		}
		var err error
		file, err = rawjson.Object(block["input_audio"])
		if err != nil {
			return invalidRequest(path + ".input_audio must be an object")
		}
		if err := rejectUnsupportedInputKeys(file, path+".input_audio", "data", "format"); err != nil {
			return err
		}
	case "file", "input_file":
		if !responses {
			if err := rejectUnsupportedInputKeys(block, path, "type", "file", "cache_control", "prompt_cache_breakpoint"); err != nil {
				return err
			}
			var err error
			file, err = rawjson.Object(block["file"])
			if err != nil {
				return invalidRequest(path + ".file must be an object")
			}
		}
		allowed := []string{"file_data", "file_url", "file_id", "filename", "file_type"}
		if responses {
			allowed = append(allowed, "type", "cache_control", "prompt_cache_breakpoint")
		}
		// Only Responses have a file's detail, which decides how finely a model sees its pages (capture
		// openai/file-detail). Core's form of a Chat file carries it to Gemini.
		if responses || state.Resolution.Translated() {
			allowed = append(allowed, "detail")
		}
		if err := rejectUnsupportedInputKeys(file, path, allowed...); err != nil {
			return err
		}

	default:
		return invalidRequest(path + " attachment type is not supported")
	}
	// Decode attachment strings once. Large base64 fields must not be decoded
	// again merely to validate their type or test whether they are empty.
	values := make(map[string]string)
	for _, key := range []string{"url", "image_url", "audio_url", "file_url", "file_data", "file_id", "filename", "file_type", "detail", "data", "format"} {
		// A Responses audio part's format is an object, which validateResponsesAudioFormat read.
		if key == "format" && responses {
			continue
		}
		if value, exists := file[key]; exists {
			text, ok := rawStringValue(value)
			if !ok || !hasNonWhitespace(text) {
				return invalidRequest(path + "." + key + " must be a non-empty string")
			}
			values[key] = text
		}
	}
	var sourceURL, data, id string
	switch kind {
	case "image_url":
		sourceURL, id = values["url"], values["file_id"]
	case "input_image", "computer_screenshot":
		sourceURL, id = values["image_url"], values["file_id"]
	case "input_audio":
		sourceURL, data, id = values["audio_url"], values["data"], values["file_id"]
	case "file", "input_file":
		sourceURL, data, id = values["file_url"], values["file_data"], values["file_id"]
	}
	// Routing skipped the deployments that this check refuses, where another could read the part.
	attachment := catalog.Attachment{
		Path: path, Kind: kind, Responses: responses, URL: sourceURL, Data: data, ID: id,
		Filename: values["filename"], FileType: values["file_type"],
	}
	if err := catalog.AttachmentError(state.Resolution.Provider, state.Resolution.Deployment, attachment); err != nil {
		return err
	}
	if (kind == "file" || kind == "input_file") && strings.HasPrefix(sourceURL, "data:") {
		return invalidRequest(path + " inline files must use file_data")
	}
	if id != "" && !state.PreparedCredential.UsesBYOK() {
		return catalog.ManagedFileIDRefusal(path)
	}
	if sourceURL != "" && !strings.HasPrefix(sourceURL, "data:") {
		parsed, err := url.Parse(sourceURL)
		if err != nil || parsed.Hostname() == "" || parsed.Scheme != "https" && parsed.Scheme != "http" {
			return invalidRequest(path + " requires an HTTP(S) URL or base64 data URL")
		}
	}

	if sourceURL == "" && data == "" && id == "" {
		return invalidRequest(path + " requires attachment content")
	}
	return nil
}

// validateResponsesAudioFormat checks the format of a Responses audio part, which describes raw
// PCM: its media type and sample rate, the members that core keeps. The provider checks their
// values.
func validateResponsesAudioFormat(raw json.RawMessage, path string) error {
	if len(raw) == 0 {
		return nil
	}
	format, err := rawjson.Object(raw)
	if err != nil {
		return invalidRequest(path + " must be an object")
	}
	if err := rejectUnsupportedInputKeys(format, path, "type", "sample_rate"); err != nil {
		return err
	}
	if kind, ok := rawStringValue(format["type"]); !ok || !hasNonWhitespace(kind) {
		return invalidRequest(path + ".type must be a non-empty string")
	}
	if rate, exists := format["sample_rate"]; exists {
		var value int
		if err := json.Unmarshal(rate, &value); err != nil || value <= 0 {
			return invalidRequest(path + ".sample_rate must be a positive integer")
		}
	}
	return nil
}
