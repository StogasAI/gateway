package inputfiles

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// FoldFiles gives the files of a request one form, so that each passes every check and conversion.
//
// A video part becomes the file part that holds the same video: video_url on Chat Completions, the part of
// OpenRouter and vLLM, and input_video on Responses, the part of the Open Responses specification. OpenAI has
// neither, and its own part of a file takes any file.
//
// A URL stands in file_url and a data URL in file_data, whichever of the two the client wrote it in, because
// OpenRouter's Chat Completions take both in file_data.
//
// Audio on Responses stands in audio_url, the only form that OpenAI takes there (capture openai/audio-understanding).
// The input_audio object of Chat Completions, which OpenRouter's Responses and the types of OpenAI's own SDKs have
// there too, becomes the data URL that holds the same audio.
func FoldFiles(fields map[string]json.RawMessage, responses bool) error {
	field, video, document := "messages", "video_url", "file"
	if responses {
		field, video, document = "input", "input_video", "input_file"
	}
	starts := func(name, prefix string) bool {
		return slices.ContainsFunc(rawjson.Members(fields[field], name), func(value json.RawMessage) bool { return bytes.HasPrefix(value, []byte(`"`+prefix)) })
	}
	audio := responses && len(rawjson.Members(fields[field], "input_audio")) > 0
	if !audio && !rawjson.Holds(fields[field], video) && !starts("file_data", "http") && !starts("file_url", "data:") {
		return nil
	}
	return VisitParts(fields, responses, func(part Part) (json.RawMessage, error) {
		block, kind := part.Fields, stringField(part.Fields, "type")
		if audio && kind == "input_audio" {
			return foldAudio(block)
		}
		if kind != video && kind != document {
			return nil, nil
		}
		file := block
		if !responses {
			if file, _ = rawjson.Object(block[kind]); file == nil {
				return nil, nil
			}
		}
		if kind == video {
			source := "url"
			if responses {
				source = "video_url"
			}
			file["file_url"] = file[source]
			delete(file, source)
			if url := stringField(file, "file_url"); !strings.HasPrefix(url, "data:") {
				file["file_type"] = json.RawMessage(`"` + videoMediaType(url) + `"`)
			}
		}
		switch url, data := stringField(file, "file_url"), stringField(file, "file_data"); {
		case strings.HasPrefix(url, "data:") && data == "":
			file["file_data"] = file["file_url"]
			delete(file, "file_url")
		case isWebURL(data) && url == "":
			file["file_url"] = file["file_data"]
			delete(file, "file_data")
		case kind != video:
			return nil, nil
		}
		block["type"] = json.RawMessage(`"` + document + `"`)
		if !responses {
			delete(block, kind)
			var err error
			if block[document], err = rawjson.Encode(file); err != nil {
				return nil, err
			}
		}
		return rawjson.Encode(block)
	})
}

// foldAudio writes a part's input_audio object as the audio_url of Responses, and the rate of raw samples as its format.
// An object beside another source stays, and Process refuses it.
func foldAudio(block map[string]json.RawMessage) (json.RawMessage, error) {
	audio, _ := rawjson.Object(block["input_audio"])
	data, mediaType := audio["data"], AudioMediaType(stringField(audio, "format"))
	if stringField(block, "audio_url")+stringField(block, "file_id") != "" || len(data) <= len(`""`) {
		return nil, nil
	}
	if !bytes.HasPrefix(data, []byte(`"data:`)) {
		header, err := rawjson.Encode("data:" + mediaType + ";base64,")
		if err != nil {
			return nil, err
		}
		data = slices.Concat(header[:len(header)-1], data[1:])
	}
	delete(block, "input_audio")
	block["audio_url"] = data
	if rate := audio["sample_rate"]; rate != nil {
		var err error
		if block["format"], err = rawjson.Encode(map[string]any{"type": mediaType, "sample_rate": rate}); err != nil {
			return nil, err
		}
	}
	return rawjson.Encode(block)
}

// isWebURL reports whether a text is a URL that a provider fetches without the rights of any account.
func isWebURL(text string) bool {
	for _, scheme := range []string{"https://", "http://"} {
		if len(text) >= len(scheme) && strings.EqualFold(text[:len(scheme)], scheme) {
			return true
		}
	}
	return false
}

// videoMediaType names the type of the video at a URL: that of the URL's extension, or MP4 where it names
// no video, as the link of a YouTube video does. Google asks for a type and reads every format under any
// type of a video (captures google-ai-studio/count-tokens-file-types and google-cloud/generate-content-video).
func videoMediaType(url string) string {
	if mediaType := FileMediaType("", url, ""); strings.HasPrefix(mediaType, "video/") {
		return mediaType
	}
	return "video/mp4"
}
