package inputfiles

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// FoldVideos turns each video part into the file part that holds the same video, so that one kind of
// part passes every check and conversion: video_url on Chat Completions, the part of OpenRouter and
// vLLM, and input_video on Responses, the part of the Open Responses specification. OpenAI has neither,
// and its own part of a file takes any file.
func FoldVideos(fields map[string]json.RawMessage, responses bool) error {
	field, kind := "messages", "video_url"
	if responses {
		field, kind = "input", "input_video"
	}
	if !bytes.Contains(fields[field], []byte(`"`+kind+`"`)) {
		return nil
	}
	return replaceBlocks(fields, responses, func(path string, part map[string]json.RawMessage) (json.RawMessage, error) {
		if stringField(part, "type") != kind {
			return nil, nil
		}
		path += ".video_url"
		source, file := part["video_url"], part
		delete(part, "video_url")
		if !responses {
			video, err := rawjson.Object(source)
			if err != nil {
				return nil, &PartError{Path: path, Reason: "must be an object"}
			}
			path, source, file = path+".url", video["url"], map[string]json.RawMessage{}
		}
		url, ok := rawjson.String(source)
		if !ok || strings.TrimSpace(url) == "" {
			return nil, &PartError{Path: path, Reason: "must be a non-empty string"}
		}
		part["type"] = json.RawMessage(`"input_file"`)
		if strings.HasPrefix(url, "data:") {
			file["file_data"] = source
		} else {
			file["file_url"], file["file_type"] = source, json.RawMessage(`"`+videoMediaType(url)+`"`)
		}
		if !responses {
			var err error
			if part["file"], err = sonic.Marshal(file); err != nil {
				return nil, err
			}
			part["type"] = json.RawMessage(`"file"`)
		}
		return sonic.Marshal(part)
	})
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
