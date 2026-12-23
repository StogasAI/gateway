package inputfiles

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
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
		if err := onlyMembers(path, part, "type", "video_url", "cache_control", "prompt_cache_breakpoint"); err != nil {
			return nil, err
		}
		path += ".video_url"
		source, file := part["video_url"], part
		delete(part, "video_url")
		if !responses {
			video, err := rawjson.Object(source)
			if err != nil {
				return nil, &PartError{Path: path, Reason: "must be an object"}
			}
			if err := onlyMembers(path, video, "url"); err != nil {
				return nil, err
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

// onlyMembers refuses the first member of the object at path, in the order of their names, that is none of
// those known. A null member is not set.
func onlyMembers(path string, object map[string]json.RawMessage, known ...string) error {
	for _, name := range slices.Sorted(maps.Keys(object)) {
		if !slices.Contains(known, name) && !bytes.Equal(object[name], []byte("null")) {
			return &PartError{Path: path + "." + name, Reason: "is not supported"}
		}
	}
	return nil
}
