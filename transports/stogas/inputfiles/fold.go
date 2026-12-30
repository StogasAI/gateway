package inputfiles

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/bytedance/sonic"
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
func FoldFiles(fields map[string]json.RawMessage, responses bool) error {
	field, video, document := "messages", "video_url", "file"
	if responses {
		field, video, document = "input", "input_video", "input_file"
	}
	if body := fields[field]; !bytes.Contains(body, []byte(`"`+video+`"`)) && !holds(body, "file_data", "http") && !holds(body, "file_url", "data:") {
		return nil
	}
	return VisitParts(fields, responses, func(part Part) (json.RawMessage, error) {
		block, kind := part.Fields, stringField(part.Fields, "type")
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
			if block[document], err = sonic.Marshal(file); err != nil {
				return nil, err
			}
		}
		return sonic.Marshal(block)
	})
}

// holds reports whether a member of the name holds a text that starts with prefix, somewhere in the JSON text.
func holds(text []byte, name, prefix string) bool {
	const space = " \t\r\n"
	for {
		_, after, found := bytes.Cut(text, []byte(`"`+name+`"`))
		if !found {
			return false
		}
		value, member := bytes.CutPrefix(bytes.TrimLeft(after, space), []byte(":"))
		if member && bytes.HasPrefix(bytes.TrimLeft(value, space), []byte(`"`+prefix)) {
			return true
		}
		text = after
	}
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
