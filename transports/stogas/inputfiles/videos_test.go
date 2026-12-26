package inputfiles

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// TestVideoPartsBecomeFiles reads the video parts of a message of any role and of a tool's result as files
// that hold the same video, and leaves everything beside them as it was.
func TestVideoPartsBecomeFiles(t *testing.T) {
	for name, tc := range map[string]struct{ url, file string }{
		"a data URL":                 {"data:video/webm;base64,GkXfow==", `"file_data":"data:video/webm;base64,GkXfow=="`},
		"a data URL without a type":  {"data:application/octet-stream;base64,GkXfow==", `"file_data":"data:application/octet-stream;base64,GkXfow=="`},
		"a URL":                      {"https://example.com/talk.mp4", `"file_url":"https://example.com/talk.mp4","file_type":"video/mp4"`},
		"a URL of another format":    {"https://example.com/talk.MOV", `"file_url":"https://example.com/talk.MOV","file_type":"video/quicktime"`},
		"a signed URL":               {"https://example.com/talk.webm?name=a.pdf", `"file_url":"https://example.com/talk.webm?name=a.pdf","file_type":"video/webm"`},
		"a URL of a moment":          {"https://example.com/talk.mkv#t=9", `"file_url":"https://example.com/talk.mkv#t=9","file_type":"video/x-matroska"`},
		"a link of YouTube":          {"https://www.youtube.com/watch?v=a", `"file_url":"https://www.youtube.com/watch?v=a","file_type":"video/mp4"`},
		"a URL of no video by name":  {"http://example.com/watch.html", `"file_url":"http://example.com/watch.html","file_type":"video/mp4"`},
		"an address of Google Cloud": {"gs://bucket/talk.mp4", `"file_url":"gs://bucket/talk.mp4","file_type":"video/mp4"`},
	} {
		t.Run(name, func(t *testing.T) {
			const marks = `,"cache_control":{"type":"ephemeral"},"prompt_cache_breakpoint":{}`
			for _, form := range []struct {
				field, part, file, items string
				responses                bool
			}{
				{
					field: "messages", part: `{"type":"video_url","video_url":{"url":"` + tc.url + `"}`, file: `{"type":"file","file":{` + tc.file + `}`,
					items: `{"role":"system","content":[PART]},{"role":"user","content":[{"type":"text","text":"video_url"},PART]},{"role":"assistant","content":"video_url"},{"role":"tool","tool_call_id":"a","content":[PART]}`,
				},
				{
					field: "input", part: `{"type":"input_video","video_url":"` + tc.url + `"`, file: `{"type":"input_file",` + tc.file, responses: true,
					items: `{"role":"user","content":[PART,{"type":"input_text","text":"input_video"}]},{"role":"assistant","content":[PART]},{"type":"function_call_output","call_id":"a","output":[PART]},{"type":"custom_tool_call_output","call_id":"b","output":[PART]}`,
				},
			} {
				for _, ending := range []string{`}`, marks + `}`} {
					body := func(part string) string {
						return `[` + strings.ReplaceAll(form.items, "PART", part+ending) + `]`
					}
					fields := map[string]json.RawMessage{form.field: json.RawMessage(body(form.part))}
					if err := FoldVideos(fields, form.responses); err != nil {
						t.Fatal(err)
					}
					var got, want any
					if json.Unmarshal(fields[form.field], &got) != nil || json.Unmarshal([]byte(body(form.file)), &want) != nil || !reflect.DeepEqual(got, want) {
						t.Errorf("%s became %s", form.field, fields[form.field])
					}
				}
			}
		})
	}
}

// TestRequestsWithoutVideosStayAsSent keeps the bytes of a request that holds no video part.
func TestRequestsWithoutVideosStayAsSent(t *testing.T) {
	for field, sent := range map[string]string{
		"messages": `[ {"role":"user","content":[{"type":"text","text":"video_url"},{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]} ]`,
		"input":    `[ {"role":"user","content":[{"type":"input_text","text":"input_video"}]} ]`,
	} {
		for _, body := range []string{sent, `"video_url"`, `"input_video"`, `null`, `[{"role":"user","content":"\"video_url\""}, "video_url", "input_video"]`} {
			fields := map[string]json.RawMessage{field: json.RawMessage(body)}
			if err := FoldVideos(fields, field == "input"); err != nil || string(fields[field]) != body {
				t.Errorf("%s became %s, %v", body, fields[field], err)
			}
		}
	}
}

// TestVideoPartsNameWhatTheyLack refuses a video part that names no video.
func TestVideoPartsNameWhatTheyLack(t *testing.T) {
	const url = `"url":"https://example.com/a.mp4"`
	for _, tc := range []struct {
		part, path, reason string
		responses          bool
	}{
		{`{"type":"video_url"}`, ".video_url", "must be an object", false},
		{`{"type":"video_url","video_url":"https://example.com/a.mp4"}`, ".video_url", "must be an object", false},
		{`{"type":"video_url","video_url":null}`, ".video_url", "must be an object", false},
		{`{"type":"video_url","video_url":{}}`, ".video_url.url", "must be a non-empty string", false},
		{`{"type":"video_url","video_url":{"url":" "}}`, ".video_url.url", "must be a non-empty string", false},
		{`{"type":"video_url","video_url":{"url":["https://example.com/a.mp4"]}}`, ".video_url.url", "must be a non-empty string", false},
		{`{"type":"input_video"}`, ".video_url", "must be a non-empty string", true},
		{`{"type":"input_video","video_url":""}`, ".video_url", "must be a non-empty string", true},
		{`{"type":"input_video","video_url":{` + url + `}}`, ".video_url", "must be a non-empty string", true},
	} {
		field, body := "messages", `[{"role":"user","content":"hi"},{"role":"tool","tool_call_id":"a","content":[{"type":"text","text":"hi"},`+tc.part+`]}]`
		path := "messages[1].content[1]"
		if tc.responses {
			field, body, path = "input", `[{"type":"function_call_output","call_id":"a","output":[`+tc.part+`]}]`, "input[0].output[0]"
		}
		var refused *PartError
		if err := FoldVideos(map[string]json.RawMessage{field: json.RawMessage(body)}, tc.responses); !errors.As(err, &refused) || refused.Path != path+tc.path || refused.Reason != tc.reason {
			t.Errorf("%s: %v", tc.part, err)
		}
	}
}
