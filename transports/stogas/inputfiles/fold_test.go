package inputfiles

import (
	"encoding/json"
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
					if err := FoldFiles(fields, form.responses); err != nil {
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

// TestRequestsWithNothingToFoldStayAsSent keeps the bytes of a request whose files have the one form already.
func TestRequestsWithNothingToFoldStayAsSent(t *testing.T) {
	for field, sent := range map[string]string{
		"messages": `[ {"role":"user","content":[{"type":"text","text":"video_url"},{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]} ]`,
		"input":    `[ {"role":"user","content":[{"type":"input_text","text":"input_video"}]} ]`,
	} {
		for _, body := range []string{sent, `"video_url"`, `"input_video"`, `null`, `[{"role":"user","content":"\"video_url\""}, "video_url", "input_video"]`} {
			fields := map[string]json.RawMessage{field: json.RawMessage(body)}
			if err := FoldFiles(fields, field == "input"); err != nil || string(fields[field]) != body {
				t.Errorf("%s became %s, %v", body, fields[field], err)
			}
		}
	}
}

// TestFilesStandUnderTheNameOfTheirSource moves a URL to file_url and a data URL to file_data, with everything beside them,
// and leaves a file alone whose source stands where it belongs, that has two, or that no provider can read.
func TestFilesStandUnderTheNameOfTheirSource(t *testing.T) {
	const pdf, url = `"data:application/pdf;base64,JVBERi0xLjQK"`, `"https://example.com/a.pdf"`
	for file, want := range map[string]string{
		`"filename":"a.pdf","file_data":` + url:                       `"filename":"a.pdf","file_url":` + url,
		`"file_data" : "HTTPS://example.com/a.pdf"`:                   `"file_data" : "HTTPS://example.com/a.pdf"`,
		`"file_data" :` + "\n\t" + `"http://example.com/a.pdf"`:       `"file_url":"http://example.com/a.pdf"`,
		`"file_type":"application/pdf","file_url":` + pdf:             `"file_type":"application/pdf","file_data":` + pdf,
		`"file_url":` + url:                                           `"file_url":` + url,
		`"file_data":` + pdf:                                          `"file_data":` + pdf,
		`"file_data":` + url + `,"file_url":` + url:                   `"file_data":` + url + `,"file_url":` + url,
		`"file_data":` + url + `,"file_url":""`:                       `"file_url":` + url,
		`"file_id":"file-1"`:                                          `"file_id":"file-1"`,
		`"file_data":"httpdYQ=="`:                                     `"file_data":"httpdYQ=="`,
		`"file_data":"` + strings.Repeat("A", 64) + `","file_url":7`:  `"file_data":"` + strings.Repeat("A", 64) + `","file_url":7`,
		`"filename":"\"file_data\":\"https://a\"","file_data":` + pdf: `"filename":"\"file_data\":\"https://a\"","file_data":` + pdf,
	} {
		for _, form := range []struct {
			field, before, after string
			responses            bool
		}{
			{"messages", `[{"role":"user","content":[{"type":"text","text":"hi"},{"type":"file","file":{`, `},"cache_control":{"type":"ephemeral"}}]}]`, false},
			{"input", `[{"role":"user","content":[{"type":"input_file",`, `,"cache_control":{"type":"ephemeral"}}]}]`, true},
		} {
			fields := map[string]json.RawMessage{form.field: json.RawMessage(form.before + file + form.after)}
			if err := FoldFiles(fields, form.responses); err != nil {
				t.Fatal(err)
			}
			var got, expected any
			if json.Unmarshal(fields[form.field], &got) != nil || json.Unmarshal([]byte(form.before+want+form.after), &expected) != nil || !reflect.DeepEqual(got, expected) {
				t.Errorf("%s became %s, want %s", file, fields[form.field], want)
			}
		}
	}
	// The shape of a request refuses these, so nothing here may fail on them.
	for _, part := range []string{`{"type":"file","file":"https://example.com/a.pdf"}`, `{"type":"video_url"}`, `{"type":"video_url","video_url":null}`} {
		body := `[{"role":"user","content":[` + part + `,{"type":"file","file":{"file_data":` + url + `}}]}]`
		fields := map[string]json.RawMessage{"messages": json.RawMessage(body)}
		if err := FoldFiles(fields, false); err != nil || !strings.Contains(string(fields["messages"]), part) {
			t.Errorf("%s became %s, %v", part, fields["messages"], err)
		}
	}
}

// TestAudioOfChatCompletionsOnResponses writes the input_audio object of Chat Completions, which OpenRouter's Responses
// take too, as the audio_url of Responses, in a message and in a tool's result, with everything beside it. An object
// that holds no audio, or stands beside another source, stays and is refused.
func TestAudioOfChatCompletionsOnResponses(t *testing.T) {
	const marks = `,"prompt_cache_breakpoint":{}`
	const refused = "' requires exactly one of 'audio_url' and 'file_id'"
	for sent, want := range map[string]string{
		`"input_audio":{"data":"SUQz","format":"mp3"}`:                        `"audio_url":"data:audio/mpeg;base64,SUQz"`,
		`"input_audio" : { "format" : "WAV", "data" : "UklG\u002f" }`:         `"audio_url":"data:audio/wav;base64,UklG/"`,
		`"input_audio":{"data":"data:audio/ogg;base64,T2dn","format":"ogg"}`:  `"audio_url":"data:audio/ogg;base64,T2dn"`,
		`"input_audio":{"data":"AAAA","format":"pcm","sample_rate":16000}`:    `"audio_url":"data:audio/pcm;base64,AAAA","format":{"type":"audio/pcm","sample_rate":16000}`,
		`"input_audio":{"data":"AAAA","format":"wav\",\"file_id\":\"file-1"}`: `"audio_url":"data:audio/wav\",\"file_id\":\"file-1;base64,AAAA"`,
		`"input_audio":{"data":"AAAA","format":"wav"},"audio_url":""`:         `"audio_url":"data:audio/wav;base64,AAAA"`,
		`"input_audio":{"data":"AAAA"}`:                                       `"audio_url":"data:;base64,AAAA"`,
		`"audio_url":"data:audio/wav;base64,UklG"`:                            `"audio_url":"data:audio/wav;base64,UklG"`,
		`"input_audio":{"data":"","format":"wav"}`:                            refused,
		`"input_audio":{}`: refused,
		`"input_audio":{"data":"AAAA"},"audio_url":"https://example.com/a"`: refused,
		`"input_audio":{"data":"AAAA","format":"wav"},"file_id":"file-1"`:   refused,
	} {
		for _, place := range []struct{ before, after, path string }{
			{`[{"role":"user","content":[{"type":"input_text","text":"input_audio"},{"type":"input_audio",`, marks + `}]}]`, "input[0].content[1]"},
			{`[{"type":"function_call_output","call_id":"c","output":[{"type":"input_audio",`, marks + `}]}]`, "input[0].output[0]"},
		} {
			fields := map[string]json.RawMessage{"input": json.RawMessage(place.before + sent + place.after)}
			if err := FoldFiles(fields, true); err != nil {
				t.Fatal(err)
			}
			if want == refused {
				if _, err := Process(fields, true, Options{}); err == nil || !strings.Contains(err.Error(), "'"+place.path+refused) {
					t.Errorf("%s became %s: %v", sent, fields["input"], err)
				}
				continue
			}
			var got, expected any
			if json.Unmarshal(fields["input"], &got) != nil || json.Unmarshal([]byte(place.before+want+place.after), &expected) != nil || !reflect.DeepEqual(got, expected) {
				t.Errorf("%s became %s, want %s", sent, fields["input"], want)
			}
		}
	}
}
