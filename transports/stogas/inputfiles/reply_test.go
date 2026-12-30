package inputfiles

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// A reply shows each file that it holds inline by its description, as a request does: in a whole reply of each
// interface, and in the events of a stream that hold a file whole. Links, texts that look like files, and calls
// without a file stay as sent.
func TestDescribeReplyDescribesEveryInlineFile(t *testing.T) {
	const (
		digest    = `"size":5,"sha512":"9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043"}`
		image     = `{` + digest
		png       = `{"media_type":"image/png",` + digest
		pdf       = `{"media_type":"application/pdf",` + digest
		generated = `{"id":"ig_1","type":"image_generation_call","status":"completed","output_format":"webp","result":"aGVsbG8=","revised_prompt":"A red circle"}`
		described = `{"id":"ig_1","type":"image_generation_call","status":"completed","output_format":"webp","result":` + image + `,"revised_prompt":"A red circle"}`
		stopped   = `{"id":"ig_2","type":"image_generation_call","status":"generating"}`
		message   = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"aGVsbG8="}]}`
		links     = `{"type":"image_url","image_url":{"url":"https://images.example/1.png"}}`
		ran       = `{"type":"code_interpreter_call","id":"ci_1","status":"completed","container_id":"","code":"plot()","outputs":[` +
			`{"type":"logs","logs":"data:image/png;base64,aGVsbG8="},{"type":"image","url":"data:image/png;base64,aGVsbG8="},{"type":"image","url":"https://images.example/1.png"}]}`
		shown = `{"type":"code_interpreter_call","id":"ci_1","status":"completed","container_id":"","code":"plot()","outputs":[` +
			`{"type":"logs","logs":"data:image/png;base64,aGVsbG8="},{"type":"image","url":` + png + `},{"type":"image","url":"https://images.example/1.png"}]}`
		empty = `{"type":"code_interpreter_call","id":"ci_2","status":"completed","container_id":"","code":"url = \"data:\"","outputs":null}`
		watch = `{"type":"video_read_call_output","id":"vrco_1","call_id":"call_1","execution":"server","status":"completed","output":{` +
			`"frames":[{"timestamp_seconds":0,"image_url":"data:image/png;base64,aGVsbG8="},{"timestamp_seconds":1,"image_url":"https://images.example/1.png"}],` +
			`"audio":{"start_seconds":0,"audio_url":"data:audio/pcm;base64,aGVsbG8="}}}`
		shows = `{"type":"video_read_call_output","id":"vrco_1","call_id":"call_1","execution":"server","status":"completed","output":{` +
			`"frames":[{"timestamp_seconds":0,"image_url":` + png + `},{"timestamp_seconds":1,"image_url":"https://images.example/1.png"}],` +
			`"audio":{"start_seconds":0,"audio_url":{"media_type":"audio/pcm",` + digest + `}}}`
		silent = `{"type":"video_read_call_output","call_id":"call_2","execution":"server","status":"completed","output":"data:image/png;base64,aGVsbG8="}`
		// Claude reads a page as text and a PDF in base64.
		fetch   = `{"type":"web_fetch_call","id":"wf_1","web_fetch_document":{"type":"document","title":"Paper","source":{"type":"base64","media_type":"application/pdf","data":"aGVsbG8="}}}`
		fetched = `{"type":"web_fetch_call","id":"wf_1","web_fetch_document":{"type":"document","title":"Paper","source":{"type":"base64","media_type":"application/pdf","data":` + pdf + `}}}`
		page    = `{"type":"web_fetch_call","id":"wf_2","web_fetch_document":{"type":"document","source":{"type":"text","media_type":"text/plain","data":"say \"base64\""}}}`
		tool    = `{"type":"mcp_tool_result","tool_use_id":"t_1","is_error":false,"content":[{"type":"text","text":"aGVsbG8="},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"aGVsbG8="}},{"type":"image","source":{"type":"url","url":"https://images.example/1.png"}}]}`
		tells   = `{"type":"mcp_tool_result","tool_use_id":"t_1","is_error":false,"content":[{"type":"text","text":"aGVsbG8="},{"type":"image","source":{"type":"base64","media_type":"image/png","data":` + png + `}},{"type":"image","source":{"type":"url","url":"https://images.example/1.png"}}]}`
		opens   = `{"type":"web_fetch_tool_result","tool_use_id":"t_2","content":{"type":"web_fetch_result","url":"https://a.example","content":{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"aGVsbG8="}}}}`
		opened  = `{"type":"web_fetch_tool_result","tool_use_id":"t_2","content":{"type":"web_fetch_result","url":"https://a.example","content":{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":` + pdf + `}}}}`
		failed  = `{"type":"web_fetch_tool_result","tool_use_id":"t_3","content":{"type":"web_fetch_tool_result_error","error_code":"base64"}}`
		says    = `{"type":"text","text":"\"base64\""}`
	)
	for _, test := range []struct{ body, want string }{
		{`{"id":"resp_1","output":[` + generated + `,` + stopped + `,` + message + `]}`, `{"id":"resp_1","output":[` + described + `,` + stopped + `,` + message + `]}`},
		{`{"type":"response.output_item.added","output_index":0,"item":` + stopped + `}`, ""},
		{`{"type":"response.output_item.done","output_index":0,"item":` + generated + `}`, `{"type":"response.output_item.done","output_index":0,"item":` + described + `}`},
		{`{"type":"response.completed","response":{"output":[` + generated + `,` + message + `]}}`, `{"type":"response.completed","response":{"output":[` + described + `,` + message + `]}}`},
		{`{"type":"response.output_text.delta","output_index":1,"delta":"image_generation_call"}`, ""},
		// A Chat Completions reply holds generated images as data URLs and audio as base64, in a message or in a
		// chunk's delta, where the audio is a piece of a file.
		{`{"choices":[{"index":0,"message":{"role":"assistant","content":"Here.","images":[{"type":"image_url","image_url":{"url":"data:image/png;base64,aGVsbG8="}},` + links + `],"audio":{"id":"audio_1","data":"aGVsbG8=","expires_at":1,"transcript":"hello"}}}]}`,
			`{"choices":[{"index":0,"message":{"role":"assistant","content":"Here.","images":[{"type":"image_url","image_url":{"url":` + png + `}},` + links + `],"audio":{"id":"audio_1","data":` + image + `,"expires_at":1,"transcript":"hello"}}}]}`},
		{`{"choices":[{"index":0,"delta":{"images":[{"type":"image_url","image_url":{"url":"data:image/png;base64,aGVsbG8="}}]}},{"index":1,"delta":{"audio":{"data":"aGVsbG8="}}}]}`,
			`{"choices":[{"index":0,"delta":{"images":[{"type":"image_url","image_url":{"url":` + png + `}}]}},{"index":1,"delta":{"audio":{"data":"aGVsbG8="}}}]}`},
		// A Responses event that names audio still has its generated image described.
		{`{"type":"response.completed","response":{"audio":null,"output":[` + generated + `]}}`, `{"type":"response.completed","response":{"audio":null,"output":[` + described + `]}}`},
		{`{"choices":[{"index":0,"delta":{"audio":{"transcript":"hel"}}}]}`, ""},
		{`{"output":[` + ran + `,` + empty + `,` + generated + `]}`, `{"output":[` + shown + `,` + empty + `,` + described + `]}`},
		{`{"type":"response.output_item.done","output_index":0,"item":` + ran + `}`, `{"type":"response.output_item.done","output_index":0,"item":` + shown + `}`},
		{`{"type":"response.completed","response":{"output":[` + empty + `,` + ran + `]}}`, `{"type":"response.completed","response":{"output":[` + empty + `,` + shown + `]}}`},
		{`{"type":"response.output_item.done","output_index":0,"item":{"type":"mcp_call","id":"mcp_1","output":[{"type":"output_text","text":"data:"},{"type":"input_image","image_url":"data:image/png;base64,aGVsbG8="}]}}`,
			`{"type":"response.output_item.done","output_index":0,"item":{"type":"mcp_call","id":"mcp_1","output":[{"type":"output_text","text":"data:"},{"type":"input_image","image_url":` + png + `}]}}`},
		{`{"output":[{"type":"mcp_call","id":"mcp_1","output":"data:image/png;base64,aGVsbG8="}]}`, ""},
		// The frames and the audio of a video that OpenAI read, or the text that says why it has none.
		{`{"output":[` + watch + `,` + silent + `]}`, `{"output":[` + shows + `,` + silent + `]}`},
		{`{"type":"response.output_item.done","output_index":1,"item":` + watch + `}`, `{"type":"response.output_item.done","output_index":1,"item":` + shows + `}`},
		{`{"output":[` + fetch + `,` + page + `]}`, `{"output":[` + fetched + `,` + page + `]}`},
		{`{"output":[` + page + `]}`, ""},
		{`{"choices":[{"index":0,"message":{"content":"\"images\" and \"audio\"","tool_calls":[{"function":{"name":"draw","arguments":"{\"images\":[\"aGVsbG8=\"]}"}}]}}]}`, ""},
		// Claude's own reply, whole and as the event that starts a block.
		{`{"type":"message","content":[` + says + `,` + tool + `,` + opens + `,` + failed + `]}`, `{"type":"message","content":[` + says + `,` + tells + `,` + opened + `,` + failed + `]}`},
		{`{"type":"content_block_start","index":1,"content_block":` + tool + `}`, `{"type":"content_block_start","index":1,"content_block":` + tells + `}`},
		{`{"type":"content_block_start","index":1,"content_block":` + opens + `}`, `{"type":"content_block_start","index":1,"content_block":` + opened + `}`},
		{`{"type":"message","content":[` + says + `,` + failed + `]}`, ""},
	} {
		got, err := DescribeReply([]byte(test.body))
		if err != nil {
			t.Fatalf("%s: %v", test.body, err)
		}
		if test.want == "" {
			if string(got) != test.body {
				t.Errorf("a reply without a file became %s, not %s", got, test.body)
			}
			continue
		}
		var left, right any
		if err := json.Unmarshal(got, &left); err != nil {
			t.Fatalf("%s: %v", got, err)
		}
		if err := json.Unmarshal([]byte(test.want), &right); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(left, right) {
			t.Errorf("described %s\nwant %s", got, test.want)
		}
	}
	for _, body := range []string{
		`{"output":[` + strings.Replace(generated, "aGVsbG8=", "@@@@", 1) + `]}`,
		`{"content":[` + strings.Replace(opens, "aGVsbG8=", "@@@@", 1) + `]}`,
	} {
		if _, err := DescribeReply([]byte(body)); err == nil {
			t.Errorf("a file that is no base64 got a description: %s", body)
		}
	}
}
