package exporter

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
)

// An export describes each image that image generation made and each file that a run of code wrote, as it
// describes the files of a request: in a buffered response, and in a stream's partial images, done
// items and completed response. A call that max_tool_calls stopped has no image, and other content stays as
// sent.
func TestCapturedResponsesDescribeGeneratedFiles(t *testing.T) {
	const (
		image     = `{"size":5,"sha512":"9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043"}`
		generated = `{"id":"ig_1","type":"image_generation_call","status":"completed","output_format":"webp","result":"aGVsbG8=","revised_prompt":"A red circle"}`
		described = `{"id":"ig_1","type":"image_generation_call","status":"completed","output_format":"webp","result":` + image + `,"revised_prompt":"A red circle"}`
		stopped   = `{"id":"ig_2","type":"image_generation_call","status":"generating"}`
		message   = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"aGVsbG8="}]}`
	)
	e := New(context.Background(), testOptions(16<<20))
	defer e.Close()
	c := e.Start(testConfig("https://example.com/webhook"), "organization", "id", "", Trace{})
	defer c.Discard()
	c.Response([]byte(`{"id":"resp_1","output":[` + generated + `,` + stopped + `,` + message + `]}`))
	same(t, c.response, `{"id":"resp_1","output":[`+described+`,`+stopped+`,`+message+`]}`)

	for _, test := range []struct{ event, want string }{
		{`{"type":"response.output_item.added","output_index":0,"item":` + stopped + `}`, `{"type":"response.output_item.added","output_index":0,"item":` + stopped + `}`},
		{`{"type":"response.image_generation_call.partial_image","output_index":0,"partial_image_b64":"aGVsbG8=","partial_image_index":0,"output_format":"webp"}`,
			`{"type":"response.image_generation_call.partial_image","output_index":0,"partial_image_b64":` + image + `,"partial_image_index":0,"output_format":"webp"}`},
		{`{"type":"response.output_item.done","output_index":0,"item":` + generated + `}`, `{"type":"response.output_item.done","output_index":0,"item":` + described + `}`},
		{`{"type":"response.completed","response":{"output":[` + generated + `,` + message + `]}}`, `{"type":"response.completed","response":{"output":[` + described + `,` + message + `]}}`},
		{`{"type":"response.output_text.delta","output_index":1,"delta":"image_generation_call"}`, `{"type":"response.output_text.delta","output_index":1,"delta":"image_generation_call"}`},
	} {
		c.Event([]byte(test.event))
		same(t, c.events[len(c.events)-1], test.want)
	}

	// A Chat Completions reply holds generated images as data URLs and audio as base64, in a
	// message or in a chunk's delta. A link, a transcript and text that names a member stay.
	const (
		png   = `{"media_type":"image/png","size":5,"sha512":"9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043"}`
		links = `{"type":"image_url","image_url":{"url":"https://images.example/1.png"}}`
		ran   = `{"type":"code_interpreter_call","id":"ci_1","status":"completed","container_id":"","code":"plot()","outputs":[` +
			`{"type":"logs","logs":"data:image/png;base64,aGVsbG8="},{"type":"image","url":"data:image/png;base64,aGVsbG8="},{"type":"image","url":"https://images.example/1.png"}]}`
		shown = `{"type":"code_interpreter_call","id":"ci_1","status":"completed","container_id":"","code":"plot()","outputs":[` +
			`{"type":"logs","logs":"data:image/png;base64,aGVsbG8="},{"type":"image","url":` + png + `},{"type":"image","url":"https://images.example/1.png"}]}`
		empty = `{"type":"code_interpreter_call","id":"ci_2","status":"completed","container_id":"","code":"url = \"data:\"","outputs":null}`
		watch = `{"type":"video_read_call_output","id":"vrco_1","call_id":"call_1","execution":"server","status":"completed","output":{` +
			`"frames":[{"timestamp_seconds":0,"image_url":"data:image/png;base64,aGVsbG8="},{"timestamp_seconds":1,"image_url":"https://images.example/1.png"}],` +
			`"audio":{"start_seconds":0,"audio_url":"data:audio/pcm;base64,aGVsbG8="}}}`
		shows = `{"type":"video_read_call_output","id":"vrco_1","call_id":"call_1","execution":"server","status":"completed","output":{` +
			`"frames":[{"timestamp_seconds":0,"image_url":` + png + `},{"timestamp_seconds":1,"image_url":"https://images.example/1.png"}],` +
			`"audio":{"start_seconds":0,"audio_url":{"media_type":"audio/pcm","size":5,"sha512":"9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043"}}}}`
		silent = `{"type":"video_read_call_output","call_id":"call_2","execution":"server","status":"completed","output":"data:image/png;base64,aGVsbG8="}`
	)
	for _, test := range []struct{ body, want string }{
		{`{"choices":[{"index":0,"message":{"role":"assistant","content":"Here.","images":[{"type":"image_url","image_url":{"url":"data:image/png;base64,aGVsbG8="}},` + links + `],"audio":{"id":"audio_1","data":"aGVsbG8=","expires_at":1,"transcript":"hello"}}}]}`,
			`{"choices":[{"index":0,"message":{"role":"assistant","content":"Here.","images":[{"type":"image_url","image_url":{"url":` + png + `}},` + links + `],"audio":{"id":"audio_1","data":` + image + `,"expires_at":1,"transcript":"hello"}}}]}`},
		{`{"choices":[{"index":0,"delta":{"images":[{"type":"image_url","image_url":{"url":"data:image/png;base64,aGVsbG8="}}]}},{"index":1,"delta":{"audio":{"data":"aGVsbG8="}}}]}`,
			`{"choices":[{"index":0,"delta":{"images":[{"type":"image_url","image_url":{"url":` + png + `}}]}},{"index":1,"delta":{"audio":{"data":` + image + `}}}]}`},
		// A Responses event that names audio still has its generated image described.
		{`{"type":"response.completed","response":{"audio":null,"output":[` + generated + `]}}`, `{"type":"response.completed","response":{"audio":null,"output":[` + described + `]}}`},
		{`{"choices":[{"index":0,"delta":{"audio":{"transcript":"hel"}}}]}`, `{"choices":[{"index":0,"delta":{"audio":{"transcript":"hel"}}}]}`},
		{`{"output":[` + ran + `,` + empty + `,` + generated + `]}`, `{"output":[` + shown + `,` + empty + `,` + described + `]}`},
		{`{"type":"response.output_item.done","output_index":0,"item":` + ran + `}`, `{"type":"response.output_item.done","output_index":0,"item":` + shown + `}`},
		{`{"type":"response.completed","response":{"output":[` + empty + `,` + ran + `]}}`, `{"type":"response.completed","response":{"output":[` + empty + `,` + shown + `]}}`},
		{`{"type":"response.output_item.done","output_index":0,"item":{"type":"mcp_call","id":"mcp_1","output":[{"type":"output_text","text":"data:"},{"type":"input_image","image_url":"data:image/png;base64,aGVsbG8="}]}}`,
			`{"type":"response.output_item.done","output_index":0,"item":{"type":"mcp_call","id":"mcp_1","output":[{"type":"output_text","text":"data:"},{"type":"input_image","image_url":` + png + `}]}}`},
		{`{"output":[{"type":"mcp_call","id":"mcp_1","output":"data:image/png;base64,aGVsbG8="}]}`, `{"output":[{"type":"mcp_call","id":"mcp_1","output":"data:image/png;base64,aGVsbG8="}]}`},
		// The frames and the audio of a video that OpenAI read, or the text that says why it has none.
		{`{"output":[` + watch + `,` + silent + `]}`, `{"output":[` + shows + `,` + silent + `]}`},
		{`{"type":"response.output_item.done","output_index":1,"item":` + watch + `}`, `{"type":"response.output_item.done","output_index":1,"item":` + shows + `}`},
		{`{"choices":[{"index":0,"message":{"content":"\"images\" and \"audio\"","tool_calls":[{"function":{"name":"draw","arguments":"{\"images\":[\"aGVsbG8=\"]}"}}]}}]}`,
			`{"choices":[{"index":0,"message":{"content":"\"images\" and \"audio\"","tool_calls":[{"function":{"name":"draw","arguments":"{\"images\":[\"aGVsbG8=\"]}"}}]}}]}`},
	} {
		c.Event([]byte(test.body))
		same(t, c.events[len(c.events)-1], test.want)
		c.Response([]byte(test.body))
		same(t, c.response, test.want)
	}

	// An image that is not base64 discards the capture, which no destination then gets.
	failed := e.Diagnostics().Failed
	c.Event([]byte(`{"type":"response.output_item.done","output_index":0,"item":{"type":"image_generation_call","result":"@@@@"}}`))
	if c.Active() || e.Diagnostics().Failed != failed+1 {
		t.Fatalf("capture active %v, diagnostics %+v", c.Active(), e.Diagnostics())
	}
}

// same fails unless got and want are the same JSON.
func same(t *testing.T, got []byte, want string) {
	t.Helper()
	var left, right any
	if err := json.Unmarshal(got, &left); err != nil {
		t.Fatalf("captured %s: %v", got, err)
	}
	if err := json.Unmarshal([]byte(want), &right); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(left, right) {
		t.Fatalf("captured %s, want %s", got, want)
	}
}
