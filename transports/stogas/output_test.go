package stogas

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// outputStart is the position of the provider's event whose output is a stream's first chunk, of
// the one that holds its first token, the model's first reasoning or answer, and of the one that
// holds its first answer token.
type outputStart struct{ chunk, token, answer int }

// never marks a stream without such output.
const never = -1

// clientForm is the interface whose events a client of a recorded stream gets. Only Claude's
// streams reach clients of more than one: a Messages client gets Claude's own events, and the
// others what core makes of them.
type clientForm string

const (
	ownForm      clientForm = ""
	messagesForm clientForm = " (Messages)"
	chatForm     clientForm = " (Chat Completions)"
)

// recordedOutputStart finds where the output of a recorded stream starts, in the form in which
// the gateway gets the provider's events.
func recordedOutputStart(t *testing.T, recorded providerExchange, form clientForm) outputStart {
	t.Helper()
	start := outputStart{never, never, never}
	note := func(event int, kind outputKind) {
		if kind != noOutput && start.chunk == never {
			start.chunk = event
		}
		if kind >= reasoningOutput && start.token == never {
			start.token = event
		}
		if kind == answerOutput && start.answer == never {
			start.answer = event
		}
	}
	observe := func(event int, chunk *schemas.BifrostStreamChunk) { note(event, streamOutput(chunk)) }
	decode := func(data []byte, into any) {
		if err := sonic.Unmarshal(data, into); err != nil {
			t.Fatalf("%s: decode %s: %v", recorded.Name, data, err)
		}
	}
	refused := func(err *schemas.BifrostError) {
		if err != nil {
			t.Fatalf("%s: %s", recorded.Name, err.GetErrorString())
		}
	}
	path := recorded.Request.Path
	switch {
	case strings.HasSuffix(path, "/messages"):
		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		anthropic.SetOpenAIReasoning(ctx)
		chat, responses, sequence := anthropic.NewAnthropicStreamState(), anthropic.AcquireAnthropicResponsesStreamState(), 0
		for index, data := range recorded.Response.Events {
			event := &anthropic.AnthropicStreamEvent{}
			decode(data, event)
			if form == chatForm {
				chunk, err, _ := event.ToBifrostChatCompletionStream(ctx, "", chat)
				refused(err)
				if chunk != nil {
					observe(index, &schemas.BifrostStreamChunk{BifrostChatResponse: chunk})
				}
				continue
			}
			chunks, err, _ := event.ToBifrostResponsesStream(ctx, sequence, responses)
			refused(err)
			if len(chunks) == 0 && form == messagesForm {
				chunks = []*schemas.BifrostResponsesStreamResponse{{
					Type: schemas.ResponsesStreamResponseTypeProviderRawEvent, ExtraFields: schemas.BifrostResponseExtraFields{RawResponse: string(data)},
				}}
			}
			for _, chunk := range chunks {
				observe(index, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: chunk})
			}
			sequence += len(chunks)
		}
	case strings.Contains(path, ":streamGenerateContent"):
		// The gateway reads the calls of Gemini's own tools, which core leaves out, from the event itself.
		state, err := resolveGoogleState(t, geminiResponsesPath, geminiStreamRequest(t, recorded))
		if err != nil {
			t.Fatalf("%s: %v", recorded.Name, err)
		}
		stream := gemini.NewGeminiStreamState()
		for index, data := range recorded.Response.Events {
			if gjson.GetBytes(data, "error").Exists() {
				break // Google broke the stream off.
			}
			reply := &gemini.GenerateContentResponse{}
			decode(data, reply)
			chunks, failed, _ := reply.ToBifrostChatCompletionStream(stream)
			refused(failed)
			for at, chunk := range chunks {
				if at == len(chunks)-1 {
					chunk.ExtraFields.RawResponse = string(data)
				}
				own := &schemas.BifrostStreamChunk{BifrostChatResponse: chunk}
				if err := state.Adapter.IngestChunk(state, own); err != nil {
					t.Fatalf("%s: %v", recorded.Name, err)
				}
				note(index, max(streamOutput(own), state.unsentOutput))
				state.unsentOutput = noOutput
			}
		}
	case strings.HasSuffix(path, "/chat/completions"):
		for index, data := range recorded.Response.Events {
			chunk := &schemas.BifrostChatResponse{}
			decode(data, chunk)
			observe(index, &schemas.BifrostStreamChunk{BifrostChatResponse: chunk})
		}
	default:
		for index, event := range recorded.responsesStream(t) {
			observe(index, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: event})
		}
	}
	return start
}

// TestOutputStartsWhereProvidersSendIt replays every recorded provider stream and checks at which
// event its output starts. The positions were read from the recorded events by hand, so a stream
// recorded later fails here until someone reads where its output starts.
func TestOutputStartsWhereProvidersSendIt(t *testing.T) {
	catalogtest.UseFallback(t)
	want := map[string]outputStart{
		// Claude names the tool in the event that starts a call, and its first text or input comes
		// later, after an empty one.
		"anthropic/bash-and-text-editor: a forced bash call, streamed":                    {1, 1, 1},
		"anthropic/bash-and-text-editor: a forced text editor call, streamed":             {1, 1, 1},
		"anthropic/eager-input-streaming: stream":                                         {1, 1, 1},
		"anthropic/eager-input-streaming: stream of a strict tool":                        {1, 1, 1},
		"anthropic/eager-input-streaming: stream cut inside the call":                     {1, 1, 1},
		"anthropic/mcp-connector: call streamed":                                          {1, 1, 1},
		"anthropic/server-tool-results: two web fetches at once, streamed":                {1, 1, 1},
		"anthropic/server-tool-results: web fetch outside the tool domains, streamed":     {1, 1, 1},
		"anthropic/server-tool-results: web fetch beside a client tool, streamed":         {1, 1, 1},
		"anthropic/server-tool-results: two web fetches beside a client tool, streamed":   {1, 1, 1},
		"anthropic/server-tool-results: web search beside a client tool, streamed":        {1, 1, 1},
		"anthropic/server-tool-results: web fetch cut at the output limit, streamed":      {1, 1, 1},
		"anthropic/server-tool-results: web search cut at the output limit, streamed":     {1, 1, 1},
		"anthropic/server-tool-results: code execution cut at the output limit, streamed": {1, 1, 1},
		"anthropic/server-tool-results: MCP cut at the output limit, streamed":            {1, 1, 1},
		"anthropic/server-tool-results: code run, streamed":                               {1, 1, 1},
		"anthropic/server-tool-results: web fetch result sent back, streamed":             {3, 3, 3},
		"anthropic/service-tiers: auto streamed":                                          {3, 3, 3},
		"anthropic/tool-choice: a client tool beside another, streamed":                   {1, 1, 1},
		"anthropic/tool-choice: web fetch before a client tool, streamed":                 {1, 1, 1},
		"anthropic/tool-search: a reference to the deferred tool, streamed":               {1, 1, 1},
		"anthropic/web-fetch-call-replay: fetch streamed":                                 {1, 1, 1},
		"anthropic/web-search-call-replay: search streamed":                               {1, 1, 1},
		"anthropic/web-search-dynamic-filtering: filtered streamed":                       {1, 1, 1},
		"aws/eager-input-streaming: stream":                                               {1, 1, 1},
		"aws/eager-input-streaming: stream of a strict tool":                              {1, 1, 1},
		"aws/eager-input-streaming: stream cut inside the call":                           {1, 1, 1},
		"anthropic/eager-input-streaming: stream (Chat Completions)":                      {1, 1, 1},
		"anthropic/eager-input-streaming: stream of a strict tool (Chat Completions)":     {1, 1, 1},
		"anthropic/eager-input-streaming: stream cut inside the call (Chat Completions)":  {1, 1, 1},
		"anthropic/service-tiers: auto streamed (Chat Completions)":                       {3, 3, 3},
		"aws/eager-input-streaming: stream (Chat Completions)":                            {1, 1, 1},
		"aws/eager-input-streaming: stream of a strict tool (Chat Completions)":           {1, 1, 1},
		"aws/eager-input-streaming: stream cut inside the call (Chat Completions)":        {1, 1, 1},
		"azure/bash-and-text-editor: a forced bash call, streamed":                        {1, 1, 1},
		"azure/bash-and-text-editor: a forced text editor call, streamed":                 {1, 1, 1},
		"azure/eager-input-streaming: stream":                                             {1, 1, 1},
		"azure/eager-input-streaming: stream of a strict tool":                            {1, 1, 1},
		"azure/eager-input-streaming: stream cut inside the call":                         {1, 1, 1},
		"azure/eager-input-streaming: stream (Chat Completions)":                          {1, 1, 1},
		"azure/eager-input-streaming: stream of a strict tool (Chat Completions)":         {1, 1, 1},
		"azure/eager-input-streaming: stream cut inside the call (Chat Completions)":      {1, 1, 1},
		// The tools that an MCP server lists are no output of the model.
		"anthropic/mcp-tool-listing: listing streamed": {1, 3, 3},
		// A call that waited in Claude's last reply opens this one with its result, which the client
		// has once its block ends. The model's own output follows.
		"anthropic/server-tool-results: web fetch run, streamed":            {2, 8, 8},
		"anthropic/server-tool-results: two web fetches run, streamed":      {2, 10, 10},
		"anthropic/server-tool-results: cut web search sent back, streamed": {2, never, never},
		// Thinking that the reply leaves out is its signature alone, which a Responses item holds
		// once its block ends. A Messages client gets it as Claude sends it.
		"anthropic/prompt-cache-lifetimes: read again streamed": {5, never, never},
		// The titles of Claude's thinking stream as the thinking's text, after an empty one.
		"anthropic/thinking-titles: with the beta":                                      {4, 4, 8},
		"anthropic/prompt-cache-lifetimes: read again streamed (Messages)":              {4, never, never},
		"anthropic/prompt-cache-lifetimes: read again streamed (Chat Completions)":      {4, never, never},
		"anthropic/server-tool-results: code beside a client tool, streamed":            {5, 6, 6},
		"anthropic/server-tool-results: code beside a client tool, streamed (Messages)": {4, 6, 6},
		"anthropic/web-dynamic-filtering: filtered streamed":                            {5, 6, 6},
		"anthropic/web-dynamic-filtering: filtered streamed (Messages)":                 {4, 6, 6},

		// A Chat stream starts with its role. Some models on Amazon Bedrock send empty chunks while
		// they reason or write a call, and Nemotron a line break.
		"aws/chat-completions-in-region-fields: openai.gpt-oss-120b-1:0 streamed tool call":                                                          {4, 4, 4},
		"aws/chat-completions-in-region-fields: deepseek.v3.2 streamed tool call":                                                                    {1, 1, 1},
		"aws/chat-completions-in-region-fields: qwen.qwen3-32b-v1:0 streamed tool call":                                                              {3, 3, 3},
		"aws/chat-completions-in-region-fields: nvidia.nemotron-super-3-120b streamed tool call":                                                     {1, 1, 1},
		"aws/chat-completions-in-region-fields: mistral.mistral-large-3-675b-instruct streamed tool call":                                            {3, 3, 3},
		"aws/chat-completions-in-region-reasoning: openai.gpt-oss-120b-1:0 stream at high":                                                           {4, 4, 4},
		"aws/chat-completions-in-region-reasoning: deepseek.v3.2 stream at high":                                                                     {1, 1, 1},
		"aws/chat-completions-in-region-reasoning: qwen.qwen3-32b-v1:0 stream at high":                                                               {2, 2, 2},
		"aws/chat-completions-in-region-reasoning: nvidia.nemotron-super-3-120b stream at high":                                                      {1, 1, 1},
		"aws/chat-completions-in-region-reasoning: mistral.mistral-large-3-675b-instruct stream at high":                                             {1, 1, 1},
		"chutes/tool-choice: Gemma 4, streamed":                                                                                                      {1, 1, 1},
		"google-cloud/chat-completions-fields: deepseek-ai/deepseek-v4.1-flash-1017-maas streamed tool call":                                         {1, 1, 1},
		"google-cloud/chat-completions-fields: google/gemma-4-26b-a4b-it-maas streamed tool call":                                                    {1, 1, 1},
		"google-cloud/chat-completions-fields: deepseek-ai/deepseek-v4.1-flash-1017-maas five cities streamed with parallel_tool_calls false, run 1": {1, 1, 1},
		"google-cloud/chat-completions-fields: google/gemma-4-26b-a4b-it-maas five cities streamed with parallel_tool_calls false, run 1":            {1, 1, 1},
		"google-cloud/chat-completions-grok: xai/grok-4.20-non-reasoning parallel calls in a stream":                                                 {0, 0, 0},
		"google-cloud/chat-completions-grok: xai/grok-4.20-reasoning parallel calls in a stream":                                                     {0, 0, 0},
		"google-cloud/chat-completions-grok-4: xai/grok-4.6 parallel calls in a stream":                                                              {0, 0, 0},
		"google-cloud/chat-completions-grok-4: xai/grok-4.7 parallel calls in a stream":                                                              {0, 0, 0},
		"google-cloud/chat-completions-call-indexes: openai/gpt-oss-120b-maas the second function, streamed":                                         {1, 1, 11},
		"google-cloud/chat-completions-call-indexes: openai/gpt-oss-120b-maas both functions, streamed":                                              {1, 1, 22},
		"google-cloud/chat-completions-call-indexes: openai/gpt-oss-120b-maas one function twice, streamed":                                          {1, 1, 13},
		"google-cloud/chat-completions-call-indexes: google/gemma-4-26b-a4b-it-maas the second function, streamed":                                   {1, 1, 1},
		"google-cloud/chat-completions-call-indexes: google/gemma-4-26b-a4b-it-maas both functions, streamed":                                        {1, 1, 1},
		"google-cloud/chat-completions-call-indexes: google/gemma-4-26b-a4b-it-maas one function twice, streamed":                                    {1, 1, 1},
		"google-cloud/chat-completions-call-indexes: deepseek-ai/deepseek-v4.1-flash-1017-maas the second function, streamed":                        {1, 1, 1},
		"google-cloud/chat-completions-call-indexes: deepseek-ai/deepseek-v4.1-flash-1017-maas both functions, streamed":                             {1, 1, 1},
		"google-cloud/chat-completions-call-indexes: deepseek-ai/deepseek-v4.1-flash-1017-maas one function twice, streamed":                         {1, 1, 1},
		"google-cloud/chat-completions-call-indexes: zai-org/glm-5.2-maas the second function, streamed":                                             {1, 1, 1},
		"google-cloud/chat-completions-call-indexes: zai-org/glm-5.2-maas both functions, streamed":                                                  {1, 1, 1},
		"google-cloud/chat-completions-call-indexes: zai-org/glm-5.2-maas one function twice, streamed":                                              {1, 1, 1},
		"openai/json-answers-beside-functions: google-cloud openai/gpt-oss-120b-maas: a result, a function, streamed":                                {1, 1, 24},
		"openai/json-answers-beside-functions: google-cloud google/gemma-4-26b-a4b-it-maas: a result, a function, streamed":                          {1, 1, 1},
		"openai/json-answers-beside-functions: google-cloud deepseek-ai/deepseek-v4.1-flash-1017-maas: a result, a function, streamed":               {1, 1, 1},
		"openai/json-answers-beside-functions: google-cloud zai-org/glm-5.2-maas: a result, a function, streamed":                                    {1, 1, 1},
		"openai/json-answers-beside-functions: google-cloud xai/grok-4.7: a result, a function, streamed":                                            {0, 0, 2},
		"openai/json-answers-beside-functions: azure grok-4.7: a result, a function, streamed":                                                       {0, 0, 0},
		"openai/json-answers-beside-functions: azure kimi-k3.1-pro: a result, a function, streamed":                                                  {1, 1, 11},
		"openai/json-answers-beside-functions: azure mistral-large-3: a result, a function, streamed":                                                {1, 1, 1},
		"openai/json-answers-beside-functions: azure mistral-large-4: a result, a function, streamed":                                                {2, 2, 14},
		"openai/json-answers-beside-functions: azure mistral-medium-3-5: a result, a function, streamed":                                             {1, 1, 1},
		"openai/json-answers-beside-functions: chutes Qwen/Qwen3.6-27B-TEE: a result, a function, streamed":                                          {1, 1, 1},
		"openai/undeclared-calls: google/gemma-4-26b-a4b-it-maas on Agent Platform: a function that is gone, streamed":                               {1, 1, 1},
		"openai/undeclared-calls: deepseek-ai/deepseek-v4.1-flash-1017-maas on Agent Platform: a function that is gone, streamed":                    {1, 1, 1},
		"openai/undeclared-calls: zai-org/glm-5.2-maas on Agent Platform: a function that is gone, streamed":                                         {1, 1, 1},
		"openai/undeclared-calls: mistral-large-4 on Azure: a function that is gone, streamed":                                                       {2, 2, 11},
		"azure/mistral-content-parts: mistral-large-4 sources, streamed":                                                                             {2, 2, 102},
		"azure/mistral-content-parts: mistral-large-4 low, streamed":                                                                                 {2, 2, 19},
		"azure/mistral-content-parts: mistral-large-4 high, streamed":                                                                                {2, 2, 13},
		"azure/mistral-content-parts: mistral-medium-3-5 sources, streamed":                                                                          {1, 1, 1},
		"azure/mistral-content-parts: mistral-large-3 sources, streamed":                                                                             {1, 1, 1},
		"openai/search-models-chat: stream":                 {0, 0, 0},
		"openai/tool-call-cut-at-output-limit: chat stream": {0, 0, 0},
		"openai/custom-tools: openai chat stream":           {0, 0, 0},
		"openai/custom-tools: azure chat stream":            {1, 1, 1},
		// Models that stream readable reasoning send it before the answer or the call. DeepSeek V4
		// Pro on Chutes sends its role with its first reasoning.
		"aws/chat-completions-stream: stream with usage":                                            {1, 1, 46},
		"chutes/tool-choice: Ergo, streamed":                                                        {1, 1, 20},
		"chutes/stream-usage: tencent/Hy4":                                                          {1, 1, 25},
		"chutes/stream-usage: deepseek-ai/DeepSeek-V4.1-Flash-1017":                                 {1, 1, 8},
		"chutes/stream-usage: zai-org/GLM-5.2-Fast":                                                 {1, 1, 11},
		"chutes/stream-usage: zai-org/GLM-5.3":                                                      {1, 1, 9},
		"chutes/stream-usage: moonshotai/Kimi-K2.7-Code":                                            {1, 1, 6},
		"chutes/stream-usage: Qwen/Qwen3.8-2.4T-A95B":                                               {1, 1, 16},
		"chutes/stream-usage: Qwen/Qwen3.8-Max-0902":                                                {1, 1, 16},
		"google-cloud/chat-completions-fields: openai/gpt-oss-120b-maas streamed tool call":         {1, 1, 18},
		"google-cloud/chat-completions-fields: zai-org/glm-5.2-maas streamed tool call":             {1, 1, 9},
		"google-cloud/chat-completions-reasoning: openai/gpt-oss-120b-maas stream":                  {1, 1, 29},
		"google-cloud/chat-completions-reasoning: google/gemma-4-26b-a4b-it-maas stream":            {1, 1, 493},
		"google-cloud/chat-completions-reasoning: deepseek-ai/deepseek-v4.1-flash-1017-maas stream": {1, 1, 27},
		"google-cloud/chat-completions-reasoning: zai-org/glm-5.2-maas stream":                      {1, 1, 109},
		"chutes/stream-usage: deepseek-ai/DeepSeek-V4-Pro-0813":                                     {0, 0, 18},

		// Gemini sends no event before its first text, thought or call, also of a tool of its own.
		"google-ai-studio/generate-content-code-execution: a stream":                                                                         {0, 0, 0},
		"google-ai-studio/generate-content-code-execution: fences in the code and its output":                                                {0, 0, 0},
		"google-ai-studio/generate-content-code-execution: a drawing in a stream":                                                            {0, 0, 0},
		"google-ai-studio/generate-content-code-execution: an answer in JSON in a stream":                                                    {0, 0, 0},
		"google-ai-studio/generate-content-models: gemini-3.1-flash-lite: the results in a stream, for JSON":                                 {0, 0, 0},
		"google-ai-studio/generate-content-models: gemini-3.5-flash-lite: the results in a stream, for JSON":                                 {0, 0, 0},
		"google-ai-studio/generate-content-models: gemini-3.6-flash: the results in a stream, for JSON":                                      {0, 0, 0},
		"google-ai-studio/generate-content-models: gemini-3.8-flash: the results in a stream, for JSON":                                      {0, 0, 0},
		"google-ai-studio/generate-content-models: gemini-4-hydrogen: the results in a stream, for JSON":                                     {0, 0, 0},
		"google-ai-studio/generate-content-models: gemini-helium: the results in a stream, for JSON":                                         {0, 0, 0},
		"google-ai-studio/generate-content-request-fields: gemini-3.5-flash-lite: a limit of 64 in a stream":                                 {0, 0, 0},
		"google-ai-studio/generate-content-quotes: a withheld quote in a stream":                                                             {0, 0, 0},
		"google-ai-studio/generate-content-quotes: a quoted poem in a stream":                                                                {0, 0, 0},
		"google-ai-studio/generate-content-quotes: quoted code after wide characters in a stream":                                            {0, 0, 0},
		"google-ai-studio/generate-content-tool-combination: URL context beside a function in a stream":                                      {0, 0, 0},
		"google-ai-studio/generate-content-url-context: three pages in a stream":                                                             {0, 0, 0},
		"google-cloud/generate-content-built-in-tools: Google Search in a stream":                                                            {0, 0, 0},
		"google-cloud/generate-content-built-in-tools: URL context in a stream":                                                              {0, 0, 0},
		"google-cloud/generate-content-cache-control: gemini-3.1-flash-lite: cache writes off in a stream":                                   {0, 0, 0},
		"google-cloud/generate-content-code-execution: a stream":                                                                             {0, 0, 0},
		"google-cloud/generate-content-code-execution: fences in the code and its output":                                                    {0, 0, 0},
		"google-cloud/generate-content-code-execution: a drawing in a stream":                                                                {0, 0, 0},
		"google-cloud/generate-content-code-execution: an answer in JSON in a stream":                                                        {0, 0, 0},
		"google-cloud/generate-content-code-sent-back: an answer that ran code, streamed":                                                    {0, 0, 0},
		"google-cloud/generate-content-grounding-tools: Web Grounding for Enterprise in a stream":                                            {0, 0, 0},
		"google-cloud/generate-content-quotes: a withheld quote in a stream":                                                                 {0, 0, 0},
		"google-cloud/generate-content-quotes: a quoted poem in a stream":                                                                    {0, 0, 0},
		"google-cloud/generate-content-quotes: quoted code after wide characters in a stream":                                                {0, 0, 0},
		"google-cloud/generate-content-several-searches: one search after another in a stream":                                               {0, 0, 0},
		"google-cloud/generate-content-tool-combination: URL context beside a function in a stream":                                          {0, 0, 0},
		"openai/undeclared-calls: gemini on Agent Platform: a function that is gone, streamed":                                               {0, 0, 0},
		"google-ai-studio/generate-content-undeclared-calls: a function that is gone, streamed":                                              {0, 0, 0},
		"google-ai-studio/generate-content-undeclared-calls: a function that is gone, streamed, and told so":                                 {0, 0, 0},
		"google-ai-studio/generate-content-undeclared-calls: no tool at all, streamed":                                                       {0, 0, 0},
		"google-cloud/generate-content-url-context: three pages in a stream":                                                                 {0, 0, 0},
		"google-cloud/generate-content-answers-beside-functions: gemini-3.1-flash-lite: a stream of an answer after a result, by a function": {0, 0, 0},
		"google-cloud/generate-content-answers-beside-functions: gemini-3.1-flash-lite: arguments in a stream":                               {0, 0, 0},
		"google-cloud/generate-content-answers-beside-functions: gemini-3.1-flash-lite: arguments with numbers in a stream":                  {0, 0, 0},
		"google-cloud/generate-content-answers-beside-functions: gemini-3.8-flash: a stream of an answer after a result, by a function":      {0, 0, 0},
		"google-cloud/generate-content-answers-beside-functions: gemini-3.8-flash: arguments in a stream":                                    {0, 0, 0},
		"google-cloud/generate-content-answers-beside-functions: gemini-3.8-flash: arguments with numbers in a stream":                       {0, 0, 0},
		// Nor does it before an object. The client gets one that Gemini writes as a text in one piece, later.
		"google-cloud/generate-content-objects: gemini-3.1-flash-lite: a stream of an answer: an object":                   {0, 0, 0},
		"google-cloud/generate-content-objects: gemini-3.1-flash-lite: a stream of an answer: an object, rewritten":        {0, 0, 0},
		"google-cloud/generate-content-objects: gemini-3.1-flash-lite: a stream of an optional call: an object":            {0, 0, 0},
		"google-cloud/generate-content-objects: gemini-3.1-flash-lite: a stream of an optional call: an object, rewritten": {0, 0, 0},
		"google-cloud/generate-content-objects: gemini-3.8-flash: a stream of an answer: an object":                        {0, 0, 0},
		"google-cloud/generate-content-objects: gemini-3.8-flash: a stream of an answer: an object, rewritten":             {0, 0, 0},
		"google-cloud/generate-content-objects: gemini-3.8-flash: a stream of an optional call: an object":                 {0, 0, 0},
		"google-cloud/generate-content-objects: gemini-3.8-flash: a stream of an optional call: an object, rewritten":      {0, 0, 0},
		// A call of Google Maps or of a data store has no item that a client could get, so its reply
		// starts with the text.
		"google-cloud/generate-content-data-store: a data store in a stream":                    {2, 2, 2},
		"google-cloud/generate-content-grounding-tools: Grounding with Google Maps in a stream": {2, 2, 2},
		// A thought summary comes before the answer. The output limit cut the reply with session_id
		// while the model was still thinking.
		"google-cloud/generate-content-stream: stream with thought summaries":                     {0, 0, 1},
		"google-cloud/generate-content-session-id: gemini-3.1-flash-lite: session_id in a stream": {0, 0, never},
		// Google ended this one at its deadline, while the model was still thinking.
		"google-ai-studio/generate-content-server-timeout: google-ai-studio, standard: 20 seconds, streamed": {0, 0, never},
		"google-ai-studio/generate-content-server-timeout: google-cloud, standard: 1 seconds, streamed":      {0, 0, 0},
		// Gemini could not write its call, and gave nothing.
		"google-ai-studio/generate-content-malformed-calls: a stream": {never, never, never},
		"google-cloud/generate-content-malformed-calls: a stream":     {never, never, never},

		// A Responses stream starts with response.created and response.in_progress. The event that
		// starts a hosted tool's call is the first output, although its query, its results or its
		// image come only after the tool has run.
		"openai/agent-messages: openai: a marked argument in a stream":  {2, 2, 2},
		"openai/agent-messages: azure: a marked argument in a stream":   {2, 2, 2},
		"openai/code-interpreter: a streamed run":                       {2, 2, 2},
		"openai/computer-use: a streamed call":                          {2, 2, 2},
		"openai/file-search: a streamed search":                         {2, 2, 2},
		"openai/hosted-shell: a streamed hosted run":                    {2, 2, 2},
		"openai/image-generation: a streamed image":                     {2, 2, 2},
		"openai/shell-and-apply-patch: shell stream":                    {2, 2, 2},
		"openai/shell-and-apply-patch: patch stream":                    {2, 2, 2},
		"openai/shell-and-apply-patch: patch delete stream":             {2, 2, 2},
		"openai/tool-call-cut-at-output-limit: responses stream":        {2, 2, 2},
		"openai/tool-search: client search stream":                      {2, 2, 2},
		"openai/tool-search: hosted search stream":                      {2, 2, 2},
		"azure/tool-search: client search stream":                       {2, 2, 2},
		"azure/tool-search: hosted search stream":                       {2, 2, 2},
		"azure/provisioned: responses stream":                           {4, 4, 4},
		"openai/image-context-compression: gpt-6-luna enabled streamed": {4, 4, 4},
		// A prewarm generates nothing.
		"openai/prompt-cache-prewarm: prewarm streamed for 12 hours": {never, never, never},
		// A compaction is encrypted content, which counts from the event that ends its item, as a
		// reasoning item's does. A reply to a trigger holds nothing else.
		"openai/context-compaction: compaction above the threshold streamed": {3, 6, 6},
		"openai/context-compaction: compaction trigger streamed":             {4, never, never},
		// The settings that follow a compaction are no output of the model.
		"openai/configuration-update: automatic compaction streamed": {3, 8, 8},
		// The listing of an MCP server's tools ends before the model calls a tool.
		"openai/mcp-deferred: deferred server stream":                             {5, 6, 6},
		"azure/mcp-deferred: deferred server stream":                              {5, 6, 6},
		"openai/named-tool-choice: openai MCP server before a function, streamed": {5, 6, 6},
		// The event that ends a reasoning item holds its encrypted reasoning. OpenAI and Azure put
		// some into the event that starts the item too, before the model has reasoned.
		"openai/encrypted-reasoning-stream: stream":                       {3, 4, 4},
		"google-cloud/responses-fields: muse-ember-1.1 stream_options":    {3, 6, 6},
		"google-cloud/responses-tools: muse-ember-1.1 stream with a call": {3, 6, 6},
		// A reasoning summary streams before the call that follows it.
		"openai/reasoning-summary-stream: openai stream": {4, 4, 91},
		"openai/reasoning-summary-stream: azure stream":  {4, 4, 84},
	}
	for id, exchanges := range providerCaptures(t) {
		for _, recorded := range exchanges {
			if len(recorded.Response.Events) == 0 {
				continue
			}
			name := id + ": " + recorded.Name
			own, listed := want[name]
			if !listed {
				t.Errorf("%s is new: read where its output starts and add it", name)
				continue
			}
			delete(want, name)
			forms := map[clientForm]outputStart{ownForm: own}
			if strings.HasSuffix(recorded.Request.Path, "/messages") {
				forms[messagesForm] = own
			}
			for _, form := range []clientForm{messagesForm, chatForm} {
				if start, listed := want[name+string(form)]; listed {
					forms[form] = start
					delete(want, name+string(form))
				}
			}
			for form, start := range forms {
				if got := recordedOutputStart(t, recorded, form); got != start {
					t.Errorf("%s%s: the first chunk, token and answer token are at events %v, want %v", name, form, got, start)
				}
			}
		}
	}
	for name := range want {
		t.Errorf("%s is no recorded stream", name)
	}
}

// TestStreamStartingHoldsUntilOutputOrTheEnd checks which chunks a call that stops itself holds, so
// that another call can follow it: those before its first output that do not end the stream.
func TestStreamStartingHoldsUntilOutputOrTheEnd(t *testing.T) {
	event := func(event schemas.BifrostResponsesStreamResponse) *schemas.BifrostStreamChunk {
		return &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &event}
	}
	chat := func(choices ...schemas.BifrostResponseChoice) *schemas.BifrostStreamChunk {
		return &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{Choices: choices}}
	}
	delta := func(delta schemas.ChatStreamResponseChoiceDelta) schemas.BifrostResponseChoice {
		return schemas.BifrostResponseChoice{ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &delta}}
	}
	sealed := &schemas.ResponsesMessage{
		Type: schemas.Ptr(schemas.ResponsesMessageTypeReasoning), ResponsesReasoning: &schemas.ResponsesReasoning{EncryptedContent: schemas.Ptr("sealed")},
	}
	gemini := func(parts string) *schemas.BifrostStreamChunk {
		chunk := chat(delta(schemas.ChatStreamResponseChoiceDelta{}))
		chunk.BifrostChatResponse.ExtraFields.RawResponse = geminiEvent(geminiCandidate("", parts))
		return chunk
	}
	empty := &schemas.BifrostResponsesResponse{}
	for name, chunk := range map[string]*schemas.BifrostStreamChunk{
		"a response's start":    event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCreated, Response: empty}),
		"a reasoning's start":   event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemAdded, Item: sealed}),
		"a ping":                event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypePing}),
		"Claude's empty update": event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeProviderRawEvent, ExtraFields: schemas.BifrostResponseExtraFields{RawResponse: `{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":""}}`}}),
		"a role":                chat(delta(schemas.ChatStreamResponseChoiceDelta{Role: schemas.Ptr("assistant"), Content: schemas.Ptr("")})),
		"no choice":             chat(),
		"Gemini's empty text":   gemini(`{"text":""}`),
	} {
		if !StreamStarting(chunk) {
			t.Errorf("%s ends the wait for output", name)
		}
	}
	for name, chunk := range map[string]*schemas.BifrostStreamChunk{
		"nothing":                 nil,
		"an error":                {BifrostError: &schemas.BifrostError{}},
		"text":                    event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, Delta: schemas.Ptr("Hi")}),
		"encrypted reasoning":     event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemDone, Item: sealed}),
		"a tool call's start":     event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemAdded, Item: &schemas.ResponsesMessage{Type: schemas.Ptr(schemas.ResponsesMessageTypeWebSearchCall)}}),
		"an empty response":       event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCompleted, Response: empty}),
		"a response that was cut": event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeIncomplete, Response: empty}),
		"a failed response":       event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeFailed, Response: empty}),
		"Chat text":               chat(delta(schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("Hi")})),
		"a finish reason":         chat(schemas.BifrostResponseChoice{FinishReason: schemas.Ptr("length")}),
		"Gemini's own tool":       gemini(`{"toolCall":{"toolType":"GOOGLE_SEARCH_WEB","args":{"queries":["a"]},"id":"call_1"}}`),
	} {
		if StreamStarting(chunk) {
			t.Errorf("%s waits for output", name)
		}
	}
}

// TestHeldClaudeEventsAreOutput checks the events of Claude that core keeps for a later event. A
// Messages client gets each one at once, so the output idle limit of its policy starts again.
func TestHeldClaudeEventsAreOutput(t *testing.T) {
	for raw, want := range map[string]outputKind{
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"query"}}`:                                                                                                                     answerOutput,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":""}}`:                                                                                                                             noOutput,
		`{"type":"content_block_delta","index":0,"delta":{"type":"compaction_delta","content":"The user asked"}}`:                                                                                                                    reasoningOutput,
		`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":""}}`:                                                                                                                                   noOutput,
		`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"CAQS"}}`:                                                                                                                             otherOutput,
		`{"type":"content_block_delta","index":2,"delta":{"type":"citations_delta","citation":{"type":"web_search_result_location","cited_text":"Go 1.27","url":"https://go.dev/dl/","title":"Downloads","encrypted_index":"E"}}}`:   otherOutput,
		`{"type":"content_block_start","index":3,"content_block":{"type":"code_execution_tool_result","tool_use_id":"srvtoolu_1","content":{"type":"code_execution_result","stdout":"4","stderr":"","return_code":0,"content":[]}}}`: otherOutput,
		`{"type":"content_block_start","index":1,"content_block":{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{}}}`:                                                                                       answerOutput,
		`{"type":"content_block_start","index":1,"content_block":{"type":"mcp_tool_use","id":"mcptoolu_1","name":"search","server_name":"docs","input":{}}}`:                                                                         answerOutput,
		`{"type":"content_block_start","index":0,"content_block":{"type":"redacted_thinking","data":"EmwKAhgB"}}`:                                                                                                                    otherOutput,
		`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`:                                                                                                                  noOutput,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`:                                                                                                                                         noOutput,
		`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Let me"}}`:                                                                                                                             reasoningOutput,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi"}}`:                                                                                                                                         answerOutput,
		`{"type":"content_block_start","index":0,"content_block":{"type":"compaction","content":""}}`:                                                                                                                                noOutput,
		`{"type":"content_block_stop","index":0}`: noOutput,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":15}}`: noOutput,
		`{"type":"ping"}`: noOutput,
		``:                noOutput,
	} {
		event := &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeProviderRawEvent}
		event.ExtraFields.RawResponse = raw
		if got := responsesEventOutput(event); got != want {
			t.Errorf("%s is output of kind %d, want %d", raw, got, want)
		}
	}
	if got := responsesEventOutput(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeProviderRawEvent}); got != noOutput {
		t.Errorf("an event without Claude's is output of kind %d", got)
	}
}

// filled is a value of a type with something in each of its fields, which shows what one field of
// a reply's part is worth when it is the only one that has a value.
func filled(kind reflect.Type, depth int) reflect.Value {
	value := reflect.New(kind).Elem()
	if depth == 0 {
		return value
	}
	switch kind.Kind() {
	case reflect.Pointer:
		value.Set(reflect.New(kind.Elem()))
		value.Elem().Set(filled(kind.Elem(), depth-1))
	case reflect.Struct:
		for index := range kind.NumField() {
			if kind.Field(index).IsExported() {
				value.Field(index).Set(filled(kind.Field(index).Type, depth-1))
			}
		}
	case reflect.Slice:
		if kind.Elem().Kind() == reflect.Uint8 {
			value.SetBytes([]byte(`["x"]`))
			break
		}
		value = reflect.Append(value, filled(kind.Elem(), depth-1))
	case reflect.Map:
		value.Set(reflect.MakeMap(kind))
		value.SetMapIndex(filled(kind.Key(), depth-1), filled(kind.Elem(), depth-1))
	case reflect.String:
		value.SetString("x")
	case reflect.Bool:
		value.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		value.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		value.SetUint(1)
	case reflect.Float32, reflect.Float64:
		value.SetFloat(1)
	}
	return value
}

// checkFields sets each field of a part alone and checks which kind of output it is. A field that
// core adds fails here until someone decides whether it is output.
func checkFields[T any](t *testing.T, kind func(*T) outputKind, answer, reasoning, other, none string) {
	t.Helper()
	part, want := reflect.TypeFor[T](), map[string]outputKind{}
	for output, names := range map[outputKind]string{answerOutput: answer, reasoningOutput: reasoning, otherOutput: other, noOutput: none} {
		for name := range strings.FieldsSeq(names) {
			want[name] = output
		}
	}
	for index := range part.NumField() {
		field := part.Field(index)
		if !field.IsExported() {
			continue
		}
		output, listed := want[field.Name]
		delete(want, field.Name)
		if !listed {
			t.Errorf("%s.%s is new: decide whether it is output", part.Name(), field.Name)
			continue
		}
		value := new(T)
		reflect.ValueOf(value).Elem().Field(index).Set(filled(field.Type, 10))
		if got := kind(value); got != output {
			t.Errorf("%s.%s is output of kind %d, want %d", part.Name(), field.Name, got, output)
		}
	}
	for name := range want {
		t.Errorf("%s has no field %s", part.Name(), name)
	}
	if got := kind(new(T)); got != noOutput {
		t.Errorf("an empty %s is output of kind %d", part.Name(), got)
	}
}

// TestEveryFieldOfAReplyIsOutputOrNot names each field that a provider's reply can have. The last
// list of a part also holds the fields that the checks of a reply refuse or remove, or that no
// request the gateway takes asks for: Chat audio and Azure's search context, and the images, files,
// signatures and encrypted parts inside a message.
func TestEveryFieldOfAReplyIsOutputOrNot(t *testing.T) {
	checkFields(t, responsesEventOutput,
		"Response Item Part Delta Text Refusal Arguments Input Command Diff Code PartialImageB64", "",
		"Output ShellOutputDelta Annotation",
		`Type SequenceNumber OutputIndex SummaryIndex ContentIndex ItemID Signature Obfuscation LogProbs
		CommandIndex PartialImageIndex PartialImageBackground PartialImageOutputFormat PartialImageQuality
		PartialImageSize AnnotationIndex Error Message Param EventID ExtraFields SafeguardResults
		SearchResults Videos Citations`)
	checkFields(t, responsesBlockOutput,
		"Text ResponsesOutputMessageContentRefusal", "ResponsesOutputMessageContentCompaction", "",
		`Type FileID Signature ToolName EncryptedContent ResponsesInputMessageContentBlockImage
		ResponsesInputMessageContentBlockFile Audio AudioURL AudioFormat ResponsesOutputMessageContentText
		ResponsesOutputMessageContentRenderedContent ResponsesOutputMessageContentFallback ToolChange
		CacheControl Citations MediaResolution VideoMetadata PromptCacheBreakpoint GuardContent VideoID Execution`)
	// The texts of a reasoning event are reasoning, whatever else it holds.
	for _, reasoning := range []schemas.ResponsesStreamResponseType{
		schemas.ResponsesStreamResponseTypeReasoningSummaryPartAdded, schemas.ResponsesStreamResponseTypeReasoningSummaryPartDone,
		schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone,
		schemas.ResponsesStreamResponseTypeReasoningTextDelta, schemas.ResponsesStreamResponseTypeReasoningTextDone,
	} {
		for _, event := range []*schemas.BifrostResponsesStreamResponse{
			{Type: reasoning, Delta: schemas.Ptr("x")}, {Type: reasoning, Text: schemas.Ptr("x")},
			{Type: reasoning, Part: &schemas.ResponsesMessageContentBlock{Text: schemas.Ptr("x")}},
		} {
			if got := responsesEventOutput(event); got != reasoningOutput {
				t.Errorf("a %s event is output of kind %d", reasoning, got)
			}
		}
	}
	for _, reasoning := range []schemas.ResponsesMessageContentBlockType{schemas.ResponsesOutputMessageContentTypeReasoning, schemas.ResponsesOutputMessageContentTypeSummaryText} {
		if got := responsesBlockOutput(&schemas.ResponsesMessageContentBlock{Type: reasoning, Text: schemas.Ptr("x")}); got != reasoningOutput {
			t.Errorf("a %s block is output of kind %d", reasoning, got)
		}
	}
	for text, kinds := range map[schemas.ResponsesMessageType][2]string{
		schemas.ResponsesMessageTypeMessage:   {"Content", "ResponsesReasoning"},
		schemas.ResponsesMessageTypeReasoning: {"", "Content ResponsesReasoning"},
	} {
		checkFields(t, func(item *schemas.ResponsesMessage) outputKind {
			item.Type = &text
			return responsesItemOutput(item)
		}, kinds[0], kinds[1], "",
			`ID Type Status Phase Role OutputConfig Author Recipient ToolSearchOutputTools WebSearchResults
			AdditionalTools ProviderNativeParts ResponsesToolMessage CacheControl`)
	}
	checkFields(t, func(reasoning *schemas.ResponsesReasoning) outputKind {
		return responsesItemOutput(&schemas.ResponsesMessage{Type: schemas.Ptr(schemas.ResponsesMessageTypeReasoning), ResponsesReasoning: reasoning})
	}, "", "Summary", "EncryptedContent", "")
	checkFields(t, func(delta *schemas.ChatStreamResponseChoiceDelta) outputKind {
		return chatOutput(&schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: delta}}}})
	}, "Content Refusal Images ToolCalls", "Reasoning ReasoningDetails", "Annotations", "Role Audio ExtraContent Context")
	checkFields(t, assistantOutput,
		"Refusal Images ToolCalls", "Reasoning ReasoningDetails", "Annotations", "Audio Context")
	checkFields(t, func(detail *schemas.ChatReasoningDetails) outputKind {
		return assistantOutput(&schemas.ChatAssistantMessage{ReasoningDetails: []schemas.ChatReasoningDetails{*detail}})
	}, "", "Summary Text", "Signature Data", "ID Index Type Format")
	checkFields(t, func(call *schemas.ChatAssistantMessageToolCall) outputKind {
		return assistantOutput(&schemas.ChatAssistantMessage{ToolCalls: []schemas.ChatAssistantMessageToolCall{*call}})
	}, "Function Custom", "", "", "Index Type ID ExtraContent CacheControl ThoughtSignature")
	checkFields(t, func(message *schemas.ChatMessage) outputKind {
		return chatOutput(&schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: message}}}})
	}, "Content ChatAssistantMessage", "", "", "Name Role ChatToolMessage")
	checkFields(t, func(choice *schemas.BifrostResponseChoice) outputKind {
		return chatOutput(&schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{*choice}})
	}, "ChatNonStreamResponseChoice ChatStreamResponseChoice", "", "", "Index FinishReason StopSequence StopDetails LogProbs ContentFilterResults TextCompletionResponseChoice")
}

// TestEveryItemOfAReplyIsOutputOrNot names each kind of item that core knows, with what it is worth
// when a stream starts it and once it holds everything.
func TestEveryItemOfAReplyIsOutputOrNot(t *testing.T) {
	type worth struct{ started, whole outputKind }
	text, thought := worth{noOutput, answerOutput}, worth{noOutput, reasoningOutput}
	result, call := worth{noOutput, otherOutput}, worth{answerOutput, answerOutput}
	want := map[schemas.ResponsesMessageType]worth{
		schemas.ResponsesMessageTypeMessage: text, schemas.ResponsesMessageTypeReasoning: thought,
		schemas.ResponsesMessageTypeMCPListTools: result, schemas.ResponsesMessageTypeShellCallOutput: result,
		schemas.ResponsesMessageTypeToolSearchOutput: result,
		schemas.ResponsesMessageTypeFunctionCall:     call, schemas.ResponsesMessageTypeCustomToolCall: call,
		schemas.ResponsesMessageTypeShellCall: call, schemas.ResponsesMessageTypeApplyPatchCall: call,
		schemas.ResponsesMessageTypeComputerCall: call, schemas.ResponsesMessageTypeWebSearchCall: call,
		schemas.ResponsesMessageTypeWebFetchCall: call, schemas.ResponsesMessageTypeFileSearchCall: call,
		schemas.ResponsesMessageTypeCodeInterpreterCall: call, schemas.ResponsesMessageTypeImageGenerationCall: call,
		schemas.ResponsesMessageTypeMCPCall: call, schemas.ResponsesMessageTypeMCPApprovalRequest: call,
		schemas.ResponsesMessageTypeToolSearchCall: call,
	}
	// The checks refuse these in a reply: what a client sends, Anthropic's advisor, and what OpenAI
	// writes only for requests that the gateway does not take, for its clock and video tools and
	// for reasoning that goes on after the reply.
	refused := []schemas.ResponsesMessageType{
		schemas.ResponsesMessageTypeFunctionCallOutput, schemas.ResponsesMessageTypeCustomToolCallOutput,
		schemas.ResponsesMessageTypeApplyPatchCallOutput, schemas.ResponsesMessageTypeComputerCallOutput,
		schemas.ResponsesMessageTypeLocalShellCall, schemas.ResponsesMessageTypeLocalShellCallOutput,
		schemas.ResponsesMessageTypeMCPApprovalResponses, schemas.ResponsesMessageTypeItemReference,
		schemas.ResponsesMessageTypeRefusal, schemas.ResponsesMessageTypeCompaction, schemas.ResponsesMessageTypeAdditionalTools,
		schemas.ResponsesMessageTypeAdvisorCall, schemas.ResponsesMessageTypeConfigurationUpdate, schemas.ResponsesMessageTypeAgentMessage,
		schemas.ResponsesMessageTypeReasoningDeadline, schemas.ResponsesMessageTypeCurrentTimeReminder,
		schemas.ResponsesMessageTypeClockCall, schemas.ResponsesMessageTypeClockCallOutput,
		schemas.ResponsesMessageTypeVideoReadCall, schemas.ResponsesMessageTypeVideoReadCallOutput,
		schemas.ResponsesMessageTypeVideoMetadataCall, schemas.ResponsesMessageTypeVideoMetadataCallOutput,
	}
	for _, kind := range refused {
		item := &schemas.ResponsesMessage{ID: schemas.Ptr("item_1"), Type: &kind, ResponsesToolMessage: &schemas.ResponsesToolMessage{}}
		if _, err := validateProviderResponsesItem(&State{}, item); err == nil {
			t.Errorf("the checks take a %s item, so decide whether it is output", kind)
		}
		want[kind] = worth{}
	}
	for _, kind := range coreItemTypes(t) {
		expected, listed := want[kind]
		if !listed {
			t.Errorf("%s is new: decide whether it is output", kind)
			continue
		}
		delete(want, kind)
		if expected == (worth{}) {
			continue
		}
		empty := &schemas.ResponsesMessage{ID: schemas.Ptr("item_1"), Type: &kind, Status: schemas.Ptr("in_progress")}
		whole := filled(reflect.TypeFor[*schemas.ResponsesMessage](), 10).Interface().(*schemas.ResponsesMessage)
		whole.Type = &kind
		starts, ends := itemEvent(schemas.ResponsesStreamResponseTypeOutputItemAdded), itemEvent(schemas.ResponsesStreamResponseTypeOutputItemDone)
		if got := (worth{starts(empty), ends(whole)}); got != expected {
			t.Errorf("%s is worth %v, want %v", kind, got, expected)
		}
		// What another than the model made gives nothing at its start, also where it comes whole,
		// and its end counts whatever it holds, such as the empty list of a server without tools.
		if expected == result {
			if got := (worth{starts(whole), ends(empty)}); got != expected {
				t.Errorf("%s is worth %v when it starts whole and ends empty, want %v", kind, got, expected)
			}
		}
	}
	for kind := range want {
		t.Errorf("core has no %s item", kind)
	}

}

// itemEvent gives what an item is worth in an event of the given type.
func itemEvent(kind schemas.ResponsesStreamResponseType) func(*schemas.ResponsesMessage) outputKind {
	return func(item *schemas.ResponsesMessage) outputKind {
		return responsesEventOutput(&schemas.BifrostResponsesStreamResponse{Type: kind, Item: item})
	}
}

// coreItemTypes reads the kinds of items that core declares.
func coreItemTypes(t *testing.T) []schemas.ResponsesMessageType {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "..", "core", "schemas", "responses.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var types []schemas.ResponsesMessageType
	ast.Inspect(file, func(node ast.Node) bool {
		spec, ok := node.(*ast.ValueSpec)
		if !ok {
			return true
		}
		if kind, ok := spec.Type.(*ast.Ident); ok && kind.Name == "ResponsesMessageType" {
			value, err := strconv.Unquote(spec.Values[0].(*ast.BasicLit).Value)
			if err != nil {
				t.Fatal(err)
			}
			types = append(types, schemas.ResponsesMessageType(value))
		}
		return true
	})
	if len(types) == 0 {
		t.Fatal("found no item types in core")
	}
	return types
}

// TestOutputStartsTheClockOnce checks what the record takes from the chunks of a stream: the times
// to the first token and to the first answer, each once on the request's clock, and any output as
// observed.
func TestOutputStartsTheClockOnce(t *testing.T) {
	event := func(kind schemas.ResponsesStreamResponseType, item *schemas.ResponsesMessage, delta string) *schemas.BifrostStreamChunk {
		response := &schemas.BifrostResponsesStreamResponse{Type: kind, Item: item}
		if delta != "" {
			response.Delta = &delta
		}
		return &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: response}
	}
	created := event(schemas.ResponsesStreamResponseTypeCreated, nil, "")
	reasoning := &schemas.ResponsesMessage{
		Type: schemas.Ptr(schemas.ResponsesMessageTypeReasoning), ResponsesReasoning: &schemas.ResponsesReasoning{EncryptedContent: schemas.Ptr("sealed")},
	}
	reasoningStart := event(schemas.ResponsesStreamResponseTypeOutputItemAdded, reasoning, "")
	sealed := event(schemas.ResponsesStreamResponseTypeOutputItemDone, reasoning, "")
	text := event(schemas.ResponsesStreamResponseTypeOutputTextDelta, nil, "Hi")

	state := &State{StartedAt: time.Now().Add(-20 * time.Millisecond)}
	for _, step := range []struct {
		name               string
		chunk              *schemas.BifrostStreamChunk
		delivered          bool // whether the client gets an event of the chunk
		first              bool // whether its events give the client the first token
		observed, measured bool // afterwards
	}{
		{"nothing", nil, true, false, false, false},
		{"the response's start", created, true, false, false, false},
		{"the reasoning's start", reasoningStart, true, false, false, false},
		{"encrypted reasoning without an event", sealed, false, false, false, false},
		{"the event after it", created, true, false, true, false},
		{"text without an event", text, false, true, true, false},
		{"the event that gives the text", created, true, true, true, true},
		{"more text", text, true, false, true, true},
	} {
		if got := state.FirstTokenIn(step.chunk); got != step.first {
			t.Fatalf("%s: gives the first token = %v, want %v", step.name, got, step.first)
		}
		state.ObserveStreamOutput(step.chunk, step.delivered)
		if state.ProviderOutputObserved != step.observed || (state.TTFTMS != nil) != step.measured || (state.TTFATMS != nil) != step.measured {
			t.Fatalf("%s: observed %v, TTFT %v, TTFAT %v, want %v and %v", step.name, state.ProviderOutputObserved, state.TTFTMS, state.TTFATMS, step.observed, step.measured)
		}
	}
	// Encrypted reasoning is no token, so the first token of this reply is its first answer.
	if *state.TTFTMS < 20 || *state.TTFATMS != *state.TTFTMS {
		t.Fatalf("TTFT = %d ms and TTFAT = %d ms, want both the request's 20 ms", *state.TTFTMS, *state.TTFATMS)
	}

	// Reasoning that the client reads is its first token, and the answer after it its first answer.
	summary := &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
		Type: schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, Delta: schemas.Ptr("Adding"),
	}}
	thinking := &State{StartedAt: time.Now().Add(-20 * time.Millisecond)}
	if !thinking.FirstTokenIn(summary) {
		t.Fatal("readable reasoning does not give the first token")
	}
	thinking.ObserveStreamOutput(summary, true)
	if thinking.TTFTMS == nil || thinking.TTFATMS != nil {
		t.Fatalf("after reasoning: TTFT %v, TTFAT %v", thinking.TTFTMS, thinking.TTFATMS)
	}
	time.Sleep(5 * time.Millisecond)
	thinking.ObserveStreamOutput(summary, true)
	if thinking.TTFATMS != nil {
		t.Fatal("more reasoning gave the first answer")
	}
	thinking.ObserveStreamOutput(text, true)
	if thinking.TTFATMS == nil || *thinking.TTFATMS < *thinking.TTFTMS+5 {
		t.Fatalf("TTFT %d ms, TTFAT %v, want the answer at least 5 ms after the reasoning", *thinking.TTFTMS, thinking.TTFATMS)
	}

	// Reasoning that waits for an event goes out with the answer, so both come at once.
	together := &State{StartedAt: time.Now()}
	together.ObserveStreamOutput(summary, false)
	together.ObserveStreamOutput(text, true)
	if together.TTFTMS == nil || together.TTFATMS == nil || *together.TTFTMS != *together.TTFATMS {
		t.Fatalf("reasoning sent with the answer: TTFT %v, TTFAT %v", together.TTFTMS, together.TTFATMS)
	}

	// A state without the request's start has no clock to measure with.
	clockless := &State{}
	clockless.ObserveStreamOutput(text, true)
	if clockless.TTFTMS != nil || !clockless.ProviderOutputObserved {
		t.Fatalf("without a start: TTFT %v, observed %v", clockless.TTFTMS, clockless.ProviderOutputObserved)
	}

	// Output that arrives from the provider is no output that the client has.
	arriving := &State{StartedAt: time.Now()}
	for _, chunk := range []*schemas.BifrostStreamChunk{created, sealed, text} {
		arriving.observeProviderOutput(streamOutput(chunk))
		if chunk == created && !arriving.FirstOutputAt.IsZero() {
			t.Fatal("the response's start counts as output")
		}
	}
	if arriving.FirstOutputAt.IsZero() || arriving.LastOutputAt.Before(arriving.FirstOutputAt) || arriving.ProviderOutputObserved || arriving.TTFTMS != nil {
		t.Fatalf("arriving output: first %v, last %v, observed %v, TTFT %v", arriving.FirstOutputAt, arriving.LastOutputAt, arriving.ProviderOutputObserved, arriving.TTFTMS)
	}
	first := arriving.FirstOutputAt
	arriving.observeProviderOutput(answerOutput)
	if arriving.FirstOutputAt != first {
		t.Fatal("later output moved the first")
	}
}

// TestWholeReplyHasOutputWithoutATimeToFirstToken checks a reply that is not streamed, which the
// client gets all at once.
func TestWholeReplyHasOutputWithoutATimeToFirstToken(t *testing.T) {
	for _, test := range []struct {
		content string
		output  bool
	}{{"hello", true}, {"", false}} {
		state := &State{Pair: Pair{Resolution: &catalog.ResolvedRequest{Route: catalog.RouteChat}}, StartedAt: time.Now().Add(-time.Second)}
		reply := validUnaryChatProviderResponse()
		reply.Choices[0].ChatNonStreamResponseChoice.Message.Content = &schemas.ChatMessageContent{ContentStr: &test.content}
		if err := (DefaultAdapter{}).IngestResponse(state, &schemas.BifrostResponse{ChatResponse: reply}, nil); err != nil {
			t.Fatal(err)
		}
		if state.ProviderOutputObserved != test.output || state.FirstOutputAt.IsZero() == test.output || state.TTFTMS != nil || state.TTFATMS != nil {
			t.Fatalf("reply %q: observed %v, first output %v, TTFT %v, TTFAT %v", test.content, state.ProviderOutputObserved, state.FirstOutputAt, state.TTFTMS, state.TTFATMS)
		}
	}
}
