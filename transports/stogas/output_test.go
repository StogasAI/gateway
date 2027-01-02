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
// the one that holds its first token, the model's first step or answer, and of the one that holds
// its first answer token.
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
		if kind >= stepOutput && start.token == never {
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
				note(index, max(streamOutput(own), state.unsent))
				state.unsent = noOutput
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
		"anthropic/agent-skills: the container sent back":                                 {5, 6, 19},
		"anthropic/bash-and-text-editor: a forced bash call, streamed":                    {1, 1, 1},
		"anthropic/bash-and-text-editor: a forced text editor call, streamed":             {1, 1, 1},
		"anthropic/eager-input-streaming: stream":                                         {1, 1, 1},
		"anthropic/eager-input-streaming: stream of a strict tool":                        {1, 1, 1},
		"anthropic/eager-input-streaming: stream cut inside the call":                     {1, 1, 1},
		"anthropic/mcp-connector: call streamed":                                          {1, 1, 13},
		"anthropic/server-tool-results: two web fetches at once, streamed":                {1, 1, 27},
		"anthropic/server-tool-results: web fetch outside the tool domains, streamed":     {1, 1, 17},
		"anthropic/server-tool-results: web fetch beside a client tool, streamed":         {1, 1, 1},
		"anthropic/server-tool-results: two web fetches beside a client tool, streamed":   {1, 1, 1},
		"anthropic/server-tool-results: web search beside a client tool, streamed":        {1, 1, 1},
		"anthropic/server-tool-results: web fetch cut at the output limit, streamed":      {1, 1, never},
		"anthropic/server-tool-results: web search cut at the output limit, streamed":     {1, 1, never},
		"anthropic/server-tool-results: code execution cut at the output limit, streamed": {1, 1, never},
		"anthropic/server-tool-results: MCP cut at the output limit, streamed":            {1, 1, never},
		"anthropic/server-tool-results: code run, streamed":                               {1, 1, 8},
		"anthropic/server-tool-results: web fetch result sent back, streamed":             {3, 3, 3},
		"anthropic/service-tiers: auto streamed":                                          {3, 3, 3},
		"anthropic/cache-diagnostics: streamed":                                           {3, 3, 3},
		"anthropic/safeguards: streamed":                                                  {1, 1, 1},
		"azure/claude-safeguards: streamed":                                               {1, 1, 1},
		"anthropic/tool-choice: a client tool beside another, streamed":                   {1, 1, 1},
		"anthropic/tool-choice: web fetch before a client tool, streamed":                 {1, 1, 16},
		"anthropic/tool-search: a reference to the deferred tool, streamed":               {1, 1, 1},
		"anthropic/web-fetch-call-replay: fetch streamed":                                 {1, 1, 17},
		"anthropic/web-search-call-replay: search streamed":                               {1, 1, 18},
		"anthropic/web-search-dynamic-filtering: filtered streamed":                       {1, 1, 53},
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
		"anthropic/own-tool-search: a BM25 search, streamed":                              {1, 1, 11},
		"anthropic/own-tool-search: a search beside a client tool, streamed":              {1, 1, 1},
		"anthropic/memory-and-toolsets: a memory call, streamed":                          {1, 1, 1},
		"anthropic/memory-and-toolsets: a computer call, streamed":                        {1, 1, 1},
		"anthropic/memory-and-toolsets: a browser call, streamed":                         {1, 1, 1},
		// The tools that an MCP server lists are no output of the model.
		"anthropic/mcp-tool-listing: listing streamed": {1, 3, 14},
		// A call that waited in Claude's last reply opens this one with its result, which the client
		// has once its block ends. The model's own output follows.
		"anthropic/server-tool-results: web fetch run, streamed":            {2, 8, 8},
		"anthropic/server-tool-results: two web fetches run, streamed":      {2, 10, 10},
		"anthropic/server-tool-results: cut web search sent back, streamed": {2, never, never},
		"anthropic/own-tool-search: the search run, streamed":               {2, 8, 8},
		// Thinking that the reply leaves out is its signature alone, which counts once its block ends.
		"anthropic/prompt-cache-lifetimes: read again streamed":     {5, never, never},
		"anthropic/own-tool-search: a regex search, streamed":       {5, 6, 14},
		"anthropic/own-tool-search: two searches at once, streamed": {5, 6, 24},
		// The titles of Claude's thinking stream as the thinking's text, after an empty one.
		"anthropic/thinking-titles: with the beta":                                 {4, 4, 8},
		"anthropic/prompt-cache-lifetimes: read again streamed (Chat Completions)": {4, never, never},
		"anthropic/server-tool-results: code beside a client tool, streamed":       {5, 6, 6},
		"anthropic/web-dynamic-filtering: filtered streamed":                       {5, 6, 33},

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
		"google-cloud/chat-completions-grok-4.3: xai/grok-4.3 parallel calls in a stream":                                                            {0, 0, 8},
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
		"google-cloud/chat-completions-deepseek-september: stream":                                                                                   {1, 1, 26},
		"openai/undeclared-calls: google/gemma-4-26b-a4b-it-maas on Agent Platform: a function that is gone, streamed":                               {1, 1, 1},
		"openai/undeclared-calls: deepseek-ai/deepseek-v4.1-flash-1017-maas on Agent Platform: a function that is gone, streamed":                    {1, 1, 1},
		"openai/undeclared-calls: zai-org/glm-5.2-maas on Agent Platform: a function that is gone, streamed":                                         {1, 1, 1},
		"openai/undeclared-calls: mistral-large-4 on Azure: a function that is gone, streamed":                                                       {2, 2, 11},
		"azure/mistral-content-parts: mistral-large-4 sources, streamed":                                                                             {2, 2, 102},
		"azure/mistral-content-parts: mistral-large-4 low, streamed":                                                                                 {2, 2, 19},
		"azure/mistral-content-parts: mistral-large-4 high, streamed":                                                                                {2, 2, 13},
		"azure/mistral-content-parts: mistral-medium-3-5 sources, streamed":                                                                          {1, 1, 1},
		"azure/mistral-content-parts: mistral-large-3 sources, streamed":                                                                             {1, 1, 1},
		"azure/mistral-reasoning-history: mistral-medium-3-5 high, streamed":                                                                         {2, 2, 246},
		"openai/streamed-parallel-calls: openai gpt-6-luna on Chat Completions":                                                                      {1, 1, 1},
		"openai/streamed-parallel-calls: azure gpt-5.6-sol on Chat Completions":                                                                      {2, 2, 2},
		"openai/streamed-parallel-calls: azure grok-4.7 on Chat Completions":                                                                         {0, 0, 0},
		"openai/streamed-parallel-calls: azure mistral-large-4 on Chat Completions":                                                                  {2, 2, 22},
		"openai/streamed-parallel-calls: azure mistral-medium-3-5 on Chat Completions":                                                               {1, 1, 1},
		"openai/search-models-chat: stream":                                                                                                          {0, 0, 0},
		"openai/tool-call-cut-at-output-limit: chat stream":                                                                                          {0, 0, 0},
		"openai/custom-tools: openai chat stream":                                                                                                    {0, 0, 0},
		"openai/custom-tools: azure chat stream":                                                                                                     {1, 1, 1},
		// Models that stream readable reasoning send it before the answer or the call. DeepSeek V4
		// Pro on Chutes sends its role with its first reasoning.
		"aws/chat-completions-stream: stream with usage":                                            {1, 1, 46},
		"chutes/tool-choice: Ergo, streamed":                                                        {1, 1, 20},
		"openai/streamed-parallel-calls: azure kimi-k3.1-pro on Chat Completions":                   {1, 1, 18},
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
		"google-ai-studio/generate-content-code-execution: a stream":                                         {0, 0, 0},
		"google-ai-studio/generate-content-code-execution: fences in the code and its output":                {0, 0, 2},
		"google-ai-studio/generate-content-code-execution: a drawing in a stream":                            {0, 0, 2},
		"google-ai-studio/generate-content-code-execution: an answer in JSON in a stream":                    {0, 0, 4},
		"google-ai-studio/generate-content-file-search: a search in a stream":                                {0, 0, 2},
		"google-ai-studio/generate-content-models: gemini-3.1-flash-lite: the results in a stream, for JSON": {0, 0, 0},
		"google-ai-studio/generate-content-models: gemini-3.5-flash-lite: the results in a stream, for JSON": {0, 0, 0},
		"google-ai-studio/generate-content-models: gemini-3.6-flash: the results in a stream, for JSON":      {0, 0, 0},
		"google-ai-studio/generate-content-models: gemini-3.8-flash: the results in a stream, for JSON":      {0, 0, 0},
		"google-ai-studio/generate-content-models: gemini-4-hydrogen: the results in a stream, for JSON":     {0, 0, 0},
		"google-ai-studio/generate-content-models: gemini-helium: the results in a stream, for JSON":         {0, 0, 0},
		"google-ai-studio/generate-content-request-fields: gemini-3.5-flash-lite: a limit of 64 in a stream": {0, 0, 0},
		"google-ai-studio/generate-content-quotes: a withheld quote in a stream":                             {0, 0, 0},
		"google-ai-studio/generate-content-quotes: a quoted poem in a stream":                                {0, 0, 0},
		"google-ai-studio/generate-content-quotes: quoted code after wide characters in a stream":            {0, 0, 0},
		"google-ai-studio/generate-content-tool-combination: URL context beside a function in a stream":      {0, 0, 0},
		"google-ai-studio/generate-content-url-context: three pages in a stream":                             {0, 0, 2},
		"google-cloud/generate-content-built-in-tools: Google Search in a stream":                            {0, 0, 2},
		"google-cloud/generate-content-built-in-tools: URL context in a stream":                              {0, 0, 3},
		"google-cloud/generate-content-cache-control: gemini-3.1-flash-lite: cache writes off in a stream":   {0, 0, 0},
		"google-cloud/generate-content-code-execution: a stream":                                             {0, 0, 0},
		"google-cloud/generate-content-code-execution: fences in the code and its output":                    {0, 0, 2},
		"google-cloud/generate-content-code-execution: a drawing in a stream":                                {0, 0, 2},
		"google-cloud/generate-content-code-execution: an answer in JSON in a stream":                        {0, 0, 2},
		"google-cloud/generate-content-code-sent-back: an answer that ran code, streamed":                    {0, 0, 0},
		"google-cloud/generate-content-grounding-tools: Web Grounding for Enterprise in a stream":            {0, 0, 2},
		"google-cloud/generate-content-quotes: a withheld quote in a stream":                                 {0, 0, 0},
		"google-cloud/generate-content-quotes: a quoted poem in a stream":                                    {0, 0, 0},
		"google-cloud/generate-content-quotes: quoted code after wide characters in a stream":                {0, 0, 0},
		"google-cloud/generate-content-several-searches: one search after another in a stream":               {0, 0, 4},
		"google-cloud/generate-content-tool-combination: URL context beside a function in a stream":          {0, 0, 0},
		"openai/undeclared-calls: gemini on Agent Platform: a function that is gone, streamed":               {0, 0, 0},
		"google-ai-studio/generate-content-undeclared-calls: a function that is gone, streamed":              {0, 0, 0},
		"google-ai-studio/generate-content-undeclared-calls: a function that is gone, streamed, and told so": {0, 0, 0},
		"google-ai-studio/generate-content-undeclared-calls: no tool at all, streamed":                       {0, 0, 0},
		"google-cloud/generate-content-url-context: three pages in a stream":                                 {0, 0, 3},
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
		"google-ai-studio/generate-content-malformed-calls: a stream":                                             {never, never, never},
		"anthropic/code-execution: a run streamed":                                                                {1, 1, 43},
		"openai/custom-tools-as-functions: claude, streamed":                                                      {1, 1, 1},
		"openai/custom-tools-as-functions: gemini on Agent Platform, streamed":                                    {0, 0, 0},
		"openai/custom-tools-as-functions: muse on Agent Platform, streamed":                                      {3, 6, 6},
		"openai/custom-tools-as-functions: openai/gpt-oss-120b-maas on Agent Platform, streamed":                  {1, 1, 8},
		"openai/custom-tools-as-functions: google/gemma-4-26b-a4b-it-maas on Agent Platform, streamed":            {1, 1, 1},
		"openai/custom-tools-as-functions: deepseek-ai/deepseek-v4.1-flash-1017-maas on Agent Platform, streamed": {1, 1, 1},
		"openai/custom-tools-as-functions: zai-org/glm-5.2-maas on Agent Platform, streamed":                      {1, 1, 1},
		"openai/custom-tools-as-functions: xai/grok-4.7 on Agent Platform, streamed":                              {0, 0, 2},
		"openai/custom-tools-as-functions: zai-org/GLM-5.2-Fast on Chutes, streamed":                              {1, 1, 19},
		"google-cloud/generate-content-malformed-calls: a stream":                                                 {never, never, never},

		// A Responses stream starts with response.created and response.in_progress. The event that
		// starts a hosted tool's call is the first token, although its query and its results come only
		// after the tool has run. The answer is the text, the image or the client's call that follows.
		"openai/agent-messages: openai: a marked argument in a stream":      {2, 2, 2},
		"openai/agent-messages: azure: a marked argument in a stream":       {2, 2, 2},
		"openai/async-tools: a streamed call":                               {2, 2, 2},
		"openai/code-interpreter: a streamed run":                           {2, 2, 24},
		"azure/code-interpreter: a streamed run in the container by its ID": {2, 2, 65},
		"azure/file-search: a streamed search":                              {2, 2, 9},
		"azure/image-generation: a streamed image":                          {2, 2, 6},
		"openai/computer-use: a streamed call":                              {2, 2, 2},
		"openai/file-search: a streamed search":                             {2, 2, 9},
		"openai/hosted-shell: a streamed hosted run":                        {2, 2, 19},
		"openai/image-generation: a streamed image":                         {2, 2, 5},
		"openai/video-read: a video that OpenAI reads":                      {2, 2, 8},
		"openai/shell-and-apply-patch: shell stream":                        {2, 2, 2},
		"openai/shell-and-apply-patch: patch stream":                        {2, 2, 2},
		"openai/shell-and-apply-patch: patch delete stream":                 {2, 2, 2},
		"openai/tool-call-cut-at-output-limit: responses stream":            {2, 2, 2},
		"openai/streamed-parallel-calls: openai gpt-6-luna on Responses":    {2, 2, 2},
		"openai/streamed-parallel-calls: azure gpt-5.6-luna on Responses":   {2, 2, 2},
		"openai/tool-search: client search stream":                          {2, 2, 2},
		"openai/tool-search: hosted search stream":                          {2, 2, 6},
		"azure/tool-search: client search stream":                           {2, 2, 2},
		"azure/tool-search: hosted search stream":                           {2, 2, 6},
		"openai/programmatic-tool-calling: a streamed program, reply 1":     {2, 2, 4},
		"openai/programmatic-tool-calling: a streamed program, reply 2":     {2, 2, 2},
		"openai/programmatic-tool-calling: a streamed program, reply 3":     {3, 6, 6},
		"azure/programmatic-tool-calling: a streamed program, reply 1":      {3, 4, 6},
		"azure/programmatic-tool-calling: a streamed program, reply 2":      {2, 2, 2},
		"azure/programmatic-tool-calling: a streamed program, reply 3":      {3, 6, 6},
		"azure/web-search: a streamed preview search":                       {2, 2, 9},
		"azure/provisioned: responses stream":                               {4, 4, 4},
		"openai/image-context-compression: gpt-6-luna enabled streamed":     {4, 4, 4},
		"openai/prompt-cache-diagnostics: another tool, streamed":           {4, 4, 4},
		// A prewarm generates nothing.
		"openai/prompt-cache-prewarm: prewarm streamed for 12 hours": {never, never, never},
		// A compaction is encrypted content, which counts from the event that ends its item, as a
		// reasoning item's does. A reply to a trigger holds nothing else.
		"openai/context-compaction: compaction above the threshold streamed": {3, 6, 6},
		"openai/context-compaction: compaction trigger streamed":             {4, never, never},
		// The settings that follow a compaction are no output of the model.
		"openai/configuration-update: automatic compaction streamed": {3, 8, 8},
		// The listing of an MCP server's tools ends before the model calls a tool.
		"openai/mcp-deferred: deferred server stream":                             {5, 6, 18},
		"azure/mcp-deferred: deferred server stream":                              {5, 6, 18},
		"openai/named-tool-choice: openai MCP server before a function, streamed": {5, 6, 12},
		// The event that ends a reasoning item holds its encrypted reasoning. OpenAI and Azure put
		// some into the event that starts the item too, before the model has reasoned.
		"openai/encrypted-reasoning-stream: stream":                                 {3, 4, 4},
		"google-cloud/responses-fields: muse-ember-1.1 stream_options":              {3, 6, 6},
		"google-cloud/responses-tools: muse-ember-1.1 stream with a call":           {3, 6, 6},
		"openai/streamed-parallel-calls: google-cloud muse-ember-1.0 on Responses":  {3, 6, 6},
		"openai/streamed-parallel-calls: google-cloud muse-ember-1.1 on Responses":  {3, 6, 6},
		"openai/streamed-parallel-calls: google-cloud muse-spark-1.3 on Responses":  {3, 6, 6},
		"openai/streamed-parallel-calls: google-cloud muse-wonder-1.0 on Responses": {3, 6, 6},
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
// that another call can follow it: those before its first output that do not end the stream. Of
// these, it checks which show that the model runs.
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
		Type: schemas.Ptr(schemas.ResponsesMessageTypeReasoning), ResponsesReasoning: &schemas.ResponsesReasoning{EncryptedContent: new("sealed")},
	}
	gemini := func(parts string) *schemas.BifrostStreamChunk {
		chunk := chat(delta(schemas.ChatStreamResponseChoiceDelta{}))
		chunk.BifrostChatResponse.ExtraFields.RawResponse = geminiEvent(geminiCandidate("", parts))
		return chunk
	}
	empty := &schemas.BifrostResponsesResponse{}
	billed := chat()
	billed.BifrostChatResponse.Usage = &schemas.BifrostLLMUsage{PromptTokens: 25}
	for name, test := range map[string]struct {
		chunk *schemas.BifrostStreamChunk
		runs  bool
	}{
		"a response's start":      {event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCreated, Response: empty}), false},
		"a response in the queue": {event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeQueued, Response: empty}), false},
		"a response in progress":  {event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeInProgress, Response: empty}), false},
		"Claude's start": {event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCreated, Response: &schemas.BifrostResponsesResponse{
			Usage: &schemas.ResponsesResponseUsage{InputTokens: 25},
		}}), true},
		"a reasoning's start":   {event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemAdded, Item: sealed}), true},
		"a ping":                {event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypePing}), false},
		"Claude's empty update": {event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeProviderRawEvent, ExtraFields: schemas.BifrostResponseExtraFields{RawResponse: `{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":""}}`}}), true},
		"a role":                {chat(delta(schemas.ChatStreamResponseChoiceDelta{Role: new("assistant"), Content: new("")})), true},
		"no choice":             {chat(), false},
		"usage alone":           {billed, true},
		"Gemini's empty text":   {gemini(`{"text":""}`), true},
	} {
		if !StreamStarting(test.chunk) {
			t.Errorf("%s ends the wait for output", name)
		}
		if modelRuns(test.chunk) != test.runs {
			t.Errorf("%s shows that the model runs: %t", name, !test.runs)
		}
	}
	for name, chunk := range map[string]*schemas.BifrostStreamChunk{
		"nothing":                 nil,
		"an error":                {BifrostError: &schemas.BifrostError{}},
		"text":                    event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, Delta: new("Hi")}),
		"encrypted reasoning":     event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemDone, Item: sealed}),
		"a tool call's start":     event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemAdded, Item: &schemas.ResponsesMessage{Type: schemas.Ptr(schemas.ResponsesMessageTypeWebSearchCall)}}),
		"an empty response":       event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCompleted, Response: empty}),
		"a response that was cut": event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeIncomplete, Response: empty}),
		"a failed response":       event(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeFailed, Response: empty}),
		"Chat text":               chat(delta(schemas.ChatStreamResponseChoiceDelta{Content: new("Hi")})),
		"a finish reason":         chat(schemas.BifrostResponseChoice{FinishReason: new("length")}),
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
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"query"}}`:                                                                                                                     stepOutput,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":""}}`:                                                                                                                             noOutput,
		`{"type":"content_block_delta","index":0,"delta":{"type":"compaction_delta","content":"The user asked"}}`:                                                                                                                    stepOutput,
		`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":""}}`:                                                                                                                                   noOutput,
		`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"CAQS"}}`:                                                                                                                             otherOutput,
		`{"type":"content_block_delta","index":2,"delta":{"type":"citations_delta","citation":{"type":"web_search_result_location","cited_text":"Go 1.27","url":"https://go.dev/dl/","title":"Downloads","encrypted_index":"E"}}}`:   otherOutput,
		`{"type":"content_block_start","index":3,"content_block":{"type":"code_execution_tool_result","tool_use_id":"srvtoolu_1","content":{"type":"code_execution_result","stdout":"4","stderr":"","return_code":0,"content":[]}}}`: otherOutput,
		`{"type":"content_block_start","index":1,"content_block":{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{}}}`:                                                                                       stepOutput,
		`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"get_weather","input":{}}}`:                                                                                                answerOutput,
		`{"type":"content_block_start","index":1,"content_block":{"type":"mcp_tool_use","id":"mcptoolu_1","name":"search","server_name":"docs","input":{}}}`:                                                                         stepOutput,
		`{"type":"content_block_start","index":0,"content_block":{"type":"redacted_thinking","data":"EmwKAhgB"}}`:                                                                                                                    otherOutput,
		`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`:                                                                                                                  noOutput,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`:                                                                                                                                         noOutput,
		`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Let me"}}`:                                                                                                                             stepOutput,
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
	for output, names := range map[outputKind]string{answerOutput: answer, stepOutput: reasoning, otherOutput: other, noOutput: none} {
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
// list of a part also holds the fields that no request the gateway takes asks for: Chat audio and Azure's
// search context, and the images, files, signatures and encrypted parts inside a message. An item is worth
// what its type says (TestEveryItemOfAReplyIsOutputOrNot), and the ones here have none that the gateway knows.
func TestEveryFieldOfAReplyIsOutputOrNot(t *testing.T) {
	checkFields(t, responsesEventOutput,
		"Part Delta Text Refusal PartialImageB64", "Arguments Input Command Diff Code",
		"Response Item Output ShellOutputDelta Annotation",
		`Type SequenceNumber OutputIndex SummaryIndex ContentIndex ItemID Signature Obfuscation LogProbs
		CommandIndex PartialImageIndex PartialImageBackground PartialImageOutputFormat PartialImageQuality
		PartialImageSize AnnotationIndex Error Message Param EventID ExtraFields SafeguardResults
		SearchResults Videos Citations`)
	checkFields(t, responsesBlockOutput,
		"Text ResponsesOutputMessageContentRefusal", "ResponsesOutputMessageContentCompaction", "",
		`Type FileID Signature ToolName EncryptedContent ResponsesInputMessageContentBlockImage
		ResponsesInputMessageContentBlockFile Audio AudioURL AudioFormat ResponsesOutputMessageContentText
		ResponsesOutputMessageContentRenderedContent ResponsesOutputMessageContentFallback ToolChange
		CacheControl Citations MediaResolution VideoMetadata PromptCacheBreakpoint GuardContent VideoID Execution
		AsWritten`)
	// The texts of a reasoning event and of a call's input are steps, whatever else it holds.
	for _, reasoning := range []schemas.ResponsesStreamResponseType{
		schemas.ResponsesStreamResponseTypeReasoningSummaryPartAdded, schemas.ResponsesStreamResponseTypeReasoningSummaryPartDone,
		schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone,
		schemas.ResponsesStreamResponseTypeReasoningTextDelta, schemas.ResponsesStreamResponseTypeReasoningTextDone,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDelta, schemas.ResponsesStreamResponseTypeMCPCallArgumentsDelta,
		schemas.ResponsesStreamResponseTypeShellCallCommandDelta, schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta,
		schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta, schemas.ResponsesStreamResponseTypeApplyPatchCallOperationDiffDelta,
	} {
		for _, event := range []*schemas.BifrostResponsesStreamResponse{
			{Type: reasoning, Delta: new("x")}, {Type: reasoning, Text: new("x")},
			{Type: reasoning, Part: &schemas.ResponsesMessageContentBlock{Text: new("x")}},
		} {
			if got := responsesEventOutput(event); got != stepOutput {
				t.Errorf("a %s event is output of kind %d", reasoning, got)
			}
		}
	}
	for _, reasoning := range []schemas.ResponsesMessageContentBlockType{schemas.ResponsesOutputMessageContentTypeReasoning, schemas.ResponsesOutputMessageContentTypeSummaryText} {
		if got := responsesBlockOutput(&schemas.ResponsesMessageContentBlock{Type: reasoning, Text: new("x")}); got != stepOutput {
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
			AdditionalTools ProviderNativeParts ResponsesToolMessage CacheControl ClearAt RecoveredID`)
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
	text, thought := worth{noOutput, answerOutput}, worth{noOutput, stepOutput}
	result, call, hosted := worth{noOutput, otherOutput}, worth{answerOutput, answerOutput}, worth{stepOutput, stepOutput}
	want := map[schemas.ResponsesMessageType]worth{
		schemas.ResponsesMessageTypeMessage: text, schemas.ResponsesMessageTypeReasoning: thought,
		schemas.ResponsesMessageTypeConfigurationUpdate: {}, schemas.ResponsesMessageTypeMCPApprovalRequest: call,
		// The item names the container of a hosted shell, and none says whose shell an unfinished one is.
		schemas.ResponsesMessageTypeShellCall: {answerOutput, stepOutput},
		// The image is the answer, once the provider has made it.
		schemas.ResponsesMessageTypeImageGenerationCall: {stepOutput, answerOutput},
	}
	for _, kind := range []schemas.ResponsesMessageType{
		schemas.ResponsesMessageTypeFunctionCall, schemas.ResponsesMessageTypeCustomToolCall,
		schemas.ResponsesMessageTypeLocalShellCall, schemas.ResponsesMessageTypeApplyPatchCall, schemas.ResponsesMessageTypeComputerCall,
	} {
		want[kind] = call
	}
	for _, kind := range []schemas.ResponsesMessageType{
		schemas.ResponsesMessageTypeWebSearchCall, schemas.ResponsesMessageTypeWebFetchCall, schemas.ResponsesMessageTypeFileSearchCall,
		schemas.ResponsesMessageTypeCodeInterpreterCall, schemas.ResponsesMessageTypeMCPCall, schemas.ResponsesMessageTypeToolSearchCall,
		schemas.ResponsesMessageTypeAdvisorCall, schemas.ResponsesMessageTypeVideoReadCall, schemas.ResponsesMessageTypeVideoMetadataCall,
	} {
		want[kind] = hosted
	}
	// OpenAI's own call that the gateway does not run waits for the client when it has a call ID.
	want[schemas.ResponsesMessageTypeClockCall] = worth{stepOutput, answerOutput}
	// What the model did not write or a client cannot read.
	for _, kind := range []schemas.ResponsesMessageType{
		schemas.ResponsesMessageTypeMCPListTools, schemas.ResponsesMessageTypeShellCallOutput, schemas.ResponsesMessageTypeToolSearchOutput,
		schemas.ResponsesMessageTypeFunctionCallOutput, schemas.ResponsesMessageTypeCustomToolCallOutput,
		schemas.ResponsesMessageTypeApplyPatchCallOutput, schemas.ResponsesMessageTypeComputerCallOutput,
		schemas.ResponsesMessageTypeLocalShellCallOutput, schemas.ResponsesMessageTypeMCPApprovalResponses,
		schemas.ResponsesMessageTypeItemReference, schemas.ResponsesMessageTypeRefusal, schemas.ResponsesMessageTypeCompaction,
		schemas.ResponsesMessageTypeAdditionalTools, schemas.ResponsesMessageTypeAgentMessage, schemas.ResponsesMessageTypeReasoningDeadline,
		schemas.ResponsesMessageTypeCurrentTimeReminder, schemas.ResponsesMessageTypeClockCallOutput,
		schemas.ResponsesMessageTypeVideoReadCallOutput, schemas.ResponsesMessageTypeVideoMetadataCallOutput,
	} {
		want[kind] = result
	}
	for _, kind := range coreItemTypes(t) {
		expected, listed := want[kind]
		if !listed {
			t.Errorf("%s is new: decide whether it is output", kind)
			continue
		}
		delete(want, kind)
		empty := &schemas.ResponsesMessage{ID: new("item_1"), Type: &kind, Status: new("in_progress")}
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
	unknown := schemas.ResponsesMessageType("browser_call")
	if got := responsesItemOutput(&schemas.ResponsesMessage{Type: &unknown}); got != stepOutput {
		t.Errorf("a call that core does not know is worth %v", got)
	}
	waits := &schemas.ResponsesToolMessage{CallID: new("call_1")}
	if got := responsesItemOutput(&schemas.ResponsesMessage{Type: &unknown, ResponsesToolMessage: waits}); got != answerOutput {
		t.Errorf("an unknown call that waits for the client is worth %v", got)
	}
	// The one that runs a shell, a tool search or a read of a video is in the item.
	search, shell, video := schemas.ResponsesMessageTypeToolSearchCall, schemas.ResponsesMessageTypeShellCall, schemas.ResponsesMessageTypeVideoReadCall
	local, container := &schemas.ResponsesShellCall{Environment: &schemas.ResponsesShellCallEnvironment{Type: "local"}},
		&schemas.ResponsesShellCall{Environment: &schemas.ResponsesShellCallEnvironment{Type: "container_reference"}}
	for name, item := range map[string]struct {
		*schemas.ResponsesMessage
		want outputKind
	}{
		"a client's tool search": {&schemas.ResponsesMessage{Type: &search, ResponsesToolMessage: &schemas.ResponsesToolMessage{Execution: new(schemas.ToolSearchExecutionClient)}}, answerOutput},
		"a client's video":       {&schemas.ResponsesMessage{Type: &video, ResponsesToolMessage: &schemas.ResponsesToolMessage{Execution: new(catalog.ExecutionClient)}}, answerOutput},
		"a client's shell":       {&schemas.ResponsesMessage{Type: &shell, ResponsesToolMessage: &schemas.ResponsesToolMessage{ResponsesShellCall: local}}, answerOutput},
		"a shell in a container": {&schemas.ResponsesMessage{Type: &shell, ResponsesToolMessage: &schemas.ResponsesToolMessage{ResponsesShellCall: container}}, stepOutput},
	} {
		if got := responsesItemOutput(item.ResponsesMessage); got != item.want {
			t.Errorf("%s is worth %v, want %v", name, got, item.want)
		}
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

// TestOutputStartsTheClockOnce checks what the record takes from the chunks of a stream: when the
// client had the first token and the first answer, each noted once, and any output as observed.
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
		Type: schemas.Ptr(schemas.ResponsesMessageTypeReasoning), ResponsesReasoning: &schemas.ResponsesReasoning{EncryptedContent: new("sealed")},
	}
	reasoningStart := event(schemas.ResponsesStreamResponseTypeOutputItemAdded, reasoning, "")
	sealed := event(schemas.ResponsesStreamResponseTypeOutputItemDone, reasoning, "")
	text := event(schemas.ResponsesStreamResponseTypeOutputTextDelta, nil, "Hi")

	state := testState(&State{})
	for _, step := range []struct {
		name               string
		chunk              *schemas.BifrostStreamChunk
		delivered          bool // whether the client gets an event of the chunk
		first              bool // whether its events give the client the first token, which is the first answer here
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
		if token, answer := state.Begins(step.chunk); token != step.first || answer != step.first {
			t.Fatalf("%s: gives the first token = %v and the first answer = %v, want %v", step.name, token, answer, step.first)
		}
		state.ObserveStreamOutput(step.chunk, step.delivered)
		if state.ProviderOutputObserved != step.observed || state.FirstTokenAt.IsZero() == step.measured || state.FirstAnswerAt.IsZero() == step.measured {
			t.Fatalf("%s: observed %v, first token %v, first answer %v, want %v and %v", step.name, state.ProviderOutputObserved, state.FirstTokenAt, state.FirstAnswerAt, step.observed, step.measured)
		}
	}
	// Encrypted reasoning is no token, so the first token of this reply is its first answer.
	if state.FirstAnswerAt != state.FirstTokenAt {
		t.Fatalf("first token at %v and first answer at %v, want both at once", state.FirstTokenAt, state.FirstAnswerAt)
	}

	// Reasoning that the client reads is its first token, and the answer after it its first answer.
	summary := &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
		Type: schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, Delta: new("Adding"),
	}}
	thinking := testState(&State{})
	if token, answer := thinking.Begins(summary); !token || answer {
		t.Fatalf("readable reasoning gives the first token = %v and the first answer = %v", token, answer)
	}
	thinking.ObserveStreamOutput(summary, true)
	read := thinking.FirstTokenAt
	if read.IsZero() || !thinking.FirstAnswerAt.IsZero() {
		t.Fatalf("after reasoning: first token %v, first answer %v", read, thinking.FirstAnswerAt)
	}
	time.Sleep(5 * time.Millisecond)
	thinking.ObserveStreamOutput(summary, true)
	if !thinking.FirstAnswerAt.IsZero() {
		t.Fatal("more reasoning gave the first answer")
	}
	if token, answer := thinking.Begins(text); token || !answer {
		t.Fatalf("text after reasoning gives the first token = %v and the first answer = %v", token, answer)
	}
	thinking.ObserveStreamOutput(text, true)
	if thinking.FirstTokenAt != read || thinking.FirstAnswerAt.Sub(read) < 5*time.Millisecond {
		t.Fatalf("first token %v and first answer %v, want the reasoning's %v and at least 5 ms later", thinking.FirstTokenAt, thinking.FirstAnswerAt, read)
	}

	// Reasoning that waits for an event goes out with the answer, so both come at once.
	together := testState(&State{})
	together.ObserveStreamOutput(summary, false)
	together.ObserveStreamOutput(text, true)
	if together.FirstTokenAt.IsZero() || together.FirstTokenAt != together.FirstAnswerAt {
		t.Fatalf("reasoning sent with the answer: first token %v, first answer %v", together.FirstTokenAt, together.FirstAnswerAt)
	}

	// Output that arrives from the provider is no output that the client has.
	arriving := testState(&State{})
	for _, step := range []struct {
		name                  string
		chunk                 *schemas.BifrostStreamChunk
		output, token, answer bool // which of them have arrived afterwards
	}{
		{"the response's start", created, false, false, false}, {"encrypted reasoning", sealed, true, false, false},
		{"readable reasoning", summary, true, true, false}, {"text", text, true, true, true},
	} {
		arriving.outputArrived(streamOutput(step.chunk))
		if output, token, answer := !arriving.FirstOutputAt.IsZero(), !arriving.tokenArrivedAt.IsZero(), !arriving.answerArrivedAt.IsZero(); output != step.output || token != step.token || answer != step.answer {
			t.Fatalf("after %s, output has arrived = %v, a token = %v and an answer = %v", step.name, output, token, answer)
		}
		time.Sleep(time.Millisecond)
	}
	if !arriving.FirstOutputAt.Before(arriving.tokenArrivedAt) || !arriving.tokenArrivedAt.Before(arriving.answerArrivedAt) {
		t.Fatalf("the first output arrived at %v, the first token at %v and the first answer at %v", arriving.FirstOutputAt, arriving.tokenArrivedAt, arriving.answerArrivedAt)
	}
	if arriving.FirstOutputAt.IsZero() || arriving.LastOutputAt.Before(arriving.FirstOutputAt) || arriving.ProviderOutputObserved || !arriving.FirstTokenAt.IsZero() {
		t.Fatalf("arriving output: first %v, last %v, observed %v, first token %v", arriving.FirstOutputAt, arriving.LastOutputAt, arriving.ProviderOutputObserved, arriving.FirstTokenAt)
	}
	first := [3]time.Time{arriving.FirstOutputAt, arriving.tokenArrivedAt, arriving.answerArrivedAt}
	arriving.outputArrived(answerOutput)
	if first != [3]time.Time{arriving.FirstOutputAt, arriving.tokenArrivedAt, arriving.answerArrivedAt} {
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
		state := testState(&State{Resolution: &catalog.ResolvedRequest{Route: catalog.RouteChat}, StartedAt: time.Now().Add(-time.Second)})
		reply := validUnaryChatProviderResponse()
		reply.Choices[0].ChatNonStreamResponseChoice.Message.Content = &schemas.ChatMessageContent{ContentStr: &test.content}
		if err := (DefaultAdapter{}).IngestResponse(state, &schemas.BifrostResponse{ChatResponse: reply}, nil); err != nil {
			t.Fatal(err)
		}
		if state.ProviderOutputObserved != test.output || state.FirstOutputAt.IsZero() == test.output || !state.FirstTokenAt.IsZero() || !state.FirstAnswerAt.IsZero() {
			t.Fatalf("reply %q: observed %v, first output %v, first token %v, first answer %v", test.content, state.ProviderOutputObserved, state.FirstOutputAt, state.FirstTokenAt, state.FirstAnswerAt)
		}
	}
}
