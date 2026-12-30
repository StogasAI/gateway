package stogas

import (
	"time"

	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// newGeminiReplies returns core's reader of the reply to a pair that runs Gemini, and nil, which has
// nothing to say of a reply, for any other. A thought signature reaches the client bound to the account
// that produced it.
func newGeminiReplies(resolution *catalog.ResolvedRequest) *geminiprovider.ChatReplies {
	if !resolution.RunsGeminiModel() {
		return nil
	}
	return geminiprovider.NewChatReplies(geminiprovider.ChatRepliesConfig{
		Tools:               geminiOwnTools(resolution),
		CountsSearchResults: resolution.Provider == catalog.ProviderGoogleAIStudio,
		Signature:           resolution.BindGeminiSignature,
	})
}

// geminiOwnTools names the tools of generateContent that run the hosted tools which the
// request's content can reach. Gemini's functionCallingConfig names functions only, so the request
// leaves out each tool that tool_choice rules out, code execution included, which has no container
// to start.
func geminiOwnTools(resolution *catalog.ResolvedRequest) []string {
	var names []string
	for _, hosted := range resolution.ReachedHostedTools() {
		if name, ok := catalog.GeminiOwnTool(hosted); ok {
			names = append(names, name)
		}
	}
	return names
}

// observeGeminiCalls records the calls of Gemini's own tools in a whole reply or in the last event of a
// stream, which came at the given time. Each is output of the model, as those of a Responses stream are
// (responsesItemOutput).
func (s *State) observeGeminiCalls(at time.Time) {
	reply := s.reply
	for _, call := range reply.gemini.OwnToolCalls() {
		if call.Ended {
			reply.log.end(call.Key, time.Now())
			continue
		}
		tool := catalog.HostedToolOfGemini(call.Tool)
		kind := schemas.ResponsesMessageType(tool + "_call")
		if tool == catalog.HostedToolEnterpriseWebSearch {
			kind = schemas.ResponsesMessageTypeWebSearchCall
		}
		reply.hostedCalls++
		reply.callHosted(tool)
		s.outputArrived(stepOutput)
		reply.log.add(call.Key, observedToolCall{itemType: string(kind), startedAt: at})
	}
	if len(reply.gemini.StartedItems()) > 0 {
		s.unsent = max(s.unsent, stepOutput)
	}
}
