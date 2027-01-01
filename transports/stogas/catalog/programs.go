package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// BindProgram returns a program (HostedToolPrograms) that the deployment ran with its fingerprint, the state that OpenAI
// goes on from, bound to the account and to the code. OpenAI refuses a program whose code is another, as a redaction or
// the client can make it, and it goes on as text then (ownProgram).
func (r *ResolvedRequest) BindProgram(item schemas.ResponsesMessage) schemas.ResponsesMessage {
	return item.WithProgramFingerprint(r.BindCiphertext(programDigest(&item) + ":" + item.ProgramFingerprint()))
}

// ownProgram returns the provider's fingerprint of a program that the account ran and whose code is as it was.
func (r *ResolvedRequest) ownProgram(item *schemas.ResponsesMessage) (string, bool) {
	content, own := r.OwnCiphertext(item.ProgramFingerprint())
	digest, fingerprint, _ := strings.Cut(content, ":")
	return fingerprint, own && digest == programDigest(item)
}

// programDigest tells the code of one program from another's.
func programDigest(item *schemas.ResponsesMessage) string {
	code := ""
	if call := item.ResponsesToolMessage; call != nil && call.ResponsesCodeInterpreterToolCall != nil && call.Code != nil {
		code = *call.Code
	}
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:8])
}

// ownPrograms returns the call IDs of the input's programs that the deployment takes back. The account that ran a
// program goes on with it on any of its models that runs programs, where the request declares the tool (capture
// openai/programmatic-tool-calling).
func (r *ResolvedRequest) ownPrograms(input []schemas.ResponsesMessage) map[string]bool {
	if !r.Deployment.runsPrograms() || !slices.Contains(r.tools.listed, HostedToolPrograms) {
		return nil
	}
	var own map[string]bool
	for index := range input {
		item := &input[index]
		if !programItem(item) || item.CallID == nil {
			continue
		}
		if _, ran := r.ownProgram(item); !ran {
			continue
		}
		if own == nil {
			own = make(map[string]bool)
		}
		own[*item.CallID] = true
	}
	return own
}

// programItem reports whether an item is a program or what it wrote.
func programItem(item *schemas.ResponsesMessage) bool {
	return item.Type != nil && (*item.Type == schemas.ResponsesMessageTypeProgram || *item.Type == schemas.ResponsesMessageTypeProgramOutput)
}

// readableProgramItem returns a program, what it wrote, and a call that it made or the call's output as the deployment
// gets them, and any other item as it is. Like readableResponsesItem it says whether the deployment gets the item and
// whether that differs. Another account or model reads a program and what it wrote as notes (callAsText), and the
// program's calls as its own, because GPT-5.4 reads no call that names a program (capture
// openai/programmatic-tool-calling). A model also refuses the output of a search that loaded a tool with a field that it
// lacks (lackedToolFields).
func (r *ResolvedRequest) readableProgramItem(item schemas.ResponsesMessage, programs map[string]bool) (schemas.ResponsesMessage, bool, bool) {
	call, lacks := item.ResponsesToolMessage, r.lackedToolFields()
	switch {
	case lacks.programs && rawjson.Holds(item.ToolSearchOutputTools, "allowed_callers"),
		lacks.async && rawjson.Holds(item.ToolSearchOutputTools, "async"):
		var loaded []schemas.ResponsesTool
		if sonic.Unmarshal(item.ToolSearchOutputTools, &loaded) != nil {
			break
		}
		if tools, err := sonic.Marshal(lacks.leaveOut(loaded)); err == nil {
			return item.WithSearchedTools(tools), true, true
		}
	case call == nil:
	case programItem(&item):
		if call.CallID == nil || !programs[*call.CallID] {
			note, says := r.callAsText(&item, HostedToolPrograms)
			return note, says, true
		}
		if fingerprint, own := r.ownProgram(&item); own {
			return item.WithProgramFingerprint(fingerprint), true, true
		}
	case call.ItemCaller != nil && call.ItemCaller.CallerID != nil && !programs[*call.ItemCaller.CallerID]:
		freed := *call
		freed.ItemCaller = nil
		item.ResponsesToolMessage = &freed
		return item, true, true
	}
	return item, true, false
}
