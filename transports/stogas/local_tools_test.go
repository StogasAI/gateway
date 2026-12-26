package stogas

import (
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
)

const (
	localShellRequest = `{"model":"provider:openai gpt-5.5","input":"run it","reasoning":{"effort":"low"},"tools":[{"type":"shell","environment":{"type":"local"}}],"tool_choice":{"type":"shell"}}`
	localPatchRequest = `{"model":"provider:openai gpt-5.5","input":"patch it","reasoning":{"effort":"low"},"tools":[{"type":"apply_patch"}],"tool_choice":{"type":"apply_patch"}}`
	localBothRequest  = `{"model":"provider:openai gpt-5.5","input":"do both","reasoning":{"effort":"low"},"tools":[{"type":"shell","environment":{"type":"local"}},{"type":"apply_patch"}],"tool_choice":"required"}`
)

// localToolStream reads the events of a whole OpenAI stream (gpt-5.5, November 12, 2026) from the
// provider capture openai/shell-and-apply-patch, decoded as core decodes each event.
func localToolStream(t *testing.T, name string) []*schemas.BifrostResponsesStreamResponse {
	t.Helper()
	return exchange(t, providerCapture(t, "openai/shell-and-apply-patch"), name).responsesStream(t)
}

// replayLocalToolStream sends the events in order with their place in the stream as sequence
// number, so that a test can drop or repeat one, and stops at the first that the gateway refuses.
func replayLocalToolStream(state *State, events []*schemas.BifrostResponsesStreamResponse) error {
	for sequence, event := range events {
		event.SequenceNumber = sequence
		if err := observeResponsesEvent(state, event); err != nil {
			return err
		}
		state.observeResponsesStreamTextMaterial(event)
	}
	return nil
}

func TestProviderResponsesStreamAcceptsLiveShellAndPatchCalls(t *testing.T) {
	for _, test := range []struct {
		name, request, itemType string
		outputBytes             string
	}{
		// The commands "echo a" and "echo b".
		{"shell stream", localShellRequest, "shell_call", "12"},
		// The diff "+hi\n" and the path "hello.txt".
		{"patch stream", localPatchRequest, "apply_patch_call", "13"},
		// A patch that deletes a file streams no diff; its path is "old.txt".
		{"patch delete stream", localPatchRequest, "apply_patch_call", "7"},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := resolvedResponseValidationState(t, test.request)
			if err := replayLocalToolStream(state, localToolStream(t, test.name)); err != nil {
				t.Fatalf("live stream refused: %v", err)
			}
			calls := state.loggedToolCalls()
			if len(calls) != 1 || calls[0].Type != test.itemType || calls[0].CallID == "" || calls[0].StartedAt.IsZero() || calls[0].DoneAt.Before(calls[0].StartedAt) {
				t.Fatalf("logged calls = %+v, want one timed %s", calls, test.itemType)
			}
			if state.responsesClientCalls != 1 || hostedCallsOf(state) != 0 {
				t.Fatalf("client calls %d, hosted calls %d", state.responsesClientCalls, hostedCallsOf(state))
			}
			if got := metersForState(state)[billing.MeterOutputTextBytes].Quantity; got != test.outputBytes {
				t.Fatalf("output text bytes = %s, want %s", got, test.outputBytes)
			}
		})
	}
}

func TestProviderResponsesAcceptsLiveShellReply(t *testing.T) {
	reply := exchange(t, providerCapture(t, "openai/shell-and-apply-patch"), "shell reply")
	decode := func() *schemas.BifrostResponsesResponse { return reply.responsesReply(t) }
	state := resolvedResponseValidationState(t, localBothRequest)
	if err := observeResponsesReply(state, decode()); err != nil {
		t.Fatalf("live reply refused: %v", err)
	}
	if calls := state.loggedToolCalls(); len(calls) != 1 || calls[0].Type != "shell_call" || calls[0].CallID == "" {
		t.Fatalf("logged calls = %+v, want the shell call", calls)
	}
}

// OpenAI adds its own instructions for each tool, which the request does not show, so the hold
// reserves them. The counts are live input tokens (November 12, 2026), equal on gpt-5.5,
// gpt-5.6-luna, gpt-6-astra and gpt-6.1-sol: 13 for the prompt alone.
func TestHoldCoversOpenAIShellAndPatchInstructions(t *testing.T) {
	const prompt = `{"model":"provider:openai gpt-5.5","input":"Reply with the single word ok."`
	const skill = `{"name":"lint","description":"Lint the repository","path":"/skills/lint"}`
	plain, _ := heldInputTokens(t, prompt+`}`)
	for _, test := range []struct {
		name, tools string
		live        int64
	}{
		{"shell", `{"type":"shell","environment":{"type":"local"}}`, 250},
		{"shell without environment", `{"type":"shell"}`, 250},
		{"shell without skills", `{"type":"shell","environment":{"type":"local","skills":[]}}`, 250},
		{"shell with a skill", `{"type":"shell","environment":{"type":"local","skills":[` + skill + `]}}`, 782},
		{"shell with three skills", `{"type":"shell","environment":{"type":"local","skills":[` + skill + `,` + skill + `,` + skill + `]}}`, 806},
		{"apply_patch", `{"type":"apply_patch"}`, 636},
		{"both", `{"type":"shell","environment":{"type":"local"}},{"type":"apply_patch"}`, 857},
	} {
		t.Run(test.name, func(t *testing.T) {
			held, _ := heldInputTokens(t, prompt+`,"tools":[`+test.tools+`]}`)
			if held < test.live || held-plain < test.live-13 {
				t.Fatalf("held %d input tokens, %d more than without the tool; OpenAI counted %d, %d more", held, held-plain, test.live, test.live-13)
			}
			// tool_choice none still sends the instructions (live: 250 with shell, 636 with apply_patch).
			if off, _ := heldInputTokens(t, prompt+`,"tools":[`+test.tools+`],"tool_choice":"none"}`); off < test.live {
				t.Fatalf("held %d input tokens with tool_choice none, OpenAI counted %d", off, test.live)
			}
			// Turning parallel calls off adds 78 tokens to a request with any tool (live: 328 with
			// shell, 714 with apply_patch, 935 with both, 113 against 35 with one function).
			if serial, _ := heldInputTokens(t, prompt+`,"tools":[`+test.tools+`],"parallel_tool_calls":false}`); serial < test.live+78 {
				t.Fatalf("held %d input tokens without parallel calls, OpenAI counted %d", serial, test.live+78)
			}
		})
	}
}
