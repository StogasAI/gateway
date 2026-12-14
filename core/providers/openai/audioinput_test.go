package openai

import (
	"testing"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/require"
)

// OpenAI's Responses API takes audio as a data URL or a file ID, with a format for raw PCM, and
// refuses Chat's audio object. A request keeps the first form as the client sent it and gets the
// second as a data URL, without a change to the caller's blocks.
func TestToOpenAIResponsesRequestSendsAudioAsOpenAITakesIt(t *testing.T) {
	var native schemas.ResponsesMessageContentBlock
	require.NoError(t, sonic.Unmarshal([]byte(`{"type":"input_audio","audio_url":"data:audio/pcm;base64,AAAA","format":{"type":"audio/pcm","sample_rate":16000}}`), &native))
	chat := schemas.ResponsesMessageContentBlock{
		Type:  schemas.ResponsesInputMessageContentBlockTypeAudio,
		Audio: &schemas.ResponsesInputMessageContentBlockAudio{Format: "mp3", Data: "AAAA"},
	}
	blocks := []schemas.ResponsesMessageContentBlock{native, chat}
	sent := ToOpenAIResponsesRequest(nil, &schemas.BifrostResponsesRequest{
		Provider: schemas.OpenAI,
		Model:    "gpt-6.3-astra",
		Input: []schemas.ResponsesMessage{{
			Role:    schemas.Ptr(schemas.ResponsesInputMessageRoleUser),
			Content: &schemas.ResponsesMessageContent{ContentBlocks: blocks},
		}},
	})
	body, err := sonic.Marshal(sent.Input.OpenAIResponsesRequestInputArray[0].Content.ContentBlocks)
	require.NoError(t, err)
	require.JSONEq(t, `[
		{"type":"input_audio","audio_url":"data:audio/pcm;base64,AAAA","format":{"type":"audio/pcm","sample_rate":16000}},
		{"type":"input_audio","audio_url":"data:audio/mpeg;base64,AAAA"}
	]`, string(body))
	require.NotNil(t, blocks[1].Audio)
	require.Nil(t, blocks[1].AudioURL)

	message := schemas.ResponsesMessage{Content: &schemas.ResponsesMessageContent{ContentBlocks: blocks[:1]}}
	copied := schemas.DeepCopyResponsesMessage(message).Content.ContentBlocks[0]
	require.Equal(t, native, copied)
	require.NotSame(t, native.AudioURL, copied.AudioURL)
	require.NotSame(t, native.AudioFormat.SampleRate, copied.AudioFormat.SampleRate)
}
