package catalog

import (
	"net/url"
	"strings"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

// ReasoningFormat is the format of reasoning history, the reasoning of an earlier reply that a
// client sends back. Each kind of deployment returns one format and takes back only that format.
type ReasoningFormat uint8

const (
	// ClaudeReasoning is Claude's signed thinking and its redacted thinking.
	ClaudeReasoning ReasoningFormat = iota + 1
	// EncryptedReasoning is OpenAI's encrypted reasoning, which belongs to the ID of its item, and
	// which only the provider account that produced it can decrypt.
	EncryptedReasoning
	// PlainReasoning is reasoning text without a signature.
	PlainReasoning
	// GeminiReasoning is Gemini's thought signatures, each of a function call or of the text of a
	// reply, which only the provider account that produced them takes back (BindGeminiSignature).
	GeminiReasoning
	// ModelReasoning is the encrypted reasoning of Meta's Muse models, and of Grok and OpenAI's models
	// on Bedrock, which only the model and the provider account that produced it take back
	// (BindEncryptedReasoning).
	ModelReasoning
)

// ReadsReasoning reports whether the deployment takes back reasoning history of the format. The
// gateway leaves out the history that the deployment does not take back, as Anthropic leaves out
// thinking that the current model cannot read, so that a conversation can move to another model or
// account. Of encrypted reasoning and Gemini's signatures, it takes back only what its own account
// produced, and of ModelReasoning only what its own model produced (BindEncryptedReasoning,
// BindGeminiSignature).
func (r *ResolvedRequest) ReadsReasoning(format ReasoningFormat) bool {
	if r == nil {
		return false
	}
	switch format {
	case ClaudeReasoning:
		return r.UsesClaudeWire()
	case EncryptedReasoning:
		// Only OpenAI's own models return it, and they take it back only on Responses.
		return r.RunsOpenAIModel() && !r.runsOpenAIOnBedrock() && r.Deployment.ReasoningSupported && r.WireRoute() == RouteResponses
	case GeminiReasoning:
		// Every Gemini model takes the signatures of another and drops the thoughts that it cannot
		// read, as Flash-Lite models do with those of other models
		// (testdata/provider/google-cloud/generate-content-thought-signatures.json).
		return r.RunsGeminiModel()
	case ModelReasoning:
		return r.RunsMetaModel() || r.runsBedrockGrok() || r.runsOpenAIOnBedrock() && r.Deployment.ReasoningSupported
	case PlainReasoning:
		// The other models return reasoning as text, and Azure's and Chutes' take it back after an
		// answer and beside a tool call (testdata/provider/azure/open-model-reasoning-history.json,
		// testdata/provider/chutes/reasoning-history.json). Models that think between tool calls,
		// such as DeepSeek's, read it, and the others ignore it
		// (testdata/provider/azure/open-model-reasoning-tool-loop.json). A model that does not reason
		// gets none, which Mistral Large 3 on Azure also refuses
		// (testdata/provider/azure/mistral-reasoning-history.json).
		// Gemini continues from its signatures, and core sends it no reasoning text. Meta's Muse
		// models refuse reasoning that is not their own encrypted reasoning
		// (testdata/provider/google-cloud/responses-reasoning.json). Bedrock's Responses API gets
		// none: Grok continues from its encrypted reasoning, and AWS says to leave out what Gemma
		// thought in earlier turns, which can degrade its answers.
		return r.Deployment.ReasoningSupported && !r.UsesClaudeWire() && !r.RunsOpenAIModel() &&
			!r.RunsGeminiModel() && !r.RunsMetaModel() && r.CoreProvider() != CoreProviderAWSResponses
	}
	return false
}

// runsBedrockGrok reports whether the request runs one of SpaceXSI's models on Bedrock's Responses API, which
// returns their reasoning encrypted.
func (r *ResolvedRequest) runsBedrockGrok() bool {
	return r.CoreProvider() == CoreProviderAWSResponses && r.Deployment.AuthorID == "spacex"
}

// encryptedReasoningPrefix starts OpenAI's encrypted reasoning as the gateway returns it: the
// prefix, the tag of the provider account that produced it, a colon and the provider's own content.
// Each account decrypts only its own: on November 11, 2026, OpenAI and Azure each refused the
// other's with invalid_encrypted_content, while every model of one OpenAI account took it.
const encryptedReasoningPrefix = "openai:"

// geminiSignaturePrefix starts Gemini's thought signatures in the same form. The Gemini models of one
// account take each other's, at any location (captures google-cloud/generate-content-thought-signatures
// and google-cloud/generate-content-signatures-across-generations). The Gemini Developer API refuses
// those of Agent Platform (capture google-ai-studio/count-tokens-foreign-signatures), so each goes back
// only to its own account, and a model on another one continues without it.
const geminiSignaturePrefix = "gemini:"

// modelReasoningPrefix starts encrypted reasoning that belongs to one model of an account in the
// same form, whose account tag also names the model (boundAccount). Each of Meta's Muse models
// refused the reasoning of the others with invalid_reasoning_replay (capture
// google-cloud/responses-reasoning), and Bedrock refuses reasoning that "was created for a different
// account or model". Each of its endpoints reads only its own of OpenAI's models, whose names there
// differ, as global.openai.gpt-6-luna and openai.gpt-6-luna do.
const modelReasoningPrefix = "model:"

// boundFormats are the formats of reasoning that the gateway binds.
var boundFormats = [...]ReasoningFormat{EncryptedReasoning, GeminiReasoning, ModelReasoning}

// boundReasoningPrefix is the prefix of the reasoning of a format that the gateway binds.
func boundReasoningPrefix(format ReasoningFormat) string {
	switch format {
	case EncryptedReasoning:
		return encryptedReasoningPrefix
	case GeminiReasoning:
		return geminiSignaturePrefix
	case ModelReasoning:
		return modelReasoningPrefix
	}
	return ""
}

// boundFormat is the format of reasoning that the gateway bound, by its prefix, or 0.
func boundFormat(content string) ReasoningFormat {
	for _, format := range boundFormats {
		if strings.HasPrefix(content, boundReasoningPrefix(format)) {
			return format
		}
	}
	return 0
}

// boundReasoning reports whether content has the prefix of reasoning that the gateway binds.
func boundReasoning(content string) bool {
	return boundFormat(content) != 0
}

// boundAccount is the account that reasoning of a bound format names: the pair's account, and for
// reasoning that belongs to one model also the upstream model, which alone takes it back.
func (r *ResolvedRequest) boundAccount(format ReasoningFormat) string {
	if format == ModelReasoning && r.accountTag != "" {
		return r.accountTag + "." + r.Deployment.Upstream.Model
	}
	return r.accountTag
}

// encryptedFormat is the format of the encrypted reasoning that the deployment returns in a
// Responses reply, or 0 for none that the gateway binds: Claude's blocks bind themselves.
func (r *ResolvedRequest) encryptedFormat() ReasoningFormat {
	for _, format := range [...]ReasoningFormat{EncryptedReasoning, ModelReasoning} {
		if r.ReadsReasoning(format) {
			return format
		}
	}
	return 0
}

// SetAccountTag names the provider account that the pair's credential reaches
// (billing.KeyConfigSnapshot.AccountTag), before the request's checks. Without one, the pair takes
// back no encrypted reasoning.
func (r *ResolvedRequest) SetAccountTag(tag string) {
	r.accountTag = tag
}

// RebindAccount names the account that serves the pair after its checks, when it can differ from
// the one that SetAccountTag named, and reports whether it did. For another account, the pair
// leaves out the encrypted reasoning that its checks kept: that carries the provider's own content,
// which no account claims.
func (r *ResolvedRequest) RebindAccount(tag string) bool {
	if r == nil || r.accountTag == tag {
		return false
	}
	r.accountTag = tag
	if r.wire != nil {
		r.wire.accountTag = tag
	}
	_ = r.KeepReadableHistory() // The checks have read the same items.
	return true
}

// BindEncryptedReasoning returns encrypted reasoning that the deployment returned, bound to the
// account that produced it, and ModelReasoning also to the model, so that a later request sends it
// only to that account and model (KeepReadableHistory). Without an account, it returns the content as
// it is, which no deployment takes back.
func (r *ResolvedRequest) BindEncryptedReasoning(content string) string {
	if r == nil || r.accountTag == "" || content == "" || boundReasoning(content) {
		return content
	}
	format := r.encryptedFormat()
	if format == 0 {
		return content
	}
	return boundReasoningPrefix(format) + r.boundAccount(format) + ":" + content
}

// BindGeminiSignature returns a thought signature that the deployment returned, bound to the account
// that produced it (geminiSignaturePrefix), and false without an account, when no deployment would
// take it back.
func (r *ResolvedRequest) BindGeminiSignature(signature string) (string, bool) {
	if r == nil || r.accountTag == "" || signature == "" || !r.ReadsReasoning(GeminiReasoning) {
		return "", false
	}
	return geminiSignaturePrefix + r.accountTag + ":" + signature, true
}

// ReasoningWithID returns an item of reasoning whose encrypted content also names the item, and any other item itself, for
// a client of the Messages API, whose blocks have no field for an ID. OpenAI refuses its reasoning under another ID, and
// the ID of a signature of Gemini's says which call it signs. Core reads the ID from the block that comes back
// (sentReasoningID), up to the first colon, and Google Cloud's IDs for Meta's models hold one.
func ReasoningWithID(item *schemas.ResponsesMessage) *schemas.ResponsesMessage {
	if item == nil || item.ID == nil || item.Type == nil || *item.Type != schemas.ResponsesMessageTypeReasoning ||
		item.ResponsesReasoning == nil || item.ResponsesReasoning.EncryptedContent == nil || *item.ResponsesReasoning.EncryptedContent == "" {
		return item
	}
	named, reasoning := *item, *item.ResponsesReasoning
	reasoning.EncryptedContent = new(providerutils.EmbedReasoningItemID(new(url.QueryEscape(*item.ID)), *reasoning.EncryptedContent))
	named.ResponsesReasoning = &reasoning
	return &named
}

// sentReasoningID is the ID that ReasoningWithID gave a block of a Messages request, or nil without one, where core makes
// one up.
func sentReasoningID(item *schemas.ResponsesMessage) *string {
	if !item.RecoveredID {
		return nil
	}
	id, err := url.QueryUnescape(*item.ID)
	if err != nil {
		return nil
	}
	return &id
}

// claudeReasoning reports whether encrypted reasoning holds what a block of Claude's thinking goes back with, its
// signature or its redacted data, under core's label.
func claudeReasoning(content string) bool {
	return strings.HasPrefix(content, schemas.ReasoningTokenLabelPrefix)
}

// intactReasoning reports whether encrypted reasoning that a client sent back reads as a reply gave it: under
// core's label for Claude's, or in the form that BindEncryptedReasoning or BindGeminiSignature gave it. Content
// without a prefix of either is not the gateway's.
func intactReasoning(content string) bool {
	if claudeReasoning(content) {
		_, token, intact := schemas.ClaudeReasoningToken(content)
		return intact && token != ""
	}
	format := boundFormat(content)
	if format == 0 {
		return true
	}
	_, _, bound := cutBoundReasoning(content, boundReasoningPrefix(format))
	return bound
}

// cutBoundReasoning returns the account tag and the provider's content of reasoning that the
// gateway bound with prefix.
func cutBoundReasoning(content, prefix string) (account, provider string, ok bool) {
	rest, ok := strings.CutPrefix(content, prefix)
	if !ok {
		return "", "", false
	}
	account, provider, ok = strings.Cut(rest, ":")
	return account, provider, ok && account != "" && provider != ""
}

// ownBoundReasoning returns the provider's content of reasoning of a bound format that the pair's
// account produced, and false for any other: another account's, and content that the gateway did
// not bind.
func (r *ResolvedRequest) ownBoundReasoning(content *string, format ReasoningFormat) (string, bool) {
	if content == nil {
		return "", false
	}
	account, provider, ok := cutBoundReasoning(*content, boundReasoningPrefix(format))
	if !ok || r.accountTag == "" || account != r.boundAccount(format) || !r.ReadsReasoning(format) {
		return "", false
	}
	return provider, true
}

// OtherAccountError refuses history that only another provider account reads and that the request
// cannot go without, such as a compaction. Another credential can reach the account that produced it.
type OtherAccountError struct{ APIError }

func (e OtherAccountError) Unwrap() error { return e.APIError }

// ciphertextFormat is the form that binds what a model on OpenAI's Responses API encrypts beside its
// reasoning, a compaction or a message to an agent: that of its reasoning, which the same server encrypts
// and reads.
func (r *ResolvedRequest) ciphertextFormat() ReasoningFormat {
	if r.RunsOpenAIModel() && !r.runsOpenAIOnBedrock() {
		return EncryptedReasoning
	}
	return ModelReasoning
}

// BindCiphertext returns the encrypted content of a compaction or of a message to an agent that the
// deployment returned, bound to what reads it (ciphertextFormat), so that a later request sends it only
// there (OwnCiphertext).
func (r *ResolvedRequest) BindCiphertext(content string) string {
	if r == nil || r.accountTag == "" || content == "" || boundReasoning(content) ||
		!r.Deployment.speaksOpenAIResponses(r.Route) {
		return content
	}
	format := r.ciphertextFormat()
	return boundReasoningPrefix(format) + r.boundAccount(format) + ":" + content
}

// OwnCiphertext returns the provider's content of a compaction or of a message to an agent that the
// pair encrypted (BindCiphertext). Each account decrypts only its own, and a request cannot go without
// the conversation that a compaction replaced, or without an agent's message, as it can without
// reasoning.
func (r *ResolvedRequest) OwnCiphertext(content string) (string, bool) {
	if r == nil || r.accountTag == "" || !r.Deployment.speaksOpenAIResponses(r.Route) {
		return "", false
	}
	format := r.ciphertextFormat()
	account, provider, ok := cutBoundReasoning(content, boundReasoningPrefix(format))
	return provider, ok && account == r.boundAccount(format)
}
