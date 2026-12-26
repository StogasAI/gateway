package catalog

import (
	"bytes"
	"encoding/json"
	"iter"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
	"github.com/tidwall/gjson"
)

// A client that runs several agents, as Codex does, tells one of them what another wrote with an
// agent_message: an input item with the names of both and the message in parts. OpenAI's models
// encrypt what they tell an agent. An argument whose parameter the function's schema marks with
// "encrypted": true comes back as ciphertext, which the client puts into an encrypted_content part of
// the item, and only the provider account that wrote it reads it (capture openai/agent-messages). So
// the gateway binds that ciphertext to its account, as it does encrypted reasoning.

// EncryptedPart is the type of the part of an agent_message that holds ciphertext, which core has no
// name for.
const EncryptedPart = "encrypted_content"

// openAIResponsesProviders are the core providers that run OpenAI's models on a Responses API.
var openAIResponsesProviders = []schemas.ModelProvider{
	schemas.OpenAI, schemas.Azure, CoreProviderAWSOpenAIResponses, CoreProviderGoogleCloudOpenAIResponses,
}

// CiphertextKind names what the account's ciphertext in an input is, as a refusal calls it.
type CiphertextKind string

const (
	CompactionCiphertext CiphertextKind = "a compaction"
	MessageCiphertext    CiphertextKind = "a message"
)

// accountCiphertext is a compaction or an agent's message in an input, which only the pair that wrote it
// reads (OwnCiphertext) and which the request cannot go without.
type accountCiphertext struct {
	kind          CiphertextKind
	content, path string
}

// accountCiphertexts yields those of an input in order.
func accountCiphertexts(rawInput json.RawMessage) iter.Seq[accountCiphertext] {
	return func(yield func(accountCiphertext) bool) {
		if !bytes.Contains(rawInput, []byte(schemas.ResponsesMessageTypeCompaction)) && !bytes.Contains(rawInput, []byte(schemas.ResponsesMessageTypeAgentMessage)) {
			return
		}
		items, _ := rawjson.Array(rawInput)
		for index, raw := range items {
			item, _ := rawjson.Object(raw)
			path := "input[" + strconv.Itoa(index) + "]"
			switch schemas.ResponsesMessageType(rawStringValue(item["type"])) {
			case schemas.ResponsesMessageTypeCompaction:
				if !yield(accountCiphertext{CompactionCiphertext, rawStringValue(item["encrypted_content"]), path + ".encrypted_content"}) {
					return
				}
			case schemas.ResponsesMessageTypeAgentMessage:
				parts, _ := rawjson.Array(item["content"])
				for index, raw := range parts {
					if part, _ := rawjson.Object(raw); rawStringValue(part["type"]) == EncryptedPart &&
						!yield(accountCiphertext{MessageCiphertext, rawStringValue(part["encrypted_content"]), path + ".content[" + strconv.Itoa(index) + "].encrypted_content"}) {
						return
					}
				}
			}
		}
	}
}

// holdsEncryptedMessage reports whether an input holds an agent_message with ciphertext. The message
// is a task or a report, so a deployment that cannot read it cannot serve the request.
func holdsEncryptedMessage(rawInput json.RawMessage) bool {
	for ciphertext := range accountCiphertexts(rawInput) {
		if ciphertext.kind == MessageCiphertext {
			return true
		}
	}
	return false
}

// boundCiphertexts returns the ciphertexts by which a plan finds the pairs that read all of an input's: the
// first, and the first after it that was bound to another account. No pair reads both of these.
func boundCiphertexts(rawInput json.RawMessage) []accountCiphertext {
	var bound []accountCiphertext
	binding := func(content string) string { return content[:strings.LastIndexByte(content, ':')+1] }
	for ciphertext := range accountCiphertexts(rawInput) {
		// The checks of a pair refuse an empty one.
		if ciphertext.content == "" || len(bound) == 1 && binding(ciphertext.content) == binding(bound[0].content) {
			continue
		}
		if bound = append(bound, ciphertext); len(bound) == 2 {
			break
		}
	}
	return bound
}

// CheckCiphertexts refuses an input with ciphertext that another provider account wrote or that no reply of
// the gateway returned in this form.
func (r *ResolvedRequest) CheckCiphertexts() error {
	for ciphertext := range accountCiphertexts(r.RawBody()["input"]) {
		if err := r.checkCiphertext(ciphertext); err != nil {
			return err
		}
	}
	return nil
}

func (r *ResolvedRequest) checkCiphertext(ciphertext accountCiphertext) error {
	if _, own := r.OwnCiphertext(ciphertext.content); own {
		return nil
	}
	return OtherAccountError{APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Param: ciphertext.path,
		Message: ciphertext.path + " is not " + string(ciphertext.kind) + " that this deployment's provider account returned. Send it back unchanged with the credential that returned it."}}
}

// UnsupportedEncryptedMessage is the message for an agent_message with ciphertext on a deployment that
// does not read it.
func UnsupportedEncryptedMessage() string {
	return OnlyForOpenAIModels("An agent_message with encrypted_content", openAIResponsesProviders)
}

// readableAgentMessage returns an agent_message as the deployment gets it. One with ciphertext keeps
// its form, with the provider's own content. One in text alone does so on OpenAI and Azure, and goes to
// every other deployment as a user message with the same parts: Bedrock refuses the item without
// ciphertext, other models have none, and a message of the assistant would tell an agent that it has
// already answered its task. The names stay out there, because the client writes the sender into the
// text that the agent reads.
func (r *ResolvedRequest) readableAgentMessage(item schemas.ResponsesMessage) (schemas.ResponsesMessage, bool) {
	if item.Content == nil {
		return item, false
	}
	parts, encrypted := slices.Clone(item.Content.ContentBlocks), false
	for index := range parts {
		if parts[index].Type != EncryptedPart || parts[index].EncryptedContent == nil {
			continue
		}
		encrypted = true
		// As with a compaction, an Azure pair whose hold then chose another deployment sends the
		// message as it came, and Azure refuses it.
		if content, own := r.OwnCiphertext(*parts[index].EncryptedContent); own {
			parts[index].EncryptedContent = &content
		}
	}
	switch {
	case encrypted:
		item.Content = &schemas.ResponsesMessageContent{ContentBlocks: parts}
		return item, true
	case r.Deployment.servesOpenAIModel(r.Provider, r.Route, schemas.OpenAI, schemas.Azure):
		return item, false
	}
	return schemas.ResponsesMessage{
		Type:    schemas.Ptr(schemas.ResponsesMessageTypeMessage),
		Role:    schemas.Ptr(schemas.ResponsesInputMessageRoleUser),
		Content: item.Content,
	}, true
}

// EncryptedParameters names the parameters of a function that its schema asks to have encrypted.
func EncryptedParameters(tool map[string]json.RawMessage) []string {
	if !bytes.Contains(tool["parameters"], []byte(`"encrypted"`)) {
		return nil
	}
	schema, _ := rawjson.Object(tool["parameters"])
	properties, _ := rawjson.Object(schema["properties"])
	var encrypted []string
	for name, raw := range properties {
		if parameter, _ := rawjson.Object(raw); rawJSONTrue(parameter["encrypted"]) {
			encrypted = append(encrypted, name)
		}
	}
	return encrypted
}

// BindArguments returns the arguments of a call that the deployment made with the ciphertext in the
// given parameters bound to the account that wrote it (BindCiphertext), and names the parameters that
// hold ciphertext. Every other byte stays as the model wrote it. A model that does not encrypt writes
// such an argument as text.
func (r *ResolvedRequest) BindArguments(arguments string, parameters []string) (bound string, encrypted []string) {
	encrypted = []string{}
	if r == nil || len(parameters) == 0 || !gjson.Valid(arguments) ||
		!r.Deployment.servesOpenAIModel(r.Provider, r.Route, openAIResponsesProviders...) {
		return arguments, encrypted
	}
	var out strings.Builder
	copied := 0
	gjson.Parse(arguments).ForEach(func(key, value gjson.Result) bool {
		if value.Type != gjson.String || !slices.Contains(parameters, key.String()) {
			return true
		}
		content := value.Raw[1 : len(value.Raw)-1]
		if !isCiphertext(content) {
			return true
		}
		start := value.Index + 1
		own := r.BindCiphertext(content)
		out.WriteString(arguments[copied:start])
		out.WriteString(own)
		copied = start + len(content)
		if !slices.Contains(r.boundArguments, own) {
			r.boundArguments = append(r.boundArguments, own)
		}
		if !slices.Contains(encrypted, key.String()) {
			encrypted = append(encrypted, key.String())
		}
		return true
	})
	out.WriteString(arguments[copied:])
	return out.String(), encrypted
}

// leastCiphertext is fewer bytes than any ciphertext has: OpenAI's shortest is a Fernet token of 100.
const leastCiphertext = 64

// isCiphertext reports whether the inside of a JSON string can be ciphertext, which is one long word
// without an escape, as a message to an agent never is.
func isCiphertext(content string) bool {
	return len(content) >= leastCiphertext && !strings.ContainsFunc(content, func(character rune) bool {
		return character <= ' ' || character > '~' || character == '"' || character == '\\'
	})
}

// readableFunctionCall returns an earlier function call as every deployment gets it: without
// encrypted_function_args, which only tells the client what its arguments are, and without the
// bindings of its ciphertext.
func readableFunctionCall(item schemas.ResponsesMessage) (schemas.ResponsesMessage, bool) {
	if item.ResponsesToolMessage == nil {
		return item, false
	}
	call := *item.ResponsesToolMessage
	changed := call.EncryptedFunctionArgs != nil
	call.EncryptedFunctionArgs = nil
	if call.Arguments != nil {
		if arguments := unboundArguments(*call.Arguments); arguments != *call.Arguments {
			call.Arguments, changed = &arguments, true
		}
	}
	if changed {
		item.ResponsesToolMessage = &call
	}
	return item, changed
}

// unboundArguments returns the arguments of an earlier call without the bindings of BindArguments. The
// provider takes any text there: the account that wrote the ciphertext reads the message, and every
// other model gets it as text that says nothing to it, so it rules no deployment out.
func unboundArguments(arguments string) string {
	if !strings.Contains(arguments, encryptedReasoningPrefix) && !strings.Contains(arguments, modelReasoningPrefix) || !gjson.Valid(arguments) {
		return arguments
	}
	var out strings.Builder
	copied := 0
	gjson.Parse(arguments).ForEach(func(_, value gjson.Result) bool {
		if value.Type != gjson.String {
			return true
		}
		content := value.Raw[1 : len(value.Raw)-1]
		for _, prefix := range [...]string{encryptedReasoningPrefix, modelReasoningPrefix} {
			account, provider, bound := cutBoundReasoning(content, prefix)
			if tag, _, _ := strings.Cut(account, "."); bound && len(tag) == billing.AccountTagLength && isCiphertext(provider) {
				start := value.Index + 1
				out.WriteString(arguments[copied:start])
				copied = start + len(content) - len(provider)
			}
		}
		return true
	})
	out.WriteString(arguments[copied:])
	return out.String()
}
