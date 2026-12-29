package catalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles/filetype"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// DocumentFormats lists the file types a route's provider reads natively from a document
// part. Image and audio parts follow the deployment's input modalities; request-time text
// extraction runs first.
type DocumentFormats struct {
	MediaTypes []string `json:"mediaTypes"`
	Extensions []string `json:"extensions"`
}

// The policy vocabulary pass checks the form of each entry.
func validateDocumentFormats(value DocumentFormats) error {
	for _, values := range [][]string{value.MediaTypes, value.Extensions} {
		if values == nil {
			return errors.New("document formats must be explicit arrays")
		}
		for i := 1; i < len(values); i++ {
			if values[i-1] >= values[i] {
				return errors.New("document formats must be sorted and unique")
			}
		}
	}
	if len(value.MediaTypes) == 0 && len(value.Extensions) != 0 {
		return errors.New("file extensions require document media types")
	}
	return nil
}

// Attachment is an image, audio or document part of a user message or of a tool result, or the
// mask of an image generation tool, with what a deployment needs to read it.
type Attachment struct {
	// Path names the part in errors, such as messages[0].content[1], input[2].output[0] or
	// tools[1].input_image_mask.
	Path string
	// Kind is the part's type: image_url, input_image, computer_screenshot, input_audio, file or
	// input_file.
	Kind      string
	Responses bool
	// ToolResult says that the part is in a tool result, which only some deployments read images,
	// files and audio from (Capabilities.ToolResultImages and ToolResultDocuments).
	ToolResult bool
	// Instructions says that the part is in a system or a developer message, which hold only text for
	// Claude and Gemini.
	Instructions bool
	// URL, Data and ID are the part's sources: a URL, data URLs included, an inline payload and
	// a provider file ID. The checks read no more of a source than a data URL's header.
	URL, Data, ID string
	Filename      string
	FileType      string
	// extractable names an inline text file, Office file or PDF, which a deployment that reads it
	// gets as a file, and which text extraction turns into prompt text. It is zero for any other
	// attachment.
	extractable filetype.Type
	// mediaType is what the part and the start of its content say of its type, for the
	// policy's input.mediaTypes, and mediaTypeErr why the two disagree.
	mediaType    inputfiles.MediaType
	mediaTypeErr error
}

// fileType is the media type of a file as inputfiles.FileMediaType names it.
func (a Attachment) fileType() string {
	declared, _, _ := inputfiles.ParseInline(a.Data, a.FileType)
	return inputfiles.FileMediaType(declared, a.URL+a.ID, a.Filename)
}

// AttachmentError reports why the selected deployment cannot read an attachment, or nil when it
// can. Routing skips the deployments that cannot read a request's attachments with the same
// checks, so the two agree.
func AttachmentError(provider schemas.ModelProvider, deployment Deployment, attachment Attachment) error {
	return attachmentError(provider, deployment, attachment, "the selected deployment")
}

// routingSubject names the deployments of a refusal that routing gives, when no candidate is left.
const routingSubject = "any deployment that this request can use"

// attachmentError names the deployments that cannot read the attachment as subject.
func attachmentError(provider schemas.ModelProvider, deployment Deployment, attachment Attachment, subject string) error {
	if attachment.ToolResult {
		switch attachment.Kind {
		case "image_url", "input_image":
			if !deployment.Capabilities.ToolResultImages {
				return attachmentRefusal(attachment.Path, " images in tool results are not supported by "+subject)
			}
		case "file", "input_file":
			if !deployment.Capabilities.ToolResultDocuments {
				return attachmentRefusal(attachment.Path, " files in tool results are not supported by "+subject)
			}
		default:
			// The interfaces that carry files there carry audio too: OpenAI's Responses (capture
			// openai/tool-result-audio) and Gemini's (capture google-cloud/generate-content-file-types).
			if !deployment.Capabilities.ToolResultDocuments {
				return attachmentRefusal(attachment.Path, " audio in tool results is not supported by "+subject)
			}
		}
	}
	claude := deployment.UsesClaudeWire(provider)
	gemini := deployment.runsGemini()
	if attachment.Instructions && (claude || gemini) {
		return attachmentRefusal(attachment.Path, " attachments in system messages are not supported by "+subject)
	}
	// Google reads a file that it holds itself, whatever is in it, as it reads one at a URL. The
	// translation to Chat Completions carries such an image or file, and no such audio.
	inGoogle := gemini && attachment.Kind != "input_audio" && geminiFile(provider, attachment.ID) && cloudFetchesURLs(deployment)
	// Chat Completions, which a bridged deployment gets, has no image file IDs, and core carries a
	// file URL there only to Claude and Gemini.
	bridged := attachment.Responses && deployment.bridges(RouteResponses)
	modality := ""
	switch attachment.Kind {
	case "image_url", "input_image", "computer_screenshot":
		modality = "image"
		if attachment.Kind != "image_url" && attachment.ID != "" && !inGoogle && (claude || bridged) {
			return attachmentRefusal(attachment.Path, " image file IDs are not supported by "+subject)
		}
	case "input_audio":
		modality = "audio"
	case "file", "input_file":
		if class, _, _ := strings.Cut(attachment.fileType(), "/"); class == "video" && !slices.Contains(deployment.InputModalities, class) {
			return attachmentRefusal(attachment.Path, " video input is not supported by "+subject)
		}
		if bridged && attachment.URL != "" && !claude && !gemini {
			return attachmentRefusal(attachment.Path, " file URLs are not supported by "+subject)
		}
		if err := documentError(deployment, claude, gemini, attachment, subject); err != nil {
			return err
		}
	}
	if modality != "" && !slices.Contains(deployment.InputModalities, modality) {
		return attachmentRefusal(attachment.Path, " "+modality+" input is not supported by "+subject)
	}
	// A Claude file ID names a file in the Files API of Anthropic's own platform, which Claude that
	// a cloud hosts, on Azure too, lacks. Agent Platform and Bedrock have no Files API for their other
	// models either: Google refuses a file ID for Meta's Muse models (capture
	// google-cloud/responses-files), and takes the URI of an object in Cloud Storage for Gemini (capture
	// google-cloud/generate-content-storage-files), as Bedrock takes the S3 URL of a file (capture
	// aws/chat-completions-files).
	bedrockFile := provider == ProviderAWS && !claude && (attachment.Kind == "file" || attachment.Kind == "input_file")
	inS3 := bedrockFile && strings.HasPrefix(attachment.ID, "s3://")
	if attachment.ID != "" && !inS3 && !inGoogle && (gemini || claude && deployment.Hosting != CompanyAnthropic || CloudRunsModel(provider, deployment)) {
		return attachmentRefusal(attachment.Path, " file IDs are not supported by "+subject)
	}
	if (gemini || CloudRunsModel(provider, deployment)) && !cloudFetchesURLs(deployment) && remoteURL(attachment.URL) {
		return attachmentRefusal(attachment.Path, " URLs are not supported by "+subject+"; send the content inline")
	}
	// Bedrock's Chat Completions API reads the type of a file in the request from its filename alone,
	// and refuses one whose name has no extension that it lists (capture aws/chat-completions-files).
	if bedrockFile && !inS3 &&
		!slices.Contains(deployment.DocumentFormats.Extensions, strings.ToLower(filepath.Ext(attachment.Filename))) {
		return attachmentRefusal(attachment.Path, " needs a filename whose extension "+subject+" reads, such as .pdf")
	}
	return nil
}

func documentError(deployment Deployment, claude, gemini bool, attachment Attachment, subject string) error {
	path, formats := attachment.Path, deployment.DocumentFormats
	// Core sends a file URL on Chat Completions to Claude as a URL source and to Gemini in fileData,
	// and fetches it itself for OpenAI's format. Google refuses a file URL without a media type,
	// which core reads from file_type or the URL's extension (capture
	// google-cloud/generate-content-files). A file ID reaches Gemini as a URL too.
	if attachment.URL != "" && !attachment.Responses && !claude && !gemini {
		return attachmentRefusal(path, " file URLs on Chat Completions are not supported by "+subject+"; send the file in file_data or use Responses")
	}
	if attachment.FileType != "" && !claude && !gemini {
		return attachmentRefusal(path, " file_type is not supported by "+subject+"; name the media type in a base64 data URL")
	}
	if len(formats.MediaTypes) == 0 {
		return attachmentRefusal(path, " documents are not supported by "+subject)
	}
	if attachment.Data == "" && !gemini {
		return nil
	}
	extension := strings.ToLower(filepath.Ext(attachment.Filename))
	mediaType, _, err := inputfiles.ParseInline(attachment.Data, attachment.FileType)
	if err != nil {
		return APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: path + " " + err.Error(), Param: path}
	}
	if attachment.extractable.Family == filetype.Text {
		if _, ok := textDeclaration(claude, formats, mediaType, extension, strings.HasPrefix(attachment.Data, "data:")); ok {
			return nil
		}
	}
	if gemini {
		mediaType = GeminiFileType(deployment, mediaType, attachment.URL+attachment.ID, attachment.Filename)
		// Gemini reads an image, audio or a video in a file as in a part of its own, whatever format the
		// type names. Google says what a file that it holds or fetches lacks.
		class, _, _ := strings.Cut(mediaType, "/")
		if class != "text" && slices.Contains(deployment.InputModalities, class) || attachment.Data == "" && inputfiles.Untyped(mediaType) {
			return nil
		}
	}
	if !inputfiles.Untyped(mediaType) {
		if !slices.Contains(formats.MediaTypes, mediaType) {
			return attachmentRefusal(path, " is "+mediaType+", which is not supported by "+subject)
		}
	} else if !slices.Contains(formats.Extensions, extension) {
		return attachmentRefusal(path, " has no media type, and its filename extension is not supported by "+subject)
	}
	// Core sends untyped raw base64 to Claude as a PDF, and a raw file_type text/plain as literal
	// text, and Anthropic reads no application/octet-stream document.
	if claude && (mediaType == "application/octet-stream" || (!strings.HasPrefix(attachment.Data, "data:") && mediaType != "application/pdf" && !(mediaType == "" && extension == ".pdf"))) {
		return attachmentRefusal(path, " needs a base64 data URL that names its media type, such as application/pdf, for "+subject)
	}
	return nil
}

// textDeclaration reports whether a deployment with the document formats reads an inline text
// file as a file, and the media type that the file must then declare, or "" where its own
// declaration serves. mediaType and extension are what the file declares, and dataURL whether
// it is a data URL.
//
// A provider that reads text/plain reads any UTF-8 text under it, whatever the file's name:
// Anthropic takes no other text type, and OpenAI refuses the text types and extensions that it
// does not list, such as text/x-zig, but reads the same files as text/plain. Core reads a text
// file for Claude from a data URL alone.
func textDeclaration(claude bool, formats DocumentFormats, mediaType, extension string, dataURL bool) (string, bool) {
	typed := !inputfiles.Untyped(mediaType)
	listed := slices.Contains(formats.Extensions, extension)
	if typed {
		listed = slices.Contains(formats.MediaTypes, mediaType)
	}
	switch {
	case listed && (!claude || typed && dataURL):
		return "", true
	case slices.Contains(formats.MediaTypes, "text/plain"):
		return "text/plain", true
	}
	return "", false
}

// GeminiFileType is the media type under which a deployment of Gemini gets a file, which decides how Google
// reads it (captures google-ai-studio/count-tokens-file-types and google-cloud/generate-content-file-types):
// the type that the file declares, or that of its URL or its filename, and text/plain for text of a type
// that the deployment does not list, as textDeclaration has it for an inline file.
func GeminiFileType(deployment Deployment, declared, url, filename string) string {
	mediaType := inputfiles.FileMediaType(declared, url, filename)
	if filetype.IsText(mediaType) && !slices.Contains(deployment.DocumentFormats.MediaTypes, mediaType) {
		return "text/plain"
	}
	return mediaType
}

// textFileDeclaration reports whether the deployment reads an inline text file as a file, as
// textDeclaration does.
func textFileDeclaration(provider schemas.ModelProvider, deployment Deployment, attachment Attachment) (string, bool) {
	if attachmentError(provider, deployment, attachment, routingSubject) != nil {
		return "", false
	}
	mediaType, _, _ := inputfiles.ParseInline(attachment.Data, attachment.FileType)
	return textDeclaration(deployment.UsesClaudeWire(provider), deployment.DocumentFormats, mediaType,
		strings.ToLower(filepath.Ext(attachment.Filename)), strings.HasPrefix(attachment.Data, "data:"))
}

// AttachmentUnsupported is the code of a request whose attachment no candidate deployment reads.
const AttachmentUnsupported = "attachment_unsupported"

// attachmentRefusal refuses the attachment at path for reason, which follows the path.
func attachmentRefusal(path, reason string) error {
	return APIError{StatusCode: http.StatusBadRequest, Code: AttachmentUnsupported, Type: ErrorTypeInvalidRequest, Message: path + reason, Param: path}
}

// partRefusal answers a request with an attachment that the gateway cannot read as it was sent, and names
// its part.
func partRefusal(err error) error {
	public := APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: err.Error()}
	if part, ok := errors.AsType[*inputfiles.PartError](err); ok {
		public.Param = part.Path
	}
	return errors.Join(err, public)
}

// ManagedFileIDRefusal refuses a provider file ID that a credential of Stogas would send. A file
// ID names a file in the account that holds it, which is never Stogas's.
func ManagedFileIDRefusal(path string) error {
	return attachmentRefusal(path, " is a provider file ID, which only a BYOK credential can read")
}

// fileIDAccounts refuses a request with a provider file ID that more than one credential could
// serve. A file ID names a file in the account that holds it, and nothing tells which credential
// that is, so routing must not choose one.
func fileIDAccounts(attachment Attachment, candidates []*ResolvedRequest, credentials map[*ResolvedRequest][]int) error {
	count, fix := credentialSpread(candidates, credentials)
	if count <= 1 {
		return nil
	}
	return attachmentRefusal(attachment.Path, fmt.Sprintf(" is a provider file ID, which only the credential of the account that holds the file can read, and this request can use %d credentials; %s", count, fix))
}

// credentialSpread counts the credentials that the candidates can use, and says how a request
// narrows them to one.
func credentialSpread(candidates []*ResolvedRequest, credentials map[*ResolvedRequest][]int) (int, string) {
	seen := make(map[credentialCandidate]bool)
	// providers lists the providers of the credentials in candidate order, and counts their
	// credentials.
	var providers []schemas.ModelProvider
	counts := make(map[schemas.ModelProvider]int)
	for _, candidate := range candidates {
		for _, index := range credentials[candidate] {
			key := credentialCandidate{candidate.Provider, index}
			if seen[key] {
				continue
			}
			seen[key] = true
			if counts[key.provider] == 0 {
				providers = append(providers, key.provider)
			}
			counts[key.provider]++
		}
	}
	fix := "use a key with one credential for this model"
	// Naming a provider helps only where it leaves one credential.
	if i := slices.IndexFunc(providers, func(provider schemas.ModelProvider) bool { return counts[provider] == 1 }); i >= 0 {
		fix = "name the provider in the model, such as provider:" + string(providers[i]) + ", or " + fix
	}
	return len(seen), fix
}

// inputCheckRefusal refuses the attachment at path, which setting, input.asciiOnly or
// plugins.redaction, cannot check, since it reads only text.
func (p RequestPolicy) inputCheckRefusal(path, setting string) error {
	return refusalBy(attachmentRefusal(path, " is an attachment, which "+setting+" cannot check"), p.refusedBy(p.Config.InputCheckOrigin()))
}

// textExtractionHint ends the refusal of an inline text file, Office file or PDF that a pair
// whose policy does not extract it cannot read. Text extraction turns the file into text, which
// every deployment and input check reads. It names the setting that decides for the file: its media
// type where the pair's policy sets one, and otherwise its family.
func textExtractionHint(file filetype.Type, extraction policy.TextExtraction) string {
	key := string(file.Family)
	if _, ok := extraction[file.MediaType]; ok {
		key = file.MediaType
	}
	return ". Set plugins.textExtraction." + key + " to auto to send it as text"
}

// CloudRunsModel reports whether AWS or Google runs a deployment's model itself, rather than
// Anthropic, which runs Claude on both clouds.
func CloudRunsModel(provider schemas.ModelProvider, deployment Deployment) bool {
	return (provider == ProviderAWS || provider == ProviderGoogleCloud) && deployment.Hosting != CompanyAnthropic
}

// cloudFetchesURLs reports whether AWS or Google, running the deployment's model, fetches a URL in a
// request. Bedrock takes an image only inline or from S3 (capture aws/chat-completions-files), and
// Agent Platform refuses an image URL for open models (capture google-cloud/chat-completions-files).
// Google fetches a URL for Meta's Muse models, which read only images and PDFs (capture
// google-cloud/responses-files), and for Gemini, which reads whatever it fetched, audio and video
// included (captures google-cloud/generate-content-files and google-ai-studio/count-tokens-files). So
// only a Gemini deployment that reads audio and video takes a URL: the catalog lists them only where
// its input price holds for them.
func cloudFetchesURLs(deployment Deployment) bool {
	if deployment.runsGemini() {
		return slices.Contains(deployment.InputModalities, "audio") && slices.Contains(deployment.InputModalities, "video")
	}
	return schemas.ModelProvider(deployment.RouteID) == CoreProviderGoogleCloudMetaResponses
}

// aiStudioFiles is the address of the Files API of Google AI Studio. The URI of a file there is this
// address and the file's name, which is files/ and an ID.
const aiStudioFiles = "https://generativelanguage.googleapis.com/v1beta/"

// geminiFile reports a file ID that names a file which the provider reads for Gemini: on Google AI
// Studio the name or the URI that its Files API gives an uploaded file, and on Agent Platform the URI
// of an object in Cloud Storage.
func geminiFile(provider schemas.ModelProvider, id string) bool {
	if provider == ProviderGoogleAIStudio {
		return strings.HasPrefix(strings.TrimPrefix(id, aiStudioFiles), "files/")
	}
	return strings.HasPrefix(id, "gs://")
}

// GeminiFileURI is the URI of the file that a file ID names for Gemini (geminiFile).
func GeminiFileURI(provider schemas.ModelProvider, id string) string {
	if provider == ProviderGoogleAIStudio {
		return aiStudioFiles + strings.TrimPrefix(id, aiStudioFiles)
	}
	return id
}

// remoteURL reports a URL that names content elsewhere, as a data URL does not.
func remoteURL(url string) bool {
	return url != "" && !strings.HasPrefix(url, "data:")
}

// checkedMediaType returns the media type that a policy's input.mediaTypes checks for an
// attachment on the deployment: the type that the attachment shows, or none for a URL or a file ID
// that Google fetches. It reads what it fetched by its content, whatever the part or a declared type
// says: for Gemini, a web page that the request calls an image as text and an MP3 as audio, and for
// Meta's Muse models a PDF at an image URL (captures google-cloud/generate-content-files,
// google-ai-studio/count-tokens-files and google-cloud/responses-files).
func checkedMediaType(deployment Deployment, shown inputfiles.MediaType) inputfiles.MediaType {
	if shown.Value == "" && cloudFetchesURLs(deployment) {
		return inputfiles.MediaType{}
	}
	return shown
}

// mediaTypeRefusal refuses the attachment at path when input.mediaTypes of the policies refuse its
// type, or cannot tell it, or nil.
func (p RequestPolicy) mediaTypeRefusal(path string, mediaType inputfiles.MediaType, resolveErr error) error {
	types := p.Config.MediaTypes()
	reason := " is " + mediaType.Value + ", which input.mediaTypes refuses"
	switch {
	case types == nil:
		return nil
	case resolveErr != nil:
		reason, mediaType = " "+resolveErr.Error(), inputfiles.MediaType{}
	case !types.Refuses(mediaType.Class, mediaType.Value):
		return nil
	case mediaType.Value == "":
		reason = " has no media type that input.mediaTypes can check; send it inline with its media type"
	}
	return refusalBy(attachmentRefusal(path, reason), p.refusedBy(p.Config.MediaTypesOrigin(mediaType.Class, mediaType.Value)))
}

// attachmentPair is what routing knows, before any plugin is opened, about how a pair reads
// attachments.
type attachmentPair struct {
	selection routingSelection
	policy    RequestPolicy
	// extraction gives the mode of each inline file. The pair reads a file whose mode is not
	// off whatever its deployment reads, as a file or as text. Text extraction is never
	// encrypted.
	extraction policy.TextExtraction
	// check names the setting that refuses an attachment that stays opaque, input.asciiOnly or
	// plugins.redaction, or is "".
	check string
}

func newAttachmentPair(selection routingSelection, value RequestPolicy) attachmentPair {
	return attachmentPair{selection: selection, policy: value, extraction: value.Config.TextExtraction(), check: value.Config.InputCheck()}
}

// typeRefusal reports why the pair's policy refuses an attachment's media type, or nil.
func (p attachmentPair) typeRefusal(attachment Attachment) error {
	return p.policy.mediaTypeRefusal(attachment.Path, checkedMediaType(*p.selection.deployment, attachment.mediaType), attachment.mediaTypeErr)
}

// refusal reports why the pair cannot read an attachment, as the preparation of the pair would
// refuse it, or nil when it can. subject names the deployments in question.
func (p attachmentPair) refusal(attachment Attachment, subject string) error {
	if err := p.typeRefusal(attachment); err != nil {
		return err
	}
	if p.extraction.Extracts(attachment.extractable) {
		return nil
	}
	if err := attachmentError(p.selection.provider, *p.selection.deployment, attachment, subject); err != nil {
		return err
	}
	if p.check != "" {
		return p.policy.inputCheckRefusal(attachment.Path, p.check)
	}
	return nil
}

// reads reports whether the pair reads every attachment.
func (p attachmentPair) reads(attachments []Attachment) bool {
	for _, attachment := range attachments {
		if p.refusal(attachment, routingSubject) != nil {
			return false
		}
	}
	return true
}

// deploymentReads reports whether a deployment reads every attachment that no policy can make
// readable. An inline text file, Office file or PDF counts as read, since a policy can extract
// it.
func deploymentReads(attachments []Attachment, selection routingSelection) bool {
	for _, attachment := range attachments {
		if attachment.extractable.Family == "" && attachmentError(selection.provider, *selection.deployment, attachment, routingSubject) != nil {
			return false
		}
	}
	return true
}

// attachmentReason is a refusal that pairs give an attachment, with their deployments, and with the
// policy that decided for each pair.
type attachmentReason struct {
	pair        attachmentPair
	message     string
	deployments []string
	by          []billing.RefusedBy
}

// attachmentsRefusal explains why none of the pairs reads the request's attachments: the first
// attachment that none of them reads, with the reasons of the pairs, or else that no pair reads
// them all together. Retrying cannot change the answer, so the request ends at once.
func attachmentsRefusal(attachments []Attachment, pairs []attachmentPair) error {
	// split lists the attachments that some pair reads and another does not. Each pair refuses an
	// attachment, so when every attachment has a reader, at least two are split.
	var split []string
	for _, attachment := range attachments {
		var reasons []attachmentReason
		read := false
		for _, pair := range pairs {
			err := pair.refusal(attachment, routingSubject)
			if err == nil {
				read = true
				continue
			}
			refusal := PublicError(err)
			i := slices.IndexFunc(reasons, func(reason attachmentReason) bool { return reason.message == refusal.Message })
			if i < 0 {
				i = len(reasons)
				reasons = append(reasons, attachmentReason{pair: pair, message: refusal.Message})
			}
			reasons[i].by = append(reasons[i].by, refusal.RefusedBy)
			if id := pair.selection.deployment.ID; !slices.Contains(reasons[i].deployments, id) {
				reasons[i].deployments = append(reasons[i].deployments, id)
			}
		}
		switch {
		case !read:
			return unreadAttachment(attachment, reasons)
		case len(reasons) > 0:
			split = append(split, attachment.Path)
		}
	}
	return APIError{
		StatusCode: http.StatusBadRequest, Code: AttachmentUnsupported, Type: ErrorTypeInvalidRequest, Param: split[0],
		Message: strings.Join(split, ", ") + " are not supported together by " + routingSubject + "; send them in separate requests",
	}
}

// unreadAttachment refuses an attachment that no pair reads. Where the pairs give one reason, it
// names every deployment that this request can use, and otherwise each reason names the
// deployments that give it, so that the refusal holds for every pair.
func unreadAttachment(attachment Attachment, reasons []attachmentReason) error {
	refusal := PublicError(reasons[0].pair.refusal(attachment, routingSubject))
	var by []billing.RefusedBy
	messages := make([]string, len(reasons))
	for i, reason := range reasons {
		by = append(by, reason.by...)
		slices.Sort(reason.deployments)
		messages[i] = PublicError(reason.pair.refusal(attachment, namedIDs(reason.deployments))).Message
	}
	refusal.RefusedBy = together(by)
	if len(reasons) > 1 {
		refusal.Message = strings.Join(messages, ". ")
	}
	// Text extraction makes an inline text file, Office file or PDF readable to every pair whose
	// policy allows its type, and a pair that extracts it reads it.
	if i := slices.IndexFunc(reasons, func(reason attachmentReason) bool { return reason.pair.typeRefusal(attachment) == nil }); i >= 0 && attachment.extractable.Family != "" {
		refusal.Message += textExtractionHint(attachment.extractable, reasons[i].pair.extraction)
	}
	return refusal
}

// requestAttachments lists the attachments of the request's messages and tool results, and the
// masks of its image generation tools, so that routing can skip the candidates that cannot read
// them. A part that fails its checks on any deployment, such as one with two sources, is left
// to those checks.
func requestAttachments(raw map[string]json.RawMessage, route Route) []Attachment {
	field, responses := "messages", route == RouteResponses
	var attachments []Attachment
	if responses {
		field = "input"
		attachments = maskAttachments(raw["tools"])
	}
	value := bytes.TrimSpace(raw[field])
	if len(value) == 0 || value[0] != '[' || !attachmentNamed(value) {
		return attachments
	}
	items, err := rawjson.Array(value)
	if err != nil {
		return attachments
	}
	for i, itemRaw := range items {
		item, err := rawjson.Object(itemRaw)
		if err != nil {
			continue
		}
		parts, ok := inputfiles.Parts(item, responses)
		if !ok {
			continue
		}
		blocks, paths, err := parts.Blocks(item, fmt.Sprintf("%s[%d]", field, i))
		if err != nil {
			continue
		}
		for j, blockRaw := range blocks {
			block, err := rawjson.Object(blockRaw)
			if err != nil {
				continue
			}
			if attachment, ok := readAttachment(block, paths[j], responses); ok {
				attachment.ToolResult, attachment.Instructions = parts.ToolResult, parts.Instructions
				attachments = append(attachments, attachment)
			}
		}
	}
	return attachments
}

// maskAttachments lists the mask of each image generation tool as the image attachment that the
// image model reads, which the request's checks read as an input_image part (inputfiles.MaskBlock).
func maskAttachments(tools json.RawMessage) []Attachment {
	if !bytes.Contains(tools, []byte("input_image_mask")) {
		return nil
	}
	list, err := rawjson.Array(tools)
	if err != nil {
		return nil
	}
	var attachments []Attachment
	for i, rawTool := range list {
		tool, err := rawjson.Object(rawTool)
		if err != nil {
			continue
		}
		if block, ok := inputfiles.MaskBlock(tool); ok {
			if attachment, ok := readAttachment(block, fmt.Sprintf("tools[%d].input_image_mask", i), true); ok {
				attachments = append(attachments, attachment)
			}
		}
	}
	return attachments
}

// attachmentNamed reports whether messages name an attachment's type or member, so that a
// request with text only reads no message.
func attachmentNamed(messages []byte) bool {
	for _, name := range []string{`"image_url"`, `"input_image"`, `"computer_screenshot"`, `"input_audio"`, `"file"`, `"input_file"`} {
		if bytes.Contains(messages, []byte(name)) {
			return true
		}
	}
	return false
}

// readAttachment reads a content part as its checks do. It reports false for a part that is not
// an attachment, or that the request's preparation refuses on any deployment.
func readAttachment(block map[string]json.RawMessage, path string, responses bool) (Attachment, bool) {
	attachment := Attachment{Path: path, Kind: rawStringValue(block["type"]), Responses: responses}
	holderKey, urlKey, dataKey, idKey, formatKey := "", "", "", "", ""
	document := false
	switch {
	case !responses && attachment.Kind == "image_url":
		holderKey, urlKey = "image_url", "url"
	case responses && (attachment.Kind == "input_image" || attachment.Kind == "computer_screenshot"):
		urlKey, idKey = "image_url", "file_id"
	case !responses && attachment.Kind == "input_audio":
		holderKey, dataKey, formatKey = "input_audio", "data", "format"
	case responses && attachment.Kind == "input_audio":
		urlKey, idKey = "audio_url", "file_id"
	case !responses && attachment.Kind == "file":
		holderKey, document = "file", true
	case responses && attachment.Kind == "input_file":
		document = true
	default:
		return Attachment{}, false
	}
	if document {
		urlKey, dataKey, idKey = "file_url", "file_data", "file_id"
	}
	holder := block
	if holderKey != "" {
		var err error
		if holder, err = rawjson.Object(block[holderKey]); err != nil {
			return Attachment{}, false
		}
	}
	valid := true
	read := func(key string, head bool) string {
		if key == "" || !valid {
			return ""
		}
		value, ok := attachmentString(holder[key], head)
		valid = ok
		return value
	}
	attachment.URL, attachment.Data, attachment.ID = read(urlKey, true), read(dataKey, true), read(idKey, false)
	if document {
		attachment.Filename, attachment.FileType = read("filename", false), read("file_type", false)
	}
	format := read(formatKey, false)
	sources := 0
	for _, source := range []string{attachment.URL, attachment.Data, attachment.ID} {
		if source != "" {
			sources++
		}
	}
	if !valid || sources != 1 {
		return Attachment{}, false
	}
	inline := attachment.Data
	if strings.HasPrefix(attachment.URL, "data:") {
		inline = attachment.URL
	}
	declared, payload := "", ""
	if inline != "" {
		var err error
		if declared, payload, err = inputfiles.ParseInline(inline, attachment.FileType); err != nil {
			return Attachment{}, false
		}
		if document {
			attachment.extractable = inputfiles.Extractable(declared, payload, attachment.Filename)
		}
	}
	if format != "" {
		declared = inputfiles.AudioMediaType(format)
	}
	attachment.mediaType, attachment.mediaTypeErr = inputfiles.ResolveMediaType(attachment.Kind, declared, attachment.Filename, payload)
	return attachment, true
}

// attachmentHeadBytes is how much of a long source routing decodes beyond a data URL's header:
// enough for content sniffing to read the same bytes as the request's preparation, however the
// JSON escapes them, which takes at most six bytes for each character.
const attachmentHeadBytes = 6 * inputfiles.SniffChars

// attachmentString reads a member that the checks take only as a string with text, as "" where
// it is absent. A null member fails, as the checks refuse it. head decodes a long value only in
// part, so that routing never copies a file: see stringHead.
func attachmentString(raw json.RawMessage, head bool) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return "", true
	}
	if head && len(raw) > attachmentHeadBytes && raw[0] == '"' {
		raw = stringHead(raw)
	}
	var value string
	if err := sonic.Unmarshal(raw, &value); err != nil || strings.TrimSpace(value) == "" {
		return "", false
	}
	return value, true
}

// stringHead cuts a JSON string longer than attachmentHeadBytes to what routing reads of it: a
// prefix of at most attachmentHeadBytes, after the comma that ends a data URL's header, since no
// escape holds a comma, that splits no escape and no character.
func stringHead(raw json.RawMessage) json.RawMessage {
	end := attachmentHeadBytes
	if bytes.HasPrefix(raw[1:], []byte("data:")) {
		if comma := bytes.IndexByte(raw, ','); comma >= 0 {
			end += comma + 1
		}
	}
	if end >= len(raw)-1 {
		return raw
	}
	for i := 1; i < end; i++ {
		if raw[i] != '\\' {
			continue
		}
		size := 2
		if raw[i+1] == 'u' {
			size = 6
		}
		if i+size > end {
			end = i
			break
		}
		i += size - 1
	}
	for end > 1 && !utf8.RuneStart(raw[end]) {
		end--
	}
	return append(slices.Clip(raw[:end]), '"')
}
