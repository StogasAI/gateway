package policy

import (
	"maps"
	"math/big"
	"sort"
	"strings"
	_ "time/tzdata"
)

type Value struct {
	Type    string
	Boolean bool
	Integer *big.Int
	Decimal *Decimal
	String  string
	Strings []string
}

type Values interface {
	PolicyValue(path string) (Value, bool)
	// PolicyTokenPrice returns the price per million tokens of a token meter
	// for a request whose prompt has promptTokens tokens.
	PolicyTokenPrice(meter string, promptTokens int64) (Value, bool)
	PolicyContext() *Context
}

func compareValues(left, right Value) int {
	if left.Type != right.Type {
		return 0
	}
	switch left.Type {
	case "boolean":
		return boolCompare(left.Boolean, right.Boolean)
	case "decimal":
		if left.Decimal == nil || right.Decimal == nil {
			return 0
		}
		return left.Decimal.Cmp(right.Decimal)
	case "integer":
		if left.Integer == nil || right.Integer == nil {
			return 0
		}
		return left.Integer.Cmp(right.Integer)
	case "string":
		return strings.Compare(left.String, right.String)
	default:
		return 0
	}
}

func boolCompare(left, right bool) int {
	if left == right {
		return 0
	}
	if !left {
		return -1
	}
	return 1
}

var exactFieldTypes = map[string]string{
	"deployment.promptCacheMinimumTokens":         "integer",
	"deployment.reasoningDefault":                 "string",
	"model.openWeights":                           "boolean",
	"model.baseModelIds":                          "string_list",
	"model.originAuthorIds":                       "string_list",
	"model.originCountries":                       "string_list",
	"model.reasonsPastOutputLimit":                "boolean",
	"model.refusalsRemoved":                       "boolean",
	"deployment.inputLimits.requestBytes":         "integer",
	"deployment.inputLimits.urlBytes":             "integer",
	"deployment.inputLimits.images.bytes":         "integer",
	"deployment.inputLimits.images.count":         "integer",
	"deployment.inputLimits.images.pixels":        "integer",
	"deployment.inputLimits.images.totalBytes":    "integer",
	"deployment.inputLimits.documents.bytes":      "integer",
	"deployment.inputLimits.documents.count":      "integer",
	"deployment.inputLimits.documents.pages":      "integer",
	"deployment.inputLimits.documents.totalBytes": "integer",
	"deployment.inputLimits.audio.bytes":          "integer",
	"deployment.inputLimits.audio.count":          "integer",
	"deployment.inputLimits.audio.seconds":        "integer",
	"deployment.inputLimits.audio.totalBytes":     "integer",
	"deployment.inputLimits.video.bytes":          "integer",
	"deployment.inputLimits.video.count":          "integer",
	"deployment.inputLimits.video.seconds":        "integer",
	"deployment.inputLimits.video.totalBytes":     "integer",
	"deployment.sampling.frequencyPenalty":        "boolean",
	"deployment.sampling.logitBias":               "boolean",
	"deployment.sampling.presencePenalty":         "boolean",
	"deployment.sampling.repetitionPenalty":       "boolean",
	"deployment.sampling.seed":                    "boolean",
	"deployment.sampling.temperature":             "boolean",
	"deployment.sampling.topK":                    "boolean",
	"deployment.sampling.topP":                    "boolean",
	"author.companyId":                            "string", "author.headquarteredCountry": "string", "author.name": "string", "author.id": "string",
	"deployment.approvalRequired": "boolean", "deployment.contextWindowTokens": "integer", "deployment.maxInputTokens": "integer",
	"deployment.dataHandling.endToEndEncrypted": "boolean", "deployment.dataHandling.processingLocation": "string",
	"deployment.dataHandling.processingWithin": "string_list", "deployment.dataHandling.retentionDays": "integer",
	"deployment.dataHandling.storageLocation": "string", "deployment.dataHandling.storageWithin": "string_list",
	"deployment.dataHandling.tee": "boolean", "deployment.dataHandling.teeVerified": "boolean",
	"deployment.dataHandling.trainingUse": "boolean", "deployment.dataHandling.zeroDataRetention": "boolean",
	"deployment.dataHandling.isolatedPromptCache": "boolean", "deployment.dataHandling.certifications": "string_list",
	"deployment.documentFormats.extensions": "string_list", "deployment.documentFormats.mediaTypes": "string_list",
	"deployment.hosting": "string", "deployment.companies": "string_list", "deployment.dataHandling.sharedWith": "string_list",
	"deployment.inputModalities": "string_list", "deployment.maxOutputTokens": "integer",
	"deployment.outputModalities": "string_list",
	"deployment.reasoning":        "string", "deployment.reasoningEfforts": "string_list",
	"deployment.reasoningMaxTokens.maximum": "integer", "deployment.reasoningMaxTokens.minimum": "integer",
	"deployment.retirementDate": "string", "deployment.upstream.chuteId": "string",
	"deployment.upstream.deploymentType": "string", "deployment.upstream.gpuCount": "integer",
	"deployment.upstream.inferenceGeo": "string",
	"deployment.upstream.model":        "string", "deployment.upstream.modelFormat": "string",
	"deployment.upstream.modelVersion": "string", "deployment.upstream.reasoningMode": "string",
	"deployment.upstream.serviceTier": "string", "deployment.weightPrecision": "string",
	"credential.accountOptions": "string_list",
	"credential.kind":           "string", "deployment.id": "string", "model.groupIds": "string_list",
	"model.maxOutputTokens": "integer", "model.name": "string", "model.reasoning": "string",
	"model.reasoningEfforts": "string_list", "model.reasoningMaxTokens.maximum": "integer",
	"model.reasoningMaxTokens.minimum": "integer", "model.releaseDate": "string", "model.id": "string",
	"provider.companyId": "string", "provider.headquarteredCountry": "string",
	"provider.name": "string", "provider.id": "string",
	"request.authentication": "string", "request.bodyBytes": "integer", "request.clientCountry": "string",
	"request.clientTools": "string_list", "request.clientWithin": "string_list",
	"request.hostedTools": "string_list",
	"request.interface":   "string", "request.keyExchange": "string", "request.maxOutputTokens": "integer",
	"request.mcpServers": "string_list", "request.mcpServersWithoutApproval": "string_list",
	"request.mcpTools": "string_list", "request.model": "string_list", "request.params": "string_list",
	"request.reasoningEffort": "string", "request.standardTextTokens": "integer",
	"request.store": "boolean", "request.storedInput": "boolean",
	"request.systemMessages": "boolean", "request.time": "timestamp", "request.transport": "string",
	"route.interface": "string", "route.postQuantumTls": "boolean", "route.id": "string",
}

func init() {
	// deployment.inferenceDataHandling holds the model call's own data handling, in the fields of
	// the joined view.
	for path, fieldType := range maps.Clone(exactFieldTypes) {
		if field, ok := strings.CutPrefix(path, "deployment.dataHandling."); ok {
			exactFieldTypes["deployment.inferenceDataHandling."+field] = fieldType
		}
	}
	for _, capability := range []string{
		"asyncTools", "customTools", "explicitPromptCaching", "functionCalling", "implicitPromptCaching",
		"parallelFunctionCalling", "programmaticToolCalling", "streaming", "structuredOutputs",
		"toolChoice", "toolChoiceNone", "toolResultDocuments", "toolResultImages", "toolSearch", "videoRead",
	} {
		exactFieldTypes["deployment.capabilities."+capability] = "boolean"
	}
	// Long prompt prices vary by deployment; blendedPrice reads them for a
	// stated prompt size.
	for _, meter := range []string{
		"cache_write_12h_input_tokens", "cache_write_1h_input_tokens", "cache_write_5m_input_tokens",
		"cache_write_input_tokens", "cached_input_tokens", "input_tokens", "output_tokens", "reasoning_tokens",
	} {
		exactFieldTypes["deployment.pricing."+meter+".per_1m_tokens"] = "decimal"
	}
}

func FieldType(path string) (string, bool) {
	fieldType, ok := exactFieldTypes[path]
	return fieldType, ok
}

func FieldPaths() []string {
	paths := make([]string, 0, len(exactFieldTypes))
	for path := range exactFieldTypes {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}
