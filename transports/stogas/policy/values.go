package policy

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"

	"github.com/maximhq/bifrost/transports/stogas/location"
)

// ReasoningEfforts is the effort scale from least to most reasoning.
var ReasoningEfforts = []string{"minimal", "low", "medium", "high", "xhigh", "max"}

// Certifications lists, in the catalog's order, the audits and authorizations that a deployment's
// service can hold, hipaa-eligible for a service whose company signs a business associate
// agreement for it, and hipaa for a request whose credential holds that agreement.
var Certifications = []string{
	"soc2-type2", "iso-27001", "iso-27017", "iso-27018", "iso-27701", "iso-42001", "pci-dss", "csa-star-level-2",
	"hipaa-eligible", "hipaa", "fedramp-moderate", "fedramp-high", "dod-il2", "dod-il4", "dod-il5",
}

// RequestParams names what a request can set beside its prompt, in one name for every API, and says whether a
// deployment that lacks the parameter serves the request without it (DropParameters). A parameter that the request
// record holds has its name there (request_params). The names are ours and not the client's, so the records of a call
// hold no text of a request. A deployment that lacks one of the tools leaves out that tool alone.
var RequestParams = map[string]bool{
	"access_programs": false, "cache_control": true, "client_metadata": false, "context_management": false,
	"conversation": false, "diagnostics": true, "encryption_keys": false, "frequency_penalty": true, "image": true,
	"include": false, "labels": true, "logit_bias": false, "logprobs": false, "max_output_tokens": false,
	"max_tool_calls": false, "metadata": false, "model": false, "parallel_tool_calls": true, "plugins": false,
	"policy": false, "prediction": true, "presence_penalty": true, "previous_response_id": false,
	"prompt_cache_key": true, "prompt_cache_options": true, "prompt_cache_retention": true, "provider": false,
	"reasoning_context": true, "reasoning_effort": true, "reasoning_enabled": true, "reasoning_max_tokens": true,
	"reasoning_mode": false, "reasoning_summary": true, "repetition_penalty": true, "request_country": false,
	"response_format": false, "safeguards": false, "safety_identifier": true, "seed": true, "service_tier": true,
	"session_id": false, "stop_sequences": false, "store": false, "stream": false, "stream_options": false,
	"task_budget": true, "temperature": true, "tool_choice": false, ToolSettings: true, "tools": true, "top_k": true,
	"top_logprobs": false, "top_p": true, "truncation": true, UnknownFields: true, "user": true, "verbosity": true,
}

const (
	// ToolSettings is the parameter that a request sets with what only tunes one of its tools, such as the context size
	// of a web search or the grammar of a custom tool.
	ToolSettings = "tool_settings"
	// UnknownFields is the parameter that a request sets with any field, or any value of anthropic-beta, that the
	// gateway does not know.
	UnknownFields = "unknown_fields"
)

// paramFields are the fields that write a parameter under another name in one of the APIs. A dot stands before a
// member of an object.
var paramFields = map[string][]string{
	"max_output_tokens":    {"max_completion_tokens", "max_tokens"},
	"reasoning_context":    {"reasoning.context"},
	"reasoning_effort":     {"reasoning.effort"},
	"reasoning_enabled":    {"reasoning.enabled"},
	"reasoning_max_tokens": {"reasoning.max_tokens"},
	"reasoning_mode":       {"reasoning.mode"},
	"reasoning_summary":    {"reasoning.summary", "reasoning.generate_summary", "reasoning.display", "reasoning_display"},
	"response_format":      {"text.format"},
	"stop_sequences":       {"stop"},
	"tools":                {"web_search_options"},
	"verbosity":            {"text.verbosity"},
}

var paramsByField = func() map[string]string {
	params := map[string]string{}
	for name, fields := range paramFields {
		for _, field := range fields {
			params[field] = name
		}
	}
	return params
}()

// ParamOf names the parameter that a field of a request writes.
func ParamOf(field string) string { return cmp.Or(paramsByField[field], field) }

// ParamFields lists the fields that write a parameter in one of the APIs.
func ParamFields(name string) []string {
	return append([]string{name}, paramFields[name]...)
}

// paramDomain holds the parameters, and droppedDomain those that a deployment can lack.
var (
	paramDomain = fieldDomain{func(value string) bool { _, known := RequestParams[value]; return known },
		"the name of a parameter, such as 'temperature' or 'max_output_tokens'", meantParam}
	droppedDomain = fieldDomain{func(value string) bool { return RequestParams[value] },
		"a parameter that a deployment can leave out, such as 'seed' or 'unknown_fields'", meantParam}
)

func meantParam(value string) (string, bool) { return ParamOf(value), true }

// fieldDomain describes the strings that a field, or an item of a list field, can hold when they
// form a closed set or have a fixed form. A comparison with any other string could never match, so
// it fails at save, and the catalog loader rejects a catalog value outside the domain.
type fieldDomain struct {
	valid func(string) bool
	hint  string
	// meant, when set, names the valid value that a refused one stands for, such as the same in another case.
	meant func(string) (string, bool)
}

// places are the catalog's places when a policy is saved, so that a location that no catalog
// lists fails at once rather than matching nothing. The gateway leaves them nil and checks only
// a location's form: its catalog can list places that the compiler that saved a policy did not.
var places *location.Places

// CheckPlaces makes each location in a policy one of these places, or unknown, or none for
// storage. Control's policy compiler calls it with the places of the catalog that it embeds.
func CheckPlaces(known *location.Places) {
	places = known
}

// companies are the catalog's companies when a policy is saved, so that a company that no catalog
// lists fails at once. The gateway leaves them nil and checks only an ID's form, as for places.
var companies map[string]bool

// CheckCompanies makes each company in a policy one of these, or unknown. Control's policy
// compiler calls it with the companies of the catalog that it embeds.
func CheckCompanies(known []string) {
	companies = nil
	if known != nil {
		companies = make(map[string]bool, len(known))
		for _, id := range known {
			companies[id] = true
		}
	}
}

func validLocation(value string, storage bool) bool {
	if places != nil {
		return places.Valid(value, storage)
	}
	return location.Form(value) && (storage || value != location.None)
}

func meantPlace(value string) (string, bool) {
	if places == nil {
		return "", false
	}
	return places.Fold(value)
}

func meantCountry(value string) (string, bool) {
	upper := strings.ToUpper(value)
	return upper, countryCode(upper)
}

var (
	catalogID = patternDomain(`^[a-z0-9][a-z0-9._-]*$`, "a catalog ID, which uses letters, digits, '.', '_' and '-'")
	modelTerm = fieldDomain{func(value string) bool { _, _, ok := modelFieldTerm(value); return ok },
		"one term with its kind, which is " + strings.Join(SelectionKinds[:len(SelectionKinds)-1], ", ") + " or " +
			SelectionKinds[len(SelectionKinds)-1] + ", such as 'model:gpt-5.6-sol' or 'group:claude'", nil}
	country = fieldDomain{countryCode, "an uppercase ISO country code, such as 'US'", meantCountry}
	// An author whose company no source names, such as a person who publishes weights under a
	// pseudonym, has unknown headquarters, and a client can be in no known country.
	countryOrUnknown = fieldDomain{func(value string) bool { return value == location.Unknown || countryCode(value) },
		"an uppercase ISO country code, such as 'US', or 'unknown'", meantCountry}
	// The places of a client are the entries of access.countries.
	clientPlace = fieldDomain{func(value string) bool { return value == location.Unknown || countryEntry(value) },
		"a country or a region of the catalog, such as 'DE' or 'eu', or 'unknown'", meantEntry}
	processingLocation = fieldDomain{func(value string) bool { return validLocation(value, false) },
		"a location that the catalog lists, such as 'eu', 'world', 'unknown' or 'DE'", meantPlace}
	storageLocation = fieldDomain{func(value string) bool { return validLocation(value, true) },
		"a location that the catalog lists, such as 'none', 'eu', 'world' or 'DE'", meantPlace}
	// A geography, or one Region of AWS or Google Cloud, which is a place under its cloud's ID.
	inferenceGeo = fieldDomain{func(value string) bool {
		return slices.Contains([]string{"global", "us", "eu", "jp", "au", "in", "ca"}, value) ||
			validLocation("aws-"+value, false) || validLocation("google-cloud-"+value, false)
	}, "'global', 'us', 'eu', 'jp', 'au', 'in', 'ca' or one Region of AWS or Google Cloud, such as 'eu-west-1' or 'us-east5'", nil}
	catalogDate = fieldDomain{func(value string) bool {
		_, err := time.Parse(time.DateOnly, value)
		return err == nil
	}, "a date such as '2027-01-31'", nil}
	interfaces = oneOf("chat_completions", "responses", "messages")
	// A provider's API at a route: a client API, or Gemini's own.
	providerInterfaces = oneOf("chat_completions", "responses", "messages", "generate_content")
	// A remote MCP server reads as its URL's lowercase host, or as connector: or tunnel: and the
	// lowercase ID, and each of its tools as the server, a slash and the tool's name, or * for every
	// tool.
	// A server name never holds a #, so the # of a tool's entry always ends the server.
	mcpServer = patternDomain(`^`+mcpServerPattern+`$`,
		"a server's host and path, such as 'mcp.example.com/mcp', or an ID, such as 'connector:connector_gmail'")
	mcpTool = patternDomain(`^`+mcpServerPattern+`#.+$`,
		"a server and one of its tools, such as 'mcp.example.com/mcp#search', or 'mcp.example.com/mcp#*' for every tool")
	// A company that receives requests: one that the catalog lists, or unknown for one that the
	// provider does not name.
	company = fieldDomain{func(value string) bool {
		if companies != nil {
			return companies[value] || value == "unknown"
		}
		return catalogID.valid(value)
	}, "a company that the catalog lists, such as 'anthropic', or 'unknown'", nil}
	reasoning  = oneOf("unsupported", "optional", "required")
	modalities = oneOf("text", "image", "audio", "video")
	efforts    = oneOf(ReasoningEfforts...)
	// How much a model reasons: an effort, none, or enabled where the model has no efforts.
	reasoningLevel = oneOf(append([]string{"none", "enabled"}, ReasoningEfforts...)...)
)

// mcpServerPattern matches the names that the gateway gives a remote MCP server
// (catalog.MCPServerNames): a connector or tunnel ID after its prefix, or a host, a port that is
// not the scheme's own, and a path.
const mcpServerPattern = `(?:(?:connector|tunnel):[a-z0-9._-]+|(?:\[[0-9a-f:.]+\]|[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)(?::[0-9]{1,5})?/[!-"$->@-\[\]-~]*)`

var fieldDomains = map[string]fieldDomain{
	"author.id":                                  catalogID,
	"author.headquarteredCountry":                countryOrUnknown,
	"model.id":                                   catalogID,
	"model.authorId":                             catalogID,
	"model.baseModelIds":                         catalogID,
	"model.groupIds":                             catalogID,
	"model.originAuthorIds":                      catalogID,
	"model.originCountries":                      countryOrUnknown,
	"model.reasoning":                            reasoning,
	"model.reasoningEfforts":                     efforts,
	"model.releaseDate":                          catalogDate,
	"deployment.id":                              catalogID,
	"deployment.modelId":                         catalogID,
	"deployment.hosting":                         company,
	"deployment.companies":                       company,
	"deployment.dataHandling.sharedWith":         company,
	"deployment.dataHandling.certifications":     oneOf(Certifications...),
	"author.companyId":                           company,
	"provider.companyId":                         company,
	"deployment.inputModalities":                 modalities,
	"deployment.outputModalities":                modalities,
	"deployment.reasoning":                       reasoning,
	"deployment.reasoningEfforts":                efforts,
	"deployment.reasoningDefault":                reasoningLevel,
	"deployment.retirementDate":                  catalogDate,
	"deployment.weightPrecision":                 oneOf("fp32", "bf16", "fp16", "fp8", "fp6", "fp4", "nvfp4", "mxfp4", "int8", "int4", "unknown"),
	"deployment.dataHandling.processingLocation": processingLocation,
	"deployment.dataHandling.processingWithin":   processingLocation,
	"deployment.dataHandling.storageLocation":    storageLocation,
	"deployment.dataHandling.storageWithin":      storageLocation,
	"deployment.documentFormats.extensions":      patternDomain(`^\.[a-z0-9][a-z0-9._+-]*$`, "a lowercase extension with its dot, such as '.pdf'"),
	"deployment.documentFormats.mediaTypes":      patternDomain(`^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$`, "a lowercase media type, such as 'application/pdf'"),
	"deployment.upstream.chuteId": patternDomain(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
		"a lowercase UUID"),
	"deployment.upstream.deploymentType": oneOf("global_standard", "data_zone_standard_us", "data_zone_standard_eu",
		"data_zone_standard_apac", "regional_standard_au", "instant"),
	"deployment.upstream.inferenceGeo":  inferenceGeo,
	"deployment.upstream.modelFormat":   oneOf("OpenAI", "OpenAI-OSS", "Anthropic", "DeepSeek", "Fireworks", "Meta", "Mistral AI", "MoonshotAI", "xAI"),
	"deployment.upstream.reasoningMode": oneOf("pro"),
	"deployment.upstream.serviceTier":   oneOf("standard", "flex", "fast", "ultrafast"),
	"route.id":                          catalogID,
	"route.providerId":                  catalogID,
	"route.interface":                   providerInterfaces,
	"route.acceptedInterfaces":          interfaces,
	"provider.id":                       catalogID,
	"provider.headquarteredCountry":     country,
	"request.hostedTools":               oneOf("web_search", "web_search_cached", "web_fetch", "mcp", "file_search", "code_interpreter", "shell", "image_generation", "enterprise_web_search", "google_maps", "vertex_ai_search", "unknown"),
	"credential.accountOptions":         catalogID,
	"credential.kind":                   oneOf("managed", "stored", "encrypted"),
	"request.authentication":            oneOf(authentications...),
	"request.clientCountry":             countryOrUnknown,
	"request.clientWithin":              clientPlace,
	"request.interface":                 interfaces,
	"request.keyExchange":               oneOf(keyExchanges...),
	"request.mcpServers":                mcpServer,
	"request.mcpServersWithoutApproval": mcpServer,
	"request.mcpTools":                  mcpTool,
	"request.model":                     modelTerm,
	"request.params":                    paramDomain,
	"request.reasoningEffort":           reasoningLevel,
	"request.transport":                 oneOf(transports...),
}

// The model call's own data handling takes the values of the joined view.
func init() {
	for path, domain := range maps.Clone(fieldDomains) {
		if field, ok := strings.CutPrefix(path, "deployment.dataHandling."); ok {
			fieldDomains["deployment.inferenceDataHandling."+field] = domain
		}
	}
}

// modelFieldTerm reads a kind:ID term as request.model lists it.
func modelFieldTerm(value string) (kind, id string, ok bool) {
	kind, id, ok = strings.Cut(value, ":")
	return kind, id, ok && slices.Contains(SelectionKinds[:], kind) && nodeIDPattern.MatchString(id)
}

func oneOf(values ...string) fieldDomain {
	quoted := make([]string, len(values))
	for index, value := range values {
		quoted[index] = "'" + value + "'"
	}
	hint := quoted[len(quoted)-1]
	if len(quoted) > 1 {
		hint = strings.Join(quoted[:len(quoted)-1], ", ") + " or " + hint
	}
	return fieldDomain{func(value string) bool { return slices.Contains(values, value) }, hint, nil}
}

func patternDomain(pattern, hint string) fieldDomain {
	return fieldDomain{regexp.MustCompile(pattern).MatchString, hint, nil}
}

// VocabularyPaths lists in order the fields whose values have a vocabulary.
func VocabularyPaths() []string {
	return slices.Sorted(maps.Keys(fieldDomains))
}

// ValidFieldValue reports whether a string can be the value of a field, or an item of a list field.
// A field without a domain, such as a name, accepts any string.
func ValidFieldValue(path, value string) bool {
	domain, ok := fieldDomains[path]
	return !ok || domain.valid(value)
}

// checkFieldLiterals rejects a string constant that the field it is compared with can never hold,
// and adds each constant that names a catalog record to named, by its expression's ID. items maps
// comprehension variables, as in deployment.inputModalities.exists(m, m == 'image'), to the list
// field that they iterate.
func checkFieldLiterals(checked *ast.AST, expression ast.Expr, items map[string]string, named map[int64]string) error {
	switch expression.Kind() {
	case ast.CallKind:
		call := expression.AsCall()
		args := call.Args()
		switch call.FunctionName() {
		case operators.Equals, operators.NotEquals, operators.Less, operators.LessEquals, operators.Greater, operators.GreaterEquals:
			if len(args) == 2 {
				for _, pair := range [2][2]ast.Expr{{args[0], args[1]}, {args[1], args[0]}} {
					if path, ok := fieldPath(checked, pair[0], items); ok {
						if err := checkLiterals(path, pair[1], named); err != nil {
							return err
						}
					}
				}
			}
		case operators.In:
			if len(args) == 2 {
				if path, ok := fieldPath(checked, args[1], items); ok {
					if err := checkLiterals(path, args[0], named); err != nil {
						return err
					}
				}
				if path, ok := fieldPath(checked, args[0], items); ok {
					if err := checkLiterals(path, args[1], named); err != nil {
						return err
					}
				}
			}
		}
		if call.IsMemberFunction() {
			if err := checkFieldLiterals(checked, call.Target(), items, named); err != nil {
				return err
			}
		}
		for _, arg := range args {
			if err := checkFieldLiterals(checked, arg, items, named); err != nil {
				return err
			}
		}
	case ast.ComprehensionKind:
		comprehension := expression.AsComprehension()
		if err := checkFieldLiterals(checked, comprehension.IterRange(), items, named); err != nil {
			return err
		}
		if err := checkFieldLiterals(checked, comprehension.AccuInit(), items, named); err != nil {
			return err
		}
		scope := make(map[string]string, len(items)+1)
		for name, path := range items {
			if name != comprehension.IterVar() && name != comprehension.IterVar2() && name != comprehension.AccuVar() {
				scope[name] = path
			}
		}
		if path, ok := fieldPath(checked, comprehension.IterRange(), items); ok && !comprehension.HasIterVar2() {
			scope[comprehension.IterVar()] = path
		}
		for _, inner := range []ast.Expr{comprehension.LoopCondition(), comprehension.LoopStep(), comprehension.Result()} {
			if err := checkFieldLiterals(checked, inner, scope, named); err != nil {
				return err
			}
		}
	case ast.SelectKind:
		return checkFieldLiterals(checked, expression.AsSelect().Operand(), items, named)
	case ast.ListKind:
		for _, element := range expression.AsList().Elements() {
			if err := checkFieldLiterals(checked, element, items, named); err != nil {
				return err
			}
		}
	}
	return nil
}

// fieldPath names the policy field that an expression reads, or the list field that a
// comprehension variable iterates.
func fieldPath(checked *ast.AST, expression ast.Expr, items map[string]string) (string, bool) {
	switch expression.Kind() {
	case ast.IdentKind:
		path, ok := items[expression.AsIdent()]
		return path, ok
	case ast.SelectKind:
		selection := expression.AsSelect()
		parent, ok := strings.CutPrefix(checked.GetType(selection.Operand().ID()).TypeName(), celNodeTypeName(""))
		if !ok || selection.IsTestOnly() {
			return "", false
		}
		return parent + "." + selection.FieldName(), true
	}
	return "", false
}

// checkLiterals checks a string constant, or each string constant of a list literal.
func checkLiterals(path string, expression ast.Expr, named map[int64]string) error {
	domain, ok := fieldDomains[path]
	if !ok {
		return nil
	}
	values := []ast.Expr{expression}
	if expression.Kind() == ast.ListKind {
		values = expression.AsList().Elements()
	}
	for _, value := range values {
		if value.Kind() != ast.LiteralKind {
			continue
		}
		text, ok := value.AsLiteral().(types.String)
		if !ok {
			continue
		}
		held := string(text)
		if own, record := namedFields[path]; record {
			named[value.ID()] = own
			// The name of a record ignores case, as in a selector.
			held = strings.ToLower(held)
			// A field holds IDs alone, whose kind its name says, and never a term of a model field.
			if kind, id, term := modelFieldTerm(held); term && path != "request.model" {
				field := recordFields[kind]
				if kind == own || kind == originKinds[own] {
					field = path
				}
				return configError("%s cannot be '%s'; compare %s with '%s'", path, text, field, id)
			}
		}
		if !domain.valid(held) {
			if domain.meant != nil {
				if meant, ok := domain.meant(held); ok && domain.valid(meant) {
					return configError("%s cannot be '%s'; use '%s'", path, text, meant)
				}
			}
			return configError("%s cannot be '%s'; use %s", path, text, domain.hint)
		}
	}
	return nil
}
