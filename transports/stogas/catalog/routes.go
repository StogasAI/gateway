package catalog

import "strings"

type routeSpec struct {
	Method      string
	Path        string
	Headers     []string
	AuthHeaders []string
	Parameters  []string
}

var routeSpecs = map[Route]routeSpec{
	RouteChat: {
		Method: "POST",
		Path:   "/v1/chat/completions",
		Headers: []string{
			"authorization",
			"api-key",
			"x-api-key",
			"x-goog-api-key",
			"content-type",
			"accept",
			"stogas-metadata",
			"stogas-proof-key",
			"stogas-request-metadata",
			"stogas-dry-run",
			"stogas-accept-policies",
			"x-session-id",
			"session-id",
			"stogas-agent-id",
			"stogas-agent-name",
			"stogas-parent-agent-id",
			"stogas-app-title",
			"stogas-app-url",
			"http-referer",
			"x-openrouter-title",
			"x-title",
		},
		AuthHeaders: []string{"authorization", "api-key", "x-api-key", "x-goog-api-key"},
		Parameters: []string{
			"model",
			"messages",
			"policy",
			"encryption_keys",
			"audio",
			"cache_control",
			"container",
			"context_management",
			"fallbacks",
			"stream",
			"frequency_penalty",
			"function_call",
			"functions",
			"inference_geo",
			"instructions",
			"labels",
			"logit_bias",
			"logprobs",
			"max_tokens",
			"max_completion_tokens",
			"max_output_tokens",
			"metadata",
			"modalities",
			"moderation",
			"n",
			"parallel_tool_calls",
			"plugins",
			"prediction",
			"repetition_penalty",
			"presence_penalty",
			"prompt_cache_key",
			"prompt_cache_isolation_key",
			"prompt_cache_options",
			"prompt_cache_retention",
			"provider",
			"reasoning",
			"reasoning_effort",
			"reasoning_max_tokens",
			"reasoning_display",
			"response_format",
			"safety_identifier",
			"seed",
			"service_tier",
			"session_id",
			"speed",
			"stream_options",
			"stop",
			"store",
			"task_budget",
			"temperature",
			"text",
			"tool_choice",
			"tools",
			"top_k",
			"web_search_options",
			"stop_sequences",
			"top_logprobs",
			"top_p",
			"user",
			"verbosity",
		},
	},
	RouteResponses: {
		Method: "POST",
		Path:   "/v1/responses",
		Headers: []string{
			"authorization",
			"api-key",
			"x-api-key",
			"x-goog-api-key",
			"content-type",
			"accept",
			"stogas-metadata",
			"stogas-proof-key",
			"stogas-request-metadata",
			"stogas-dry-run",
			"stogas-accept-policies",
			"x-session-id",
			"session-id",
			"stogas-agent-id",
			"stogas-agent-name",
			"stogas-parent-agent-id",
			"stogas-app-title",
			"stogas-app-url",
			"http-referer",
			"x-openrouter-title",
			"x-title",
		},
		AuthHeaders: []string{"authorization", "api-key", "x-api-key", "x-goog-api-key"},
		Parameters: []string{
			"model",
			"input",
			"policy",
			"encryption_keys",
			"access_programs",
			"stream",
			"background",
			"cache_control",
			"client_metadata",
			"container",
			"context_management",
			"conversation",
			"fallbacks",
			"frequency_penalty",
			"image",
			"include",
			"inference_geo",
			"instructions",
			"labels",
			"max_completion_tokens",
			"max_output_tokens",
			"max_tokens",
			"max_tool_calls",
			"metadata",
			"moderation",
			"parallel_tool_calls",
			"plugins",
			"presence_penalty",
			"previous_response_id",
			"prompt",
			"prompt_cache_key",
			"prompt_cache_options",
			"prompt_cache_retention",
			"reasoning",
			"reasoning_effort",
			"reasoning_max_tokens",
			"request_country",
			"response_format",
			"safety_identifier",
			"service_tier",
			"session_id",
			"speed",
			"provider",
			"stream_options",
			"store",
			"stop",
			"temperature",
			"text",
			"top_logprobs",
			"top_k",
			"top_p",
			"tool_choice",
			"tools",
			"truncation",
			"stop_sequences",
			"task_budget",
			"user",
			"verbosity",
			"web_search_options",
			"reasoning.effort",
		},
	},
	// messagesBody lists the fields of a Messages request, at every depth.
	RouteMessages: {
		Method: "POST",
		Path:   "/v1/messages",
		Headers: []string{
			"authorization",
			"x-api-key",
			"content-type",
			"accept",
			"anthropic-version",
			"anthropic-beta",
			"anthropic-dangerous-direct-browser-access",
			"stogas-metadata",
			"stogas-proof-key",
			"stogas-request-metadata",
			"stogas-dry-run",
			"stogas-accept-policies",
			"x-session-id",
			"x-claude-code-session-id",
			"stogas-agent-id",
			"stogas-agent-name",
			"stogas-parent-agent-id",
			"stogas-app-title",
			"stogas-app-url",
			"http-referer",
			"x-openrouter-title",
			"x-title",
		},
		AuthHeaders: []string{"authorization", "x-api-key"},
	},
}

var routeByPath = func() map[string]Route {
	routes := make(map[string]Route, len(routeSpecs))
	for route, spec := range routeSpecs {
		routes[spec.Path] = route
	}
	return routes
}()

var commonClientHeaders = [...]string{
	"accept-language",
	"baggage",
	"cache-control",
	"openai-organization",
	"openai-project",
	"pragma",
	"request-id",
	"sentry-trace",
	"traceparent",
	"tracestate",
	"x-client-request-id",
	"x-correlation-id",
	"x-datadog-origin",
	"x-datadog-parent-id",
	"x-datadog-sampling-priority",
	"x-datadog-trace-id",
	"x-request-id",
	"x-stainless-arch",
	"x-stainless-async",
	"x-stainless-helper-method",
	"x-stainless-lang",
	"x-stainless-os",
	"x-stainless-package-version",
	"x-stainless-retry-count",
	"x-stainless-runtime",
	"x-stainless-runtime-version",
	"x-stainless-timeout",
}

var allClientHeadersValue = strings.Join(buildAllClientHeaders(), ", ")

func specForRoute(route Route) (routeSpec, bool) {
	spec, ok := routeSpecs[route]
	return spec, ok
}

// routeParameters holds the parameter names of each route, which every request reads, so callers
// copy a set before they change it.
var routeParameters = func() map[Route]map[string]bool {
	sets := make(map[Route]map[string]bool, len(routeSpecs))
	for route, spec := range routeSpecs {
		fields := make(map[string]bool, len(spec.Parameters))
		for _, name := range spec.Parameters {
			fields[name] = true
		}
		sets[route] = fields
	}
	return sets
}()

func parameterSet(route Route) map[string]bool {
	return routeParameters[route]
}

func buildAllClientHeaders() []string {
	seen := map[string]bool{}
	names := []string{}
	for _, spec := range routeSpecs {
		for _, name := range spec.Headers {
			normalized := strings.ToLower(strings.TrimSpace(name))
			if normalized == "" || seen[normalized] {
				continue
			}
			seen[normalized] = true
			names = append(names, normalized)
		}
	}
	for _, name := range commonClientHeaders {
		normalized := strings.ToLower(strings.TrimSpace(name))
		if normalized == "" || seen[normalized] {
			continue
		}
		seen[normalized] = true
		names = append(names, normalized)
	}
	return stableHeaderOrder(names)
}
