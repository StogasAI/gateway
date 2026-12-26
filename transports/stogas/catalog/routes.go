package catalog

import "strings"

type routeSpec struct {
	Method      string
	Path        string
	Headers     []string
	AuthHeaders []string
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
	},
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
