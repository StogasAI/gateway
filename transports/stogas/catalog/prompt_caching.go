package catalog

import "github.com/maximhq/bifrost/transports/stogas/policy"

// PromptCaching returns what the pair's policy has the gateway ask the provider for where the
// request sets nothing about caching: the lifetime of the cache entries to write, off for no
// write, or "" where the gateway asks for nothing. A deployment that caches nothing unmarked, as
// Claude does, gets marks of the policy's lifetime, and of an hour, its longest, where the policy
// names 12 hours. One that caches on its own keeps its provider's default lifetime, unless the
// policy names 12 hours and the deployment writes them, as OpenAI's Responses deployments do. It
// writes nothing under off where a request can say so.
func (r *ResolvedRequest) PromptCaching() string {
	if r == nil {
		return ""
	}
	capabilities := r.Deployment.Capabilities
	switch {
	case r.promptCaching == policy.PromptCachingOff:
		if capabilities.ImplicitPromptCaching && (r.marksPromptCache() || r.RunsGeminiModel()) {
			return policy.PromptCachingOff
		}
	case capabilities.ExplicitPromptCaching && UsesClaudeWire(r.Provider, r.Deployment.ModelID):
		if r.promptCaching == policy.PromptCaching12h {
			return policy.PromptCaching1h
		}
		return r.promptCaching
	case r.promptCaching == policy.PromptCaching12h && r.WritesLongPromptCache():
		return policy.PromptCaching12h
	}
	return ""
}
