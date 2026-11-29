package catalog

import "github.com/maximhq/bifrost/transports/stogas/policy"

// PromptCaching returns the lifetime of the cache entries that the pair's policy asks the gateway
// to have the provider write for a request that sets nothing about caching, or "" where it asks
// for none. A deployment that caches nothing unmarked, as Claude does, gets marks of the policy's
// lifetime, and of an hour, its longest, where the policy names 12 hours. One that caches on its
// own keeps its provider's default lifetime, unless the policy names 12 hours and the deployment
// writes them, as OpenAI's Responses deployments do.
func (r *ResolvedRequest) PromptCaching() string {
	if r == nil || r.promptCaching == policy.PromptCachingOff {
		return ""
	}
	capabilities := r.Deployment.Capabilities
	switch {
	case capabilities.ExplicitPromptCaching && !capabilities.ImplicitPromptCaching:
		if r.promptCaching == policy.PromptCaching12h {
			return policy.PromptCaching1h
		}
		return r.promptCaching
	case r.promptCaching == policy.PromptCaching12h && r.WritesLongPromptCache():
		return policy.PromptCaching12h
	}
	return ""
}
