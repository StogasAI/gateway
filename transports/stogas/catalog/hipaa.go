package catalog

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
	"github.com/tidwall/gjson"
)

// hipaaEligible is the certification of a deployment whose company signs a business associate agreement.
const hipaaEligible = "hipaa-eligible"

// The parts of a request that a business associate agreement can leave out, besides the hosted tools, which state
// their own certifications.
const (
	featureAsyncTools        = "async_tools"
	featureBrowserToolset    = "browser_toolset"
	featureContextManagement = "context_management"
	featureDiagnostics       = "diagnostics"
	featureFiles             = "files"
	featureThinkingTitles    = "thinking_titles"
	featureToolSearch        = "tool_search"
)

// requestFeatures lists them in the catalog's order.
var requestFeatures = []string{
	featureAsyncTools, featureBrowserToolset, featureContextManagement, featureDiagnostics, featureFiles, featureThinkingTitles, featureToolSearch,
}

// validateHIPAAExcludes refuses a part of a request that this release does not know, because a
// request with it would keep a certification that does not cover it.
func validateHIPAAExcludes(owner string, deployment *compiledDeployment) error {
	if len(deployment.HIPAAExcludes) == 0 {
		return nil
	}
	if !inOrder(deployment.HIPAAExcludes, requestFeatures) {
		return fmt.Errorf("%s has an invalid list of what its agreement leaves out", owner)
	}
	if !slices.Contains(deployment.DataHandling.Certifications, hipaaEligible) {
		return fmt.Errorf("%s names what an agreement leaves out that it does not list", owner)
	}
	return nil
}

// toolFeature is the part that a tool stands for, or "". A tool that the gateway does not know has no certification at
// all (unknownDestination), so the types here are those that it knows.
func toolFeature(tool map[string]json.RawMessage, hosted HostedTool) string {
	switch kind := rawStringValue(tool["type"]); {
	case kind == AnthropicWaitToolType:
		return featureAsyncTools
	case kind == AnthropicBrowserToolsetType:
		return featureBrowserToolset
	case hosted == HostedToolToolSearch:
		return featureToolSearch
	}
	return ""
}

// addFeatures adds the parts that the request's fields stand for, from its Responses form or its Chat Completions
// fields. A Messages request says beside its Responses form that Claude shows titles of its thinking. An agreement can
// cover a file in the request and not one that the provider holds, which the request names by its ID.
func (u *hostedToolUse) addFeatures(raw map[string]json.RawMessage, titles bool, attachments []Attachment) {
	for feature, held := range map[string]bool{
		featureAsyncTools:        holdsResultStatus(raw["input"]),
		featureContextManagement: gjson.GetBytes(raw["context_management"], "edits.0").Exists(),
		featureDiagnostics:       rawJSONValueSet(raw["diagnostics"]),
		featureFiles:             slices.ContainsFunc(attachments, func(attachment Attachment) bool { return attachment.ID != "" }),
		featureThinkingTitles:    titles,
	} {
		if held {
			u.addFeature(feature)
		}
	}
}

func (u *hostedToolUse) addFeature(feature string) {
	if feature != "" && !slices.Contains(u.features, feature) {
		u.features = append(u.features, feature)
	}
}

// holdsResultStatus reports a result of one of Claude's async tools in the Responses form of a Messages request.
func holdsResultStatus(input json.RawMessage) bool {
	if !rawjson.Holds(input, "result_status") {
		return false
	}
	type item struct {
		Status string `json:"result_status"`
	}
	var items []item
	return sonic.Unmarshal(input, &items) == nil && slices.ContainsFunc(items, func(item item) bool { return item.Status != "" })
}

// leavesAgreement reports whether the deployment gets a part of the request that the business associate agreement
// behind its hipaaEligible leaves out. A part that it goes without (preferences) does not count.
func (r *ResolvedRequest) leavesAgreement() bool {
	return slices.ContainsFunc(r.tools.features, func(feature string) bool {
		preference, optional := preferences[feature]
		return slices.Contains(r.Deployment.HIPAAExcludes, feature) && (!optional || preference.carried(r))
	})
}
