package stogashttp

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

const policyValidationPath = "/v1/policies/validate"

func takeEncryptionKeys(fields map[string]json.RawMessage) (customerkey.Keys, error) {
	raw, present := fields["encryption_keys"]
	delete(fields, "encryption_keys")
	if _, removed := fields["encryption_key"]; removed {
		delete(fields, "encryption_key")
		return nil, customerkey.ErrKey
	}
	if !present {
		return nil, nil
	}
	var encoded map[string]string
	if len(raw) > policy.MaxSourceBytes || json.Unmarshal(raw, &encoded) != nil || encoded == nil {
		return nil, customerkey.ErrKey
	}
	return customerkey.ParseKeys(encoded)
}

func (s *Server) validatePolicy(ctx *requestContext) {
	credential, ok := s.requireInferenceEnvelope(ctx)
	if !ok {
		return
	}
	if ctx.request.URL.RawQuery != "" {
		s.writeCatalogError(ctx, catalog.ErrInvalidJSON)
		return
	}
	fields, ok := s.decodeBody(ctx, credential)
	if !ok {
		return
	}
	defer func() { ctx.share.leave() }()
	key, err := takeEncryptionKeys(fields)
	if err != nil {
		s.writeBillingError(ctx, err)
		return
	}
	defer key.Clear()
	sources, err := policiesToCheck(fields)
	if err != nil {
		s.writePolicyCheckError(ctx, err)
		return
	}
	if s.runtime == nil || s.runtime.Billing() == nil {
		s.writeBillingError(ctx, billing.ErrGatewayUnavailable)
		return
	}
	// Control let the member of a folder check policy text for the organization, so their check
	// reads nothing from the database.
	var organizationID string
	if credential.PolicyCheck != nil {
		organizationID = credential.PolicyCheck.OrganizationID
	} else {
		ctx.share.leave()
		claims, err := s.runtime.Billing().AuthorizePolicyValidation(ctx.request.Context(), credential.Raw, credential.Token)
		if err != nil {
			s.writeBillingError(ctx, err)
			return
		}
		organizationID = claims.OrganizationID
	}
	if !s.enterShare(ctx, organizationID) {
		return
	}
	result, err := s.runtime.Billing().ValidatePolicySources(sources, organizationID, key)
	if err != nil {
		s.writePolicyCheckError(ctx, setting.Within(policySources, err))
		return
	}
	s.writeJSON(ctx, http.StatusOK, result)
}

// policySources is the field that holds the policies to check.
const policySources = "policySources"

// policiesToCheck reads the policies from the fields of a request whose encryption keys are taken out.
func policiesToCheck(fields map[string]json.RawMessage) ([]billing.PolicyValidationSource, error) {
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if name != policySources {
			return nil, setting.Unknown(name, []string{policySources, "encryption_keys"})
		}
	}
	var sources []billing.PolicyValidationSource
	if len(fields) == 0 {
		return nil, setting.At(policySources, "List the policies of the organization and of a key, and each other one that applies")
	}
	return sources, setting.Within(policySources, setting.Decode(fields[policySources], &sources))
}

// writePolicyCheckError answers a check with the policy and the setting that are wrong, where that is why it failed.
func (s *Server) writePolicyCheckError(ctx *requestContext, err error) {
	if issue, ok := errors.AsType[*setting.Issue](err); ok {
		public := catalog.FieldError(issue)
		s.writeError(ctx, public.StatusCode, map[string]any{"error": map[string]any{"code": "invalid_policy", "message": public.Message, "type": public.Type, "param": public.Param}})
		return
	}
	s.writeBillingError(ctx, err)
}
