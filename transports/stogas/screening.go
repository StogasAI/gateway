package stogas

import (
	"cmp"
	"context"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
	"github.com/maximhq/bifrost/transports/stogas/plugins/screening"
	"github.com/maximhq/bifrost/transports/stogas/plugins/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook/webhookclient"
)

// Screen asks the screening services of the pair's policies whether the request may go to the
// pair's provider, and returns the errors of screening.Run's Ask. It runs once the pair has its
// hold, so a key's limits bound how often its callers make the gateway call a service, and before
// the pair has its credential, so nothing of a refused request reaches a provider. A service gets
// what the provider would: the request after its policies changed it.
func (s *State) Screen(ctx context.Context, client *webhookclient.Client, config *screeningconfig.Config) error {
	if config == nil || len(config.Services) == 0 {
		return nil
	}
	defer func(started time.Time) { s.Resolution.PluginClock().Add(plugins.Screening, time.Since(started)) }(time.Now())
	message, err := screening.NewMessage(s.screeningFacts(), s.Resolution.RawBody(), s.Resolution.Route == catalog.RouteResponses)
	if err != nil {
		return err
	}
	if s.screening == nil {
		s.screening = &screening.Run{}
	}
	return s.screening.Ask(ctx, client, config.Services, message)
}

// screeningFacts names the request as its record will. A moved hold keeps its time, so a fallback
// to the same model states the same facts.
func (s *State) screeningFacts() screening.Facts {
	authorization := s.Authorization
	if authorization == nil {
		authorization = &billing.Authorization{}
	}
	_, stream := billing.RequestShape(string(s.Resolution.RequestType))
	facts := screening.Facts{
		RequestID:      s.RequestID,
		CreatedAt:      billing.RecordTime(cmp.Or(authorization.CreatedAt, s.StartedAt, time.Now())),
		OrganizationID: authorization.OrganizationID,
		APIKeyID:       authorization.KeyID,
		MemberFolderID: authorization.MemberFolderID,
		MemberID:       authorization.UserID,
		Authentication: s.TokenCredential.Authentication(),
		Interface:      s.Resolution.Interface(),
		Model:          s.Resolution.Deployment.ModelID,
		Stream:         stream,
		SessionID:      s.SessionID,
		TraceID:        s.Trace.TraceID,
		Metadata:       s.Metadata,
		AppTitle:       s.App.Title,
		AppURL:         s.App.URL,
		AgentID:        s.Agent.ID,
		ParentAgentID:  s.Agent.ParentID,
		AgentName:      s.Agent.Name,
		Transport:      s.Transport,
		KeyExchange:    s.KeyExchange,
		ClientCountry:  s.ClientCountry,
	}
	if s.TokenCredential != nil {
		facts.WorkloadIdentityID = s.TokenCredential.WorkloadIdentityID
	}
	return facts
}
