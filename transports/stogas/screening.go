package stogas

import (
	"cmp"
	"context"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/replybody"
)

// PrepareScreening readies the questions to the screening services that check requests: whether this one may
// go to the pair's provider. It returns the errors of screening.Run's Prepare, and no questions when no service
// has one to answer. A service gets what the provider would: the request after its policies changed it.
func (s *State) PrepareScreening(pause func() error) (screening.Questions, error) {
	config := s.Resolution.ScreeningConfig
	if !config.Performs(screeningconfig.CheckRequest) {
		return nil, nil
	}
	defer s.screened(screeningconfig.CheckRequest, time.Now())
	message, err := screening.AboutRequest(s.screeningFacts(), s.Resolution.RawBody(), s.takesResponses())
	if err != nil {
		return nil, err
	}
	return s.screeningRun().Prepare(config.Services, message, pause)
}

// KeepScreened copies the request for the services that check its response, which it can no longer be read for
// by then. It returns nil when no service does. The copy counts as the gateway's own time, because a request
// that gets no response has no check of one.
func (s *State) KeepScreened() (*screening.Request, error) {
	return screening.KeepRequest(s.Resolution.ScreeningConfig, s.Resolution.RawBody(), s.takesResponses())
}

// JoinScreened returns the join of a stream's events into the reply that the services check, with its files when
// one of them takes files.
func (s *State) JoinScreened(request *screening.Request) *replybody.Stream {
	return replybody.NewStream(replyFormat(s.Resolution), request.Files())
}

// PrepareResponseScreening readies the questions to the services that check responses: whether the client may
// get the one that the pair's provider gave. reply is the whole of it, as the client's interface writes it, before
// a redaction put values back into it. A service gets it as an export does, so none learns a value that a
// redaction replaced. reserve admits the bytes that this takes beside the reply.
func (s *State) PrepareResponseScreening(request *screening.Request, reply []byte, reserve func(bytes int) error, pause func() error) (screening.Questions, error) {
	defer s.screened(screeningconfig.CheckResponse, time.Now())
	redacted := s.ExportRedaction()
	exchange := redaction.Exchange{Response: reply, Format: redacted.Format, JSONOutput: redacted.JSONOutput}
	if err := exchange.Redact(redacted.Policy, false, reserve, pause); err != nil {
		return nil, err
	}
	message, err := screening.AboutResponse(s.screeningFacts(), request, exchange.Response)
	if err != nil {
		return nil, err
	}
	return s.screeningRun().Prepare(s.Resolution.ScreeningConfig.Services, message, pause)
}

// Screen asks the questions of a check, and returns the errors of screening.Run's Ask. Those about a request
// run once the pair has its hold, so a key's limits bound how often its callers make the gateway call a
// service, and before the pair has its credential, so nothing of a refused request reaches a provider.
func (s *State) Screen(ctx context.Context, client *webhookclient.Client, check string, questions screening.Questions) error {
	defer s.screened(check, time.Now())
	return s.screening.Ask(ctx, client, s.Authorization.OrganizationID, questions)
}

func (s *State) screeningRun() *screening.Run {
	if s.screening == nil {
		s.screening = &screening.Run{}
	}
	return s.screening
}

// takesResponses reports whether the processed request is one of the Responses API, as Claude's become.
func (s *State) takesResponses() bool { return s.Resolution.Route == catalog.RouteResponses }

// screened counts the time of a check since then.
func (s *State) screened(check string, since time.Time) {
	section := processing.Screening
	if check == screeningconfig.CheckResponse {
		section = processing.ResponseScreening
	}
	s.Resolution.ProcessingClock().Add(section, time.Since(since))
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
		Authentication: s.Token.Authentication(),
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
	if s.Token != nil {
		facts.WorkloadIdentityID = s.Token.WorkloadIdentityID
	}
	return facts
}
