package billing

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// PostgreSQL refuses every request here. A client slower than the hold-back
// reaches PostgreSQL every time; a runaway client reaches it once per hold-back,
// however long it keeps going. Both always see PostgreSQL's refusal.
func TestRefusalHoldBackUnderContinuousTraffic(t *testing.T) {
	for _, tc := range []struct {
		name    string
		rate    int
		reached int
	}{
		{"script slower than the hold-back", 20, 200},
		{"client at the hold-back", 40, 400},
		{"runaway client", 10000, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var refusals refusalCache
			start := time.Unix(1_700_000_000, 0)
			reached := 0
			for i := range tc.rate * 10 {
				now := start.Add(time.Duration(i) * time.Second / time.Duration(tc.rate))
				if err := refusals.get("api:secret", nil, now); err != nil {
					if err != ErrOrganizationRestricted {
						t.Fatalf("hold-back = %v", err)
					}
					continue
				}
				reached++
				refusals.record("api:secret", nil, ErrOrganizationRestricted, refusalHoldBack, now)
			}
			if reached != tc.reached {
				t.Fatalf("PostgreSQL saw %d requests, want %d", reached, tc.reached)
			}
		})
	}
}

// Memory answers a request only with a refusal that PostgreSQL would give it
// too, in PostgreSQL's words. A limit that a large request exceeds can have room
// for a small one, and another credential or model can cost less, but a disabled
// key refuses them all.
func TestMemoryRepeatsOnlyWhatPostgreSQLWouldRefuse(t *testing.T) {
	const everyRequest, requestsAlike, nothing = "every request of the caller", "requests alike", "nothing"
	workload := &TokenCredential{KeyID: recordedKeyID, WorkloadIdentityID: recordedWorkloadID}
	claims := &APIKeyClaims{KeyID: recordedKeyID, admissionKey: "api:secret"}
	pending := func(t *testing.T, caller string, change func(*authorizationArguments)) *pendingAuthorization {
		t.Helper()
		arguments := *recordedAuthorizations(t)["managed"]
		if change != nil {
			change(&arguments)
		}
		p := &pendingAuthorization{arguments: arguments, caller: caller, done: make(chan authorizationOutcome, 1)}
		var err error
		if p.kind, err = arguments.kind(); err != nil {
			t.Fatal(err)
		}
		if p.asks, err = arguments.amounts(); err != nil {
			t.Fatal(err)
		}
		return p
	}
	later := func(a *authorizationArguments) {
		a.RequestID, a.HoldID = recordedHoldID, recordedRequestID
		a.ExpiresAt, a.AuthorizeBefore, a.ActiveUntil = a.ExpiresAt.Add(time.Second), a.AuthorizeBefore.Add(time.Second), new(a.ActiveUntil.Add(time.Second))
	}
	// Each asks for more in one amount or for less in one, or asks something else.
	next := map[string]struct {
		change func(*authorizationArguments)
		// alike reports that a limit or the balance refuses the request as well.
		alike bool
	}{
		"the same request":  {later, true},
		"another product":   {func(a *authorizationArguments) { a.ProductKey, a.HoldParamsHash = "gpt-6-luna", "other" }, true},
		"a costlier output": {func(a *authorizationArguments) { a.EstimatedUpstreamCostUSD = "0.02" }, true},
		"more output":       {func(a *authorizationArguments) { a.ReservedOutputTokens++ }, true},
		"more of everything": {func(a *authorizationArguments) {
			a.EstimatedUpstreamCostUSD, a.EstimatedInputCostUSD = "1", "0.5"
			a.ReservedInputTokens, a.ReservedOutputTokens, a.ReservedReasoningTokens, a.InputTextBytes = 9000, 9000, 9000, 9000
		}, true},
		"a cheaper output":       {func(a *authorizationArguments) { a.EstimatedUpstreamCostUSD = "0.009" }, false},
		"a cheaper input":        {func(a *authorizationArguments) { a.EstimatedInputCostUSD = "0.003" }, false},
		"a costlier input alone": {func(a *authorizationArguments) { a.EstimatedInputCostUSD = "0.005" }, false},
		"less input":             {func(a *authorizationArguments) { a.ReservedInputTokens-- }, false},
		"less output":            {func(a *authorizationArguments) { a.ReservedOutputTokens-- }, false},
		"less reasoning":         {func(a *authorizationArguments) { a.ReservedReasoningTokens-- }, false},
		"less text":              {func(a *authorizationArguments) { a.InputTextBytes-- }, false},
		"another provider":       {func(a *authorizationArguments) { a.ProviderKey = "openai" }, false},
		"another credential":     {func(a *authorizationArguments) { a.CachedByok = json.RawMessage(`{"mode":"stored","byokId":"other"}`) }, false},
		"another target":         {func(a *authorizationArguments) { a.UpstreamTarget = json.RawMessage(`{"model":"other"}`) }, false},
		"another limit":          {func(a *authorizationArguments) { a.ActiveLimits = map[string][]string{recordedPolicyID: {"daily"}} }, false},
		"newer settings":         {func(a *authorizationArguments) { a.CredentialsGeneration++ }, false},
		"no count of requests":   {func(a *authorizationArguments) { a.ActiveUntil = nil }, false},
	}
	answers := map[string]string{
		"ok": nothing, "organization_busy": nothing, "config_stale": nothing, "params_mismatch": nothing,
		"authorization_closed": nothing, "expired": nothing, "hold_not_found": nothing, "encryption_key_required": nothing,
		"invalid_amount": nothing,
		"invalid_key":    everyRequest, unknownKeyResult: everyRequest, "key_secret_rotated": everyRequest,
		"organization_restricted": everyRequest, "platform_rate_limited": everyRequest,
		"key_configuration_too_large": everyRequest, "dashboard_forbidden": everyRequest,
		"insufficient_balance": requestsAlike, "byok_disabled": requestsAlike, "byok_required": requestsAlike,
		"byok_target_unavailable": requestsAlike, "byok_not_allowed": requestsAlike,
	}
	for result := range policyResultErrors {
		answers[result] = requestsAlike
		if (strings.HasSuffix(result, "_disabled") || strings.HasSuffix(result, "_expired")) && !strings.HasPrefix(result, "credential_") {
			answers[result] = everyRequest
		}
	}
	for result := range databaseRefusals {
		if answers[result] == "" {
			t.Errorf("no case says which requests get %q from memory", result)
		}
	}
	wait, another := int64(1500), "another"
	for result, answered := range answers {
		t.Run(result, func(t *testing.T) {
			// A refusal holds for milliseconds, which a busy machine can take for the questions below.
			synctest.Test(t, func(t *testing.T) {
				for _, caller := range []string{callerKey(claims, nil), callerKey(nil, workload)} {
					service := &Service{}
					refusal := service.judged(pending(t, caller, nil), authorizeRow{Result: result, WaitMS: &wait}).refusal
					ask := func(p *pendingAuthorization) error {
						if len(service.withoutRefusals([]*pendingAuthorization{p})) > 0 {
							return nil
						}
						return (<-p.done).refusal
					}
					for name, request := range next {
						want := error(nil)
						if answered == everyRequest || answered == requestsAlike && request.alike {
							want = refusal
						}
						if got := ask(pending(t, caller, request.change)); got != want {
							t.Errorf("%s got %v, want %v", name, got, want)
						}
					}
					if got := ask(pending(t, "api:another", func(a *authorizationArguments) { a.HashedKey = &another })); got != nil {
						t.Errorf("another caller got %v", got)
					}
					move := pending(t, caller, later)
					move.previous = &another
					if got := ask(move); got != nil {
						t.Errorf("a move got %v", got)
					}
					// Only the refusals of every request stop one before its body is read.
					if got := service.refusals.get(caller, nil, time.Now()); (got != nil) != (answered == everyRequest) {
						t.Errorf("the check of the caller found %v", got)
					}
					held := refusalHoldBack
					if errors.Is(refusal, ErrInvalidAPIKey) || errors.Is(refusal, ErrAPIKeyOldSecret) {
						held = refusedAPIKeyDuration
					}
					p := pending(t, caller, nil)
					for _, key := range []string{p.caller, p.kind} {
						if got := service.refusals.get(key, p.asks, time.Now().Add(held)); got != nil {
							t.Errorf("%v outlasted the hold-back", got)
						}
					}
				}
			})
		})
	}
}

// A request of the gateway's own gets only the platform rate that clients leave,
// so PostgreSQL's refusal of one says nothing about a client's request.
func TestPlatformRateRefusesOwnRequestsAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		service, wait := &Service{}, int64(1500)
		pending := func(name string) *pendingAuthorization {
			arguments := recordedAuthorizations(t)[name]
			p := &pendingAuthorization{arguments: *arguments, caller: "api:secret", done: make(chan authorizationOutcome, 1)}
			var err error
			if p.kind, err = arguments.kind(); err != nil {
				t.Fatal(err)
			}
			if p.asks, err = arguments.amounts(); err != nil {
				t.Fatal(err)
			}
			return p
		}
		refused := func(name string) bool {
			return len(service.withoutRefusals([]*pendingAuthorization{pending(name)})) == 0
		}
		limited := authorizeRow{Result: "platform_rate_limited", WaitMS: &wait}
		if err := service.judged(pending("uncounted"), limited).refusal; !errors.Is(err, ErrPlatformRateLimit) {
			t.Fatalf("refusal = %v", err)
		}
		if !refused("uncounted") || refused("managed") || service.refusals.get("api:secret", nil, time.Now()) != nil {
			t.Fatal("the refusal of an own request answers a client's")
		}
		// What refuses a client refuses both.
		service.judged(pending("managed"), limited)
		if !refused("uncounted") || !refused("managed") {
			t.Fatal("the refusal of a client's request does not answer every request of the key")
		}
	})
}

// The smallest refused request answers the most others, so it replaces a larger
// one. A refusal that memory already gives never extends itself.
func TestMemoryKeepsTheSmallestRefusal(t *testing.T) {
	var refusals refusalCache
	now := time.Unix(1_700_000_000, 0)
	asks := func(tokens int64) *amounts {
		arguments := authorizationArguments{EstimatedUpstreamCostUSD: "0", EstimatedInputCostUSD: "0", ReservedInputTokens: tokens}
		amounts, err := arguments.amounts()
		if err != nil {
			t.Fatal(err)
		}
		return amounts
	}
	large, small, equal := errors.New("large"), errors.New("small"), errors.New("equal")
	refusals.record("kind", asks(1000), large, refusalHoldBack, now)
	refusals.record("kind", asks(2000), equal, refusalHoldBack, now.Add(refusalHoldBack/2))
	if got := refusals.get("kind", asks(2000), now.Add(refusalHoldBack-1)); got != large {
		t.Fatalf("a larger request got %v", got)
	}
	if got := refusals.get("kind", asks(2000), now.Add(refusalHoldBack)); got != nil {
		t.Fatalf("a repeated refusal outlasted the first: %v", got)
	}
	refusals.record("kind", asks(1000), large, refusalHoldBack, now)
	refusals.record("kind", asks(10), small, refusalHoldBack, now.Add(refusalHoldBack/2))
	for tokens, want := range map[int64]error{9: nil, 10: small, 500: small, 1000: small} {
		if got := refusals.get("kind", asks(tokens), now.Add(refusalHoldBack)); got != want {
			t.Fatalf("a request for %d tokens got %v, want %v", tokens, got, want)
		}
	}
}

// A limit's refusal tells the client when PostgreSQL expects it to end, and
// the request still tries its next pair. A refusal that waiting cannot end
// gives no time. The platform request rate covers every pair.
func TestDatabaseLimitRefusalsTellClientsWhenTheyEnd(t *testing.T) {
	wait := int64(1500)
	err := authorizationResultError("organization_rate_limited", &wait, RefusedBy{}, limitUse{})
	var retry interface{ RetryAfter() time.Duration }
	if !errors.As(err, &retry) || retry.RetryAfter() != 1500*time.Millisecond || !PairRefused(err) || ErrorStatus(err) != 429 {
		t.Fatalf("limit refusal = %v", err)
	}
	if err := authorizationResultError("key_token_limit", nil, RefusedBy{}, limitUse{}); errors.As(err, &retry) || !PairRefused(err) || ErrorStatus(err) != 429 {
		t.Fatalf("lasting refusal = %v", err)
	}
	// A limit that resets every 1,000 years can wait longer than a Duration holds.
	millennium := int64(1000 * 366 * 24 * 3_600_000)
	if err := authorizationResultError("key_rate_limited", &millennium, RefusedBy{}, limitUse{}); !errors.As(err, &retry) || retry.RetryAfter() < 292*365*24*time.Hour {
		t.Fatalf("millennium refusal = %v", err)
	}
	if err := authorizationResultError("platform_rate_limited", &wait, RefusedBy{}, limitUse{}); !errors.As(err, &retry) || PairRefused(err) || !errors.Is(err, ErrPlatformRateLimit) {
		t.Fatalf("platform refusal = %v", err)
	}
}

// Rotation keeps the key ID, and the replaced secret still passes the MAC
// check. Its refusal must not reach the current secret, sibling keys or
// dashboard sessions, and a session's refusal for one key must not reach its
// other keys or API secrets.
func TestRefusalsIsolateSecretsAndDashboardSessions(t *testing.T) {
	const secret = "test-api-key-pepper"
	org := "019de516-7df8-71d6-80e4-3c62090d4e94"
	user := "019de516-b10f-786f-97f8-b95c71dfe1b6"
	replaced := testSignedAPIKey(t, secret, "019de515-eabf-7c0e-89bd-400629a79580", org, user, "", apiKeyVersion)
	current := resignTestAPIKey(t, secret, replaced, func(payload []byte) { payload[apiKeyPayloadBytes-1] ^= 0xff })
	sibling := testSignedAPIKey(t, secret, "019de515-eabf-7c0e-89bd-400629a79581", org, user, "", apiKeyVersion)
	service := &Service{apiKeyPepper: secret}
	replacedClaims, err := service.ParseAPIKey(replaced)
	if err != nil {
		t.Fatal(err)
	}
	currentClaims, err := service.ParseAPIKey(current)
	if err != nil || currentClaims.KeyID != replacedClaims.KeyID {
		t.Fatalf("reissued secret: %v", err)
	}
	service.rememberCaller(callerKey(replacedClaims, nil), ErrAPIKeyOldSecret)
	if _, err := service.ParseAPIKey(replaced); !errors.Is(err, ErrAPIKeyOldSecret) {
		t.Fatalf("replaced secret was not refused: %v", err)
	}
	for _, raw := range []string{current, sibling} {
		if _, err := service.ParseAPIKey(raw); err != nil {
			t.Fatalf("another secret shared the refusal: %v", err)
		}
	}
	dashboard := &TokenCredential{ActorUserID: "actor", SessionID: "session", KeyID: currentClaims.KeyID}
	if service.refusals.get(callerKey(currentClaims, dashboard), nil, time.Now()) != nil {
		t.Fatal("a replaced secret held back a dashboard session")
	}
	// Dashboard requests carry the selected key's claims.
	service.rememberCaller(callerKey(currentClaims, dashboard), ErrDashboardKeyDenied)
	if err := service.refusals.get(callerKey(currentClaims, dashboard), nil, time.Now()); err != ErrDashboardKeyDenied {
		t.Fatalf("dashboard session got %v", err)
	}
	other := *dashboard
	other.KeyID = "another key"
	if err := service.refusals.get(callerKey(currentClaims, &other), nil, time.Now()); err != nil {
		t.Fatalf("the session's other key got %v", err)
	}
	if _, err := service.ParseAPIKey(current); err != nil {
		t.Fatalf("dashboard refusal held back the API secret: %v", err)
	}
}

// A refusal answers the requests that wait behind it in their organization's
// queue, before the next statement asks PostgreSQL for the others: a limit's
// answers those that ask for as much, and the platform rate's all of them. A move
// of an admitted request always asks.
func TestRefusalAnswersRequestsWaitingInTheirQueue(t *testing.T) {
	for result, asked := range map[string][][]string{
		"key_spend_limit":       {{"refused"}, {"smaller"}, {"move"}},
		"platform_rate_limited": {{"refused"}, {"move"}},
	} {
		t.Run(result, func(t *testing.T) {
			first, released := make(chan struct{}), make(chan struct{})
			var statements [][]string
			service := scriptedService(t, 1, func(statement fakeStatement) ([]fakeRow, *pgproto3.ErrorResponse) {
				// The queue runs one statement at a time.
				if statements = append(statements, statement.products); len(statements) == 1 {
					close(first)
					<-released
				}
				return slices.Repeat([]fakeRow{{result: result, waitMS: int64(len(statements)), refused: RefusedBy{Policy: PolicyName{policy.KeyScope, "key"}, Limit: "daily"}}}, len(statement.products)), nil
			})
			var cache keyConfigCache
			snapshot := credentialPolicySnapshot(t, &cache, "org", json.RawMessage(`null`), nil)
			claims := *snapshot.Claims
			claims.admissionKey = "api:secret"
			errs := map[string]error{}
			var mu sync.Mutex
			var authorizations sync.WaitGroup
			authorize := func(product, cost string, previous *Authorization) {
				prepared, err := service.PrepareCredential(snapshot, "chutes", 0, nil)
				if err != nil {
					t.Fatal(err)
				}
				authorizations.Go(func() {
					_, err := service.authorizeResolvedRequest(context.Background(), "hash", &claims, HoldRequest{RequestID: "request", ProviderKey: "chutes", ProductKey: product, EstimatedUpstreamCostUSD: cost, Snapshot: snapshot, Prepared: prepared, RequestLifetime: time.Minute, Previous: previous})
					mu.Lock()
					defer mu.Unlock()
					errs[product] = err
				})
			}
			authorize("refused", "0.01", nil)
			<-first
			for index, request := range []struct {
				product, cost string
				previous      *Authorization
			}{{"equal", "0.01", nil}, {"larger", "0.02", nil}, {"smaller", "0.009", nil}, {"move", "0.01", &Authorization{holdID: "019de515-eabf-7c0e-89bd-400629a79580"}}} {
				authorize(request.product, request.cost, request.previous)
				waitFor(t, func() bool { return service.organizationQueues.waits.Load() == uint64(index+1) })
			}
			close(released)
			authorizations.Wait()
			if !slices.EqualFunc(statements, asked, slices.Equal) {
				t.Fatalf("PostgreSQL was asked for %v, want %v", statements, asked)
			}
			// The rest got the very refusal of the first statement.
			for product, err := range errs {
				own := slices.ContainsFunc(asked[1:], func(products []string) bool { return slices.Contains(products, product) })
				if err == nil || (err == errs["refused"]) == own {
					t.Errorf("%s got %v", product, err)
				}
			}
		})
	}
}

func TestRefusalsAreBounded(t *testing.T) {
	var refusals refusalCache
	now := time.Unix(1_700_000_000, 0)
	for index := range localAdmissionShards * localAdmissionEntriesPerShard * 2 {
		refusals.record(strconv.Itoa(index), nil, ErrInvalidAPIKey, time.Minute, now)
	}
	for index := range refusals.shards {
		if len(refusals.shards[index].entries) > localAdmissionEntriesPerShard {
			t.Fatal("refusals grew without bound")
		}
	}
}
