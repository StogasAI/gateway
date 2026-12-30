package billing

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

const (
	// keyConfigCacheTTL is how long a key's settings plan requests without another read. Each hold
	// compares them with the current ones, so none of those requests runs on older ones.
	keyConfigCacheTTL = 2 * time.Minute
	// recentKeyConfig is how old the settings may be that answer a request without a hold: a refusal
	// or a dry run. A change that lets a request through then applies within seconds, and refused
	// traffic costs the database one read for each key in that time.
	recentKeyConfig       = 5 * time.Second
	keyConfigCacheBytes   = 96 << 20
	keyConfigFetchTimeout = 1500 * time.Millisecond
)

const keyConfigArguments = `
  $1::text,
  $2::text,
  $3::text,
  $4::text,
  $5::jsonb,
  $6::text,
  $7::uuid
`

const keyConfigColumns = "result, key_id, policy_sources, key_claims, credentials_generation, credentials, credential_sources, encryption_keys, refusing_id"

type PolicyVersion struct {
	Scope    policy.Scope `json:"scope"`
	ID       string       `json:"id"`
	Revision int          `json:"revision"`
}

type PolicyVersions []PolicyVersion

// LoggedPolicyVersion names the exact source a request applied. Holds keep the
// plain version, because Postgres compares that list with the one it rebuilds.
// The policy that a request sent is the last entry, with the request scope and
// its hash alone: nothing stores it, so it has no ID and no revision.
type LoggedPolicyVersion struct {
	PolicyVersion
	SHA512 string `json:"sha512"`
}

func (v LoggedPolicyVersion) MarshalJSON() ([]byte, error) {
	if v.Scope == policy.RequestScope {
		return json.Marshal(struct {
			Scope    policy.Scope `json:"scope"`
			ID       *string      `json:"id"`
			Revision *int         `json:"revision"`
			SHA512   string       `json:"sha512"`
		}{Scope: v.Scope, SHA512: v.SHA512})
	}
	type saved LoggedPolicyVersion
	return json.Marshal(saved(v))
}

type LoggedPolicyVersions []LoggedPolicyVersion

// WithRequest returns the list with the request's own policy after the saved
// ones, and the list itself for a request that sent none.
func (v *LoggedPolicyVersions) WithRequest(sha512 string) *LoggedPolicyVersions {
	if v == nil || sha512 == "" {
		return v
	}
	logged := make(LoggedPolicyVersions, len(*v), len(*v)+1)
	copy(logged, *v)
	logged = append(logged, LoggedPolicyVersion{Scope: policy.RequestScope, SHA512: sha512})
	return &logged
}

// SHA512 names the list in RFC 8785 form: the scope, ID and content hash of each policy, in
// order. A receipt signs this one hash rather than every entry, a caller sends it to accept
// the list, and anyone can recompute it from the request log. It leaves out the revision, which
// the database assigns: a policy saved again with the same content, or put back as it was, keeps
// the value that its callers accepted.
func (v LoggedPolicyVersions) SHA512() string {
	type entry struct {
		Scope  policy.Scope `json:"scope"`
		ID     *string      `json:"id"`
		SHA512 string       `json:"sha512"`
	}
	entries := make([]entry, len(v))
	for i, version := range v {
		entries[i] = entry{Scope: version.Scope, SHA512: version.SHA512}
		if version.Scope != policy.RequestScope {
			entries[i].ID = &version.ID
		}
	}
	// Strings always marshal, so canonicalizing cannot fail.
	raw, _ := json.Marshal(entries)
	canonical := jsontext.Value(raw)
	_ = canonical.Canonicalize()
	sum := sha512.Sum512(canonical)
	return hex.EncodeToString(sum[:])
}

// MaxReportOnlyRefusals bounds the report-only rules that one request's log names.
const MaxReportOnlyRefusals = 32

// ReportOnlyRefusal names a report-only rule that would have refused a request: the policy that holds it,
// by scope and ID, the rule's name, and the code of the error that the request would have
// returned. As in LoggedPolicyVersion, the request's own policy has a null ID.
type ReportOnlyRefusal struct {
	Scope policy.Scope
	ID    string
	Rule  string
	Code  string
}

func (r ReportOnlyRefusal) MarshalJSON() ([]byte, error) {
	var id *string
	if r.Scope != policy.RequestScope {
		id = &r.ID
	}
	return json.Marshal(struct {
		Scope policy.Scope `json:"scope"`
		ID    *string      `json:"id"`
		Rule  string       `json:"rule"`
		Code  string       `json:"code"`
	}{r.Scope, id, r.Rule, r.Code})
}

func loggedVersions(versions PolicyVersions, sources []*sharedPolicySource) *LoggedPolicyVersions {
	logged := make(LoggedPolicyVersions, len(versions))
	for i, version := range versions {
		logged[i] = LoggedPolicyVersion{PolicyVersion: version, SHA512: sources[i].value.Digest}
	}
	return &logged
}

func (v PolicyVersion) identity() string { return string(v.Scope) + ":" + v.ID }

type policySourceRecord struct {
	PolicyVersion
	// Omission means the caller pinned this exact revision. Null means empty.
	Source json.RawMessage `json:"source"`
}

// PolicySnapshot contains one immutable combination of applicable sources.
// A selected credential adds its own source without changing other candidates.
type PolicySnapshot struct {
	Versions *PolicyVersions
	Logged   *LoggedPolicyVersions
	Config   *policy.Config
	// EncryptionKeys maps each label that the organization registers to its
	// root. It stays off Config, which organizations with equal policies share.
	EncryptionKeys map[string]string
	Digest         string
	cacheBytes     int64
	shared         *sharedKeyPolicy
	matchers       []*sharedRedactionPlan
	sourceRefs     []*sharedPolicySource
}

// Versions identify the saved snapshot; they do not commit to policy content.
type KeyConfigSnapshot struct {
	PolicySnapshot
	Claims                *APIKeyClaims
	CredentialsGeneration int
	Credentials           map[string][]CredentialSelection
	credentialRefs        []*sharedCredential
	conditionalSources    map[string]*sharedPolicySource
	credentialPolicies    map[string]*PolicySnapshot
	index                 *credentialIndex
	owner                 *keyConfigCache
	retained              bool
	// memory is what MemoryBytes found when the cache had made as many redaction builds. A policy
	// that joins the snapshot clears it.
	memory       int64
	memoryBuilds uint64
	// failure is why a policy in Versions does not compile. The entry keeps it like any other
	// settings, so a client that retries reaches neither PostgreSQL nor the compiler.
	failure error
}

// SameSettings reports whether both hold the same revision of every policy and credential, which is
// what a hold compares.
func (s *KeyConfigSnapshot) SameSettings(other *KeyConfigSnapshot) bool {
	return s != nil && other != nil && s.CredentialsGeneration == other.CredentialsGeneration &&
		s.Versions != nil && other.Versions != nil && slices.Equal(*s.Versions, *other.Versions)
}

type keyConfigRow struct {
	Claims                *APIKeyClaims
	Result                string
	KeyID                 *string
	Sources               []policySourceRecord
	CredentialsGeneration *int
	Credentials           map[string][]CredentialSelection
	CredentialSources     []json.RawMessage
	EncryptionKeys        map[string]string
	// RefusingID is the resource that is disabled or expired, with such a result.
	RefusingID *string
}

// ConfigForAPIKey reads a key's settings, which recent limits to an age of recentKeyConfig. A
// request that does not find them in the cache waits for the database in outside, so that it can
// give up what working requests share meanwhile. The settings come with the error that they cause.
func (s *Service) ConfigForAPIKey(
	ctx context.Context,
	rawAPIKey string,
	claims *APIKeyClaims,
	encryptionKeys customerkey.Keys,
	recent bool,
	outside func(wait func() error) error,
) (*KeyConfigSnapshot, error) {
	if s == nil || claims == nil {
		return nil, ErrInvalidAPIKey
	}
	apiKeyHash := hashAPIKey(rawAPIKey, s.apiKeyPepper)
	cacheKey := "api:" + apiKeyHash
	return s.cachedOrFetchKeyConfig(ctx, cacheKey, &apiKeyHash, nil, claims.KeyID, encryptionKeys, claims, recent, outside)
}

// ConfigForToken reads the settings of the key that a token names, as ConfigForAPIKey does.
func (s *Service) ConfigForToken(
	ctx context.Context,
	credential *TokenCredential,
	encryptionKeys customerkey.Keys,
	recent bool,
	outside func(wait func() error) error,
) (*KeyConfigSnapshot, error) {
	if s == nil || credential == nil {
		return nil, ErrInvalidAPIKey
	}
	cacheKey := tokenConfigCacheKey(credential)
	snapshot, err := s.cachedOrFetchKeyConfig(
		ctx,
		cacheKey,
		nil,
		credential,
		credential.KeyID,
		encryptionKeys,
		nil,
		recent,
		outside,
	)
	if err != nil {
		return snapshot, err
	}
	credential.Claims = snapshot.Claims
	// The organization is known only once the database resolved the key's authority, so it is
	// charged only then, and once for each request.
	if credential.charged {
		return snapshot, nil
	}
	credential.charged = true
	return snapshot, s.admitOrganization(tokenAdmissionKey(credential), snapshot.Claims.OrganizationID, time.Now())
}

func (s *Service) cachedOrFetchKeyConfig(
	ctx context.Context,
	cacheKey string,
	hashedKey *string,
	token *TokenCredential,
	expectedKeyID string,
	encryptionKeys customerkey.Keys,
	claims *APIKeyClaims,
	recent bool,
	outside func(wait func() error) error,
) (*KeyConfigSnapshot, error) {
	if snapshot, err := s.keyConfigs.current(cacheKey, recent, time.Now()); err != nil {
		return snapshot, err
	} else if snapshot != nil {
		return snapshot, snapshot.checkEncryptionKeys(encryptionKeys)
	}
	var value any
	err := outside(func() (err error) {
		value, err, _ = s.keyConfigFlights.Do(cacheKey, func() (any, error) {
			if snapshot, err := s.keyConfigs.current(cacheKey, recent, time.Now()); snapshot != nil {
				return snapshot, err
			}
			return s.fetchKeyConfig(
				ctx,
				cacheKey,
				hashedKey,
				token,
				expectedKeyID,
				encryptionKeys,
				claims,
			)
		})
		return err
	})
	if err != nil {
		snapshot, _ := value.(*KeyConfigSnapshot)
		return snapshot, err
	}
	snapshot, ok := value.(*KeyConfigSnapshot)
	if !ok || snapshot == nil {
		return nil, ErrGatewayUnavailable
	}
	return snapshot, snapshot.checkEncryptionKeys(encryptionKeys)
}

func (s *PolicySnapshot) checkEncryptionKeys(key customerkey.Keys) error {
	if s != nil && s.Config != nil {
		if err := key.Validate(s.EncryptionKeys); err != nil {
			return err
		}
		for _, id := range s.Config.RequiredEncryptionKeys {
			if !key.Matches(id) {
				return customerkey.ErrKey
			}
		}
	}
	return nil
}

func (s *Service) fetchKeyConfig(
	ctx context.Context,
	cacheKey string,
	hashedKey *string,
	token *TokenCredential,
	expectedKeyID string,
	encryptionKeys customerkey.Keys,
	claims *APIKeyClaims,
) (*KeyConfigSnapshot, error) {
	if s.db == nil || s.keyConfigQuery == "" {
		return nil, ErrGatewayUnavailable
	}
	queryCtx, cancel := context.WithTimeout(ctx, keyConfigFetchTimeout)
	defer cancel()
	actorUserID, sessionID, workloadIdentityID := token.authority()
	row := keyConfigRow{}
	previous := s.keyConfigs.pinForRefresh(cacheKey)
	if previous != nil {
		defer s.keyConfigs.releaseSources(previous.sourceRefs)
		if claims == nil {
			claims = previous.Claims
		}
	}
	pins := s.keyConfigs.pinSourcesForClaims(claims, previous)
	defer s.keyConfigs.releaseSources(pins.sources)
	checkedAt := time.Now()
	err := s.db.pool.QueryRow(
		queryCtx,
		s.keyConfigQuery,
		hashedKey,
		&expectedKeyID,
		actorUserID,
		sessionID,
		pins.known,
		"use",
		workloadIdentityID,
	).Scan(
		&row.Result,
		&row.KeyID,
		&row.Sources,
		&row.Claims,
		&row.CredentialsGeneration,
		&row.Credentials,
		&row.CredentialSources,
		&row.EncryptionKeys,
		&row.RefusingID,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGatewayUnavailable, err)
	}
	s.noteUnknownKey(row.Result, expectedKeyID)
	if resultErr := authorizationResultError(row.Result, nil, refusedBy(row.Result, row.RefusingID, nil, nil)); resultErr != nil {
		s.rememberCaller(cacheKey, resultErr)
		// No later request plans with the settings that the key had while it worked.
		s.keyConfigs.remove(cacheKey)
		if row.Claims != nil && row.Claims.KeyID == expectedKeyID {
			snapshot := &KeyConfigSnapshot{Claims: row.Claims}
			s.keyConfigs.put(cacheKey, snapshot, checkedAt)
			return snapshot, resultErr
		}
		return nil, resultErr
	}
	if row.Result != "ok" || row.KeyID == nil || *row.KeyID != expectedKeyID || row.Claims == nil {
		return nil, ErrGatewayUnavailable
	}
	if claims != nil && (row.Claims == nil || row.Claims.KeyID != claims.KeyID || row.Claims.OrganizationID != claims.OrganizationID || row.Claims.ResponsibleID != claims.ResponsibleID || derefString(row.Claims.MemberFolderID) != derefString(claims.MemberFolderID)) {
		return nil, ErrInvalidAPIKey
	}
	// Several requests may wait for these settings, so compiling them takes a place of its own.
	var snapshot *KeyConfigSnapshot
	if refused := s.shareCPU(row.Claims.OrganizationID, func() { snapshot, err = s.composeKeyConfig(row, pins, encryptionKeys) }); refused != nil {
		return nil, refused
	}
	if snapshot == nil {
		return nil, err
	}
	defer s.keyConfigs.releaseSources(snapshot.sourceRefs)
	// A newer entry that the cache keeps instead answers this request too.
	snapshot = s.keyConfigs.put(cacheKey, snapshot, checkedAt)
	return snapshot, snapshot.failure
}

// unsupportedPolicy is the error of a saved policy that does not compile or combine. It is no
// longer an ErrInvalidConfig, which answers the caller for content of their own.
func unsupportedPolicy(err error) error {
	if errors.Is(err, policy.ErrInvalidConfig) {
		return fmt.Errorf("%w: %v", ErrPolicyUnsupported, err)
	}
	return err
}

// composeKeyConfig compiles a key's policies and checks its credentials. The
// caller releases the snapshot's source references. A policy that this release
// does not support fails every request of the key until the policy changes, so
// the error then comes with a snapshot that records it.
func (s *Service) composeKeyConfig(row keyConfigRow, pins policySourcePins, encryptionKeys customerkey.Keys) (*KeyConfigSnapshot, error) {
	if len(row.Sources) < 2 || len(row.Sources) > policy.MaxSources || row.CredentialsGeneration == nil || *row.CredentialsGeneration < 1 {
		return nil, ErrGatewayUnavailable
	}
	first, last := row.Sources[0], row.Sources[len(row.Sources)-1]
	if first.Scope != policy.OrganizationScope || first.ID != row.Claims.OrganizationID ||
		last.Scope != policy.KeyScope || last.ID != row.Claims.KeyID {
		return nil, ErrGatewayUnavailable
	}
	sources, err := s.keyConfigs.acquireSourceDelta(row.Sources, row.Claims.OrganizationID, pins, encryptionKeys)
	versions := make(PolicyVersions, len(row.Sources))
	for i, record := range row.Sources {
		versions[i] = record.PolicyVersion
	}
	var compiled *policy.Config
	var digest string
	if err == nil {
		values := make([]policy.ScopedSource, len(sources))
		for i, source := range sources {
			values[i] = policy.ScopedSource{Scope: versions[i].Scope, ID: versions[i].ID, Value: source.value}
		}
		digest = policy.ChainDigest(values)
		compiled, err = s.keyConfigs.composeSources(values, digest)
	}
	// Routing sources never open encrypted content, so the failure is the same for every request
	// of the key. It keeps the sources that compiled, so that the organization's other keys, which
	// share its policy, do not compile them again.
	if err = unsupportedPolicy(err); errors.Is(err, ErrPolicyUnsupported) {
		refs := make([]*sharedPolicySource, len(row.Sources))
		copy(refs, sources)
		return &KeyConfigSnapshot{
			Claims:   row.Claims,
			Versions: &versions, sourceRefs: refs,
			CredentialsGeneration: *row.CredentialsGeneration,
			failure:               err,
		}, err
	}
	if err == nil {
		row.Credentials = knownCredentials(row.Credentials)
		err = restoreCredentialPolicySources(row.Credentials, pins, row.CredentialSources)
	}
	if err == nil && validateCredentials(row.Claims, row.Credentials) != nil {
		err = ErrGatewayUnavailable
	}
	if err != nil {
		s.keyConfigs.releaseSources(sources)
		if errors.Is(err, customerkey.ErrKey) || errors.Is(err, ErrGatewayUnavailable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrGatewayUnavailable, err)
	}
	return &KeyConfigSnapshot{
		Claims:   row.Claims,
		Versions: &versions, Logged: loggedVersions(versions, sources), Config: compiled, Digest: digest,
		EncryptionKeys:        row.EncryptionKeys,
		cacheBytes:            compiled.CompositionBytes(),
		sourceRefs:            sources,
		CredentialsGeneration: *row.CredentialsGeneration,
		Credentials:           row.Credentials,
		index:                 indexCredentials(row.Credentials),
	}, nil
}

// queryForTool runs a configuration read for a tool that serves no request,
// such as policy validation or a routing simulation. Tools share a third of
// the database connections, so a burst of them leaves requests two thirds of
// the capacity for their reads and holds. With two connections, one slow
// read does not block the other.
func (s *Service) queryForTool(ctx context.Context, query string, arguments []any, destinations ...any) error {
	select {
	case s.toolQueries <- struct{}{}:
	case <-ctx.Done():
		return ErrGatewayUnavailable
	}
	defer func() { <-s.toolQueries }()
	if err := s.db.pool.QueryRow(ctx, query, arguments...).Scan(destinations...); err != nil {
		return fmt.Errorf("%w: %v", ErrGatewayUnavailable, err)
	}
	return nil
}

// A hold renews only the snapshot it actually checked, measured from before the
// database call. A delayed response cannot extend or evict a newer snapshot.
func (s *Service) confirmKeyConfig(apiKeyHash string, token *TokenCredential, snapshot *KeyConfigSnapshot, current bool, checkedAt time.Time) {
	key := "api:" + apiKeyHash
	var hash *string = &apiKeyHash
	expectedKeyID := snapshot.Claims.KeyID
	if token != nil {
		copy := *token
		token = &copy
		key, hash = tokenConfigCacheKey(token), nil
	}
	if !s.keyConfigs.confirm(key, snapshot, current, checkedAt, time.Now()) {
		return
	}
	// Invalidation wins once and retains reusable compilation. Concurrent misses share this fetch, whose
	// existing timeout bounds its lifetime independently of the inference.
	s.keyConfigFlights.DoChan(key, func() (any, error) {
		if existing, err := s.keyConfigs.current(key, false, time.Now()); existing != nil {
			return existing, err
		}
		return s.fetchKeyConfig(context.Background(), key, hash, token, expectedKeyID, nil, snapshot.Claims)
	})
}

func validConfigDigest(value string) bool {
	if len(value) != 128 {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func tokenConfigCacheKey(credential *TokenCredential) string {
	if credential == nil {
		return ""
	}
	if credential.WorkloadIdentityID != "" {
		return "workload-config:" + credential.WorkloadIdentityID + ":" + credential.KeyID
	}
	return "dashboard-config:" + credential.ActorUserID + ":" + credential.SessionID + ":" + credential.KeyID
}
