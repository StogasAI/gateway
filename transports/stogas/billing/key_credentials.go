package billing

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// CachedCredential contains only ciphertext and routing metadata. Requests
// decrypt their selected secret once before input transformation and admission.
type CachedCredential struct {
	ID              string                   `json:"id"`
	OrganizationID  string                   `json:"organizationId"`
	Provider        string                   `json:"provider"`
	Kind            string                   `json:"kind"`
	Enabled         bool                     `json:"enabled"`
	EncryptedSecret string                   `json:"encryptedSecret"`
	EncryptionKeyID string                   `json:"encryptionKeyId"`
	Bindings        []AzureCredentialBinding `json:"bindings"`
	Target          *CloudTarget             `json:"target"`
	AccountOptions  []string                 `json:"accountOptions"`
	// ModelAccess is the models that the owner says the account can call, or nil for every model.
	ModelAccess   *policy.ModelAccess    `json:"modelAccess"`
	Policy        credentialPolicyRecord `json:"policy"`
	policySource  *sharedCredentialPolicy
	azureBindings map[azureBindingKey][]*AzureCredentialBinding
}

// CloudTarget is the public part of an AWS, Azure or Google Cloud credential, which its owner
// states. For AWS and Google Cloud it says who may run the model for the credential, and for AWS
// the Region it calls; routing reads it without the secret, and the gateway checks it against the
// secret before use. For Azure it names the resource's endpoint, which a check calls; the
// credential's targets carry what requests need.
type CloudTarget struct {
	Hosting  []string `json:"hosting,omitempty"`
	Region   string   `json:"region,omitempty"`
	Endpoint string   `json:"endpoint,omitempty"`
	// StorageLocation and InstantProject are an Azure credential's, which Control reads.
	StorageLocation string `json:"storageLocation,omitempty"`
	InstantProject  string `json:"instantProject,omitempty"`
}

// AzureCredentialBinding is decoded once with the immutable credential
// snapshot. Routing reads it without reparsing every target on each request.
type AzureCredentialBinding struct {
	AzureBinding
}

// Geography, expiry and endpoint safety are checked against each candidate.
// Request controls such as service tier do not change the physical target.
type azureBindingKey struct {
	modelFormat, model, modelVersion, hosting, deploymentType string
}

func indexAzureBindings(bindings []AzureCredentialBinding) map[azureBindingKey][]*AzureCredentialBinding {
	if len(bindings) == 0 {
		return nil
	}
	index := make(map[azureBindingKey][]*AzureCredentialBinding)
	for i := range bindings {
		binding := &bindings[i]
		key := azureBindingKey{binding.ModelFormat, binding.ModelName, binding.ModelVersion, binding.Hosting, binding.DeploymentType}
		index[key] = append(index[key], binding)
	}
	return index
}

func (t UpstreamTarget) azureBindingKey() azureBindingKey {
	return azureBindingKey{t.ModelFormat, t.Model, t.ModelVersion, t.Hosting, t.DeploymentType}
}

// azureInstant is the deployment type of Instant access, which has one target for every model:
// the credential's project, which serves each Instant model under the model's own name.
const azureInstant = "instant"

// AzureBindingLookup reuses the immutable credential's index across API keys
// and requests. Uncached snapshots build it once for the caller's selection pass.
func (c *CachedCredential) AzureBindingLookup() func(UpstreamTarget) []*AzureCredentialBinding {
	index := c.azureBindings
	if index == nil {
		index = indexAzureBindings(c.Bindings)
	}
	return func(target UpstreamTarget) []*AzureCredentialBinding {
		if target.DeploymentType != azureInstant {
			return index[target.azureBindingKey()]
		}
		projects := index[azureBindingKey{hosting: target.Hosting, deploymentType: azureInstant}]
		if len(projects) == 0 {
			return nil
		}
		return []*AzureCredentialBinding{{AzureBinding: projects[0].AzureBinding.InstantModel(target)}}
	}
}

// InstantModel is the Instant target of a project as it serves one model: Azure takes the model's
// name with its version as the deployment name on the project's endpoint.
func (b AzureBinding) InstantModel(target UpstreamTarget) AzureBinding {
	b.ModelFormat, b.ModelName, b.ModelVersion = target.ModelFormat, target.Model, target.ModelVersion
	b.DeploymentName = target.Model + "-" + target.ModelVersion
	return b
}

type credentialPolicyRecord struct {
	SourceIndex *int `json:"sourceIndex,omitempty"`
	policySourceRecord
	Enabled   bool       `json:"enabled"`
	ExpiresAt *time.Time `json:"expiresAt"`
}

func (r *credentialPolicyRecord) expired(now time.Time) bool {
	return r.ExpiresAt != nil && !now.Before(*r.ExpiresAt)
}

type CredentialSelection struct {
	Mode string `json:"mode"`
	ID   string `json:"byokId"`
	// Weight is set on every entry of a balanced list and on none of an ordered one.
	Weight     *int              `json:"weight"`
	Credential *CachedCredential `json:"credential,omitempty"`
}

// PreparedCredential belongs to one request, never the shared configuration
// cache. Admission verifies its exact snapshot and selected credential again.
type PreparedCredential struct {
	snapshot  *KeyConfigSnapshot
	selection CredentialSelection
	provider  string
	index     int
	Secret    string
}

// UsesBYOK requires a prepared customer-owned credential. Provider file IDs
// must never resolve through a shared managed credential.
func (p *PreparedCredential) UsesBYOK() bool {
	return p != nil && p.selection.customerOwned()
}

// UsesBYOK reports whether an assigned credential is the customer's own, before it is prepared.
func (s *KeyConfigSnapshot) UsesBYOK(provider string, index int) bool {
	if s == nil {
		return false
	}
	selections := s.Credentials[provider]
	return index >= 0 && index < len(selections) && selections[index].customerOwned()
}

// CredentialKind gives an assigned credential's kind: managed for Stogas's own, or stored or
// encrypted for a customer's own.
func (s *KeyConfigSnapshot) CredentialKind(provider string, index int) string {
	if s == nil || index < 0 || index >= len(s.Credentials[provider]) {
		return ""
	}
	return s.Credentials[provider][index].Mode
}

// credentialIndex lets a request read the credentials of a key that assigns many without visiting
// each one for each deployment. A snapshot never changes, so its requests share what they find.
type credentialIndex struct {
	// classes numbers the class of each provider's credentials (CredentialClass).
	classes func() map[string][]int
	mu      sync.Mutex
	// holders lists the Azure credentials that hold the targets of each deployment that a request
	// asked for, by the targets' fields (AzureHolders).
	holders map[string][]CredentialHolder
}

// CredentialHolder is an assigned credential, by index, whose accounts hold a deployment's targets.
// Two with one Target hold them in the same places in the same order, so a deployment can use
// both or neither.
type CredentialHolder struct{ Index, Target int }

// indexCredentials indexes a snapshot's credentials when a request first reads them.
func indexCredentials(credentials map[string][]CredentialSelection) *credentialIndex {
	return &credentialIndex{classes: sync.OnceValue(func() map[string][]int {
		type facts struct {
			mode, encryptionKey, options, access, hosting, region string
			policy                                                *sharedCredentialPolicy
			enabled                                               bool
		}
		classes := make(map[string][]int, len(credentials))
		for provider, selections := range credentials {
			numbers := make(map[facts]int)
			classes[provider] = make([]int, len(selections))
			for index, selection := range selections {
				read := facts{mode: selection.Mode}
				if credential := selection.Credential; credential != nil {
					read.encryptionKey, read.options = credential.EncryptionKeyID, strings.Join(credential.AccountOptions, " ")
					read.access = credential.ModelAccess.Key()
					read.policy, read.enabled = credential.policySource, credential.Policy.Enabled
					if target := credential.Target; target != nil {
						read.hosting, read.region = strings.Join(target.Hosting, " "), target.Region
					}
				}
				number, found := numbers[read]
				if !found {
					number = len(numbers)
					numbers[read] = number
				}
				classes[provider][index] = number
			}
		}
		return classes
	})}
}

// CredentialClass numbers the class of an assigned credential at now. Two of one class differ only
// in their secret, in the day that they expire and in what Azure accounts hold (AzureHolders). No
// rule can exclude a credential, so one policy text gives every credential the same settings.
func (s *KeyConfigSnapshot) CredentialClass(provider string, index int, now time.Time) int {
	class := 2 * s.index.classes()[provider][index]
	if credential := s.Credentials[provider][index].Credential; credential != nil && credential.Policy.expired(now) {
		class++
	}
	return class
}

// AzureHolders lists the assigned Azure credentials whose accounts hold a usable binding of one of
// a deployment's targets, which name the versions of its model in the catalog's order. A deployment
// takes a credential's first binding in that order whose places it allows, so the places of all
// of them, in order, decide which credentials a deployment can use.
func (s *KeyConfigSnapshot) AzureHolders(targets []UpstreamTarget, usable func(AzureBinding) bool) []CredentialHolder {
	key := make([]byte, 0, 128)
	for _, target := range targets {
		for _, field := range [...]string{target.ModelFormat, target.Model, target.ModelVersion, target.Hosting, target.DeploymentType} {
			key = append(append(key, field...), 0)
		}
	}
	s.index.mu.Lock()
	defer s.index.mu.Unlock()
	holders, found := s.index.holders[string(key)]
	if found {
		return holders
	}
	numbers := make(map[string]int)
	for index, selection := range s.Credentials["azure"] {
		if selection.Credential == nil {
			continue
		}
		lookup := selection.Credential.AzureBindingLookup()
		var held []byte
		for _, target := range targets {
			for _, binding := range lookup(target) {
				if usable(binding.AzureBinding) {
					held = append(append(append(append(held, binding.ProcessingLocation...), ' '), binding.StorageLocation...), '\n')
				}
			}
		}
		if len(held) == 0 {
			continue
		}
		number, found := numbers[string(held)]
		if !found {
			number = len(numbers)
			numbers[string(held)] = number
		}
		holders = append(holders, CredentialHolder{index, number})
	}
	if s.index.holders == nil {
		s.index.holders = make(map[string][]CredentialHolder)
	}
	s.index.holders[string(key)] = holders
	return holders
}

// ModelAccess gives the models that the owner of an assigned customer credential says its account
// can call, or nil for every model and for Stogas's own credentials.
func (s *KeyConfigSnapshot) ModelAccess(provider string, index int) *policy.ModelAccess {
	if s == nil || index < 0 || index >= len(s.Credentials[provider]) || s.Credentials[provider][index].Credential == nil {
		return nil
	}
	return s.Credentials[provider][index].Credential.ModelAccess
}

// AccountOptions gives the account options, by their catalog IDs, that an assigned customer
// credential holds. Stogas's own credentials hold none: the catalog states the facts of its
// accounts.
func (s *KeyConfigSnapshot) AccountOptions(provider string, index int) []string {
	if !s.UsesBYOK(provider, index) || s.Credentials[provider][index].Credential == nil {
		return nil
	}
	return s.Credentials[provider][index].Credential.AccountOptions
}

// CustomerCredentialID is the ID of an assigned credential that is the
// customer's own, or empty for Stogas's own.
func (s *KeyConfigSnapshot) CustomerCredentialID(provider string, index int) string {
	if !s.UsesBYOK(provider, index) {
		return ""
	}
	return s.Credentials[provider][index].ID
}

// AccountTag names the provider account that an assigned customer credential reaches, to bind what
// only that account can read, such as OpenAI's encrypted reasoning. A new secret can point the
// credential at another account, so the tag changes with the secret. An Azure credential reaches
// the resource at the endpoint of the deployment that serves the request, and other providers have
// no endpoint. The secret keeps a client from confirming a guessed endpoint with its tag. Stogas's
// own credentials have no tag.
func (s *KeyConfigSnapshot) AccountTag(provider string, index int, endpoint string) string {
	if !s.UsesBYOK(provider, index) {
		return ""
	}
	credential := s.Credentials[provider][index].Credential
	if credential == nil {
		return ""
	}
	hash := sha256.New()
	for _, part := range []string{credential.ID, credential.EncryptedSecret, strings.ToLower(endpoint)} {
		hash.Write([]byte(part))
		hash.Write([]byte{0})
	}
	return base64.RawURLEncoding.EncodeToString(hash.Sum(nil)[:12])
}

func (s CredentialSelection) customerOwned() bool {
	return s.Mode == "stored" || s.Mode == "encrypted"
}

// Target returns the public target of the prepared AWS or Google Cloud credential.
func (p *PreparedCredential) Target() *CloudTarget {
	if p == nil || p.selection.Credential == nil {
		return nil
	}
	return p.selection.Credential.Target
}

func (p *PreparedCredential) Clear() {
	if p != nil {
		p.Secret = ""
		p.snapshot = nil
		p.selection = CredentialSelection{}
	}
}

// PrepareCredential does local work only. The hold still checks live ownership,
// selection, revocation, policy revisions, and Azure target availability.
func (s *Service) PrepareCredential(snapshot *KeyConfigSnapshot, provider string, index int, key customerkey.Keys) (*PreparedCredential, error) {
	if s == nil || snapshot == nil || snapshot.Claims == nil || snapshot.Config == nil {
		return nil, ErrGatewayUnavailable
	}
	selection, err := snapshot.credentialSelection(provider, index, key)
	if err != nil {
		return nil, err
	}
	prepared := &PreparedCredential{snapshot: snapshot, selection: selection, provider: provider, index: index}
	switch selection.Mode {
	case "managed":
		return prepared, nil
	case "stored", "encrypted":
		credential := selection.Credential
		if credential == nil || credential.ID != selection.ID || credential.OrganizationID != snapshot.Claims.OrganizationID || credential.Provider != provider {
			return nil, ErrByok
		}
		if !credential.Enabled {
			return nil, policyResultErrors["credential_disabled"]
		}
		if selection.Mode == "stored" {
			prepared.Secret, err = s.byok.decrypt(credential.EncryptedSecret, credential.ID, credential.OrganizationID, provider)
			if err != nil {
				return nil, ErrByok
			}
		} else {
			var envelope customerkey.Envelope
			if json.Unmarshal([]byte(credential.EncryptedSecret), &envelope) != nil {
				return nil, customerkey.ErrEnvelope
			}
			plaintext, openErr := key.Open(envelope, credential.OrganizationID, "byok/"+provider, 4096)
			if openErr != nil {
				return nil, openErr
			}
			prepared.Secret = string(plaintext)
			clear(plaintext)
		}
		if provider != "azure" {
			valid := len(prepared.Secret) > 0
			for _, character := range prepared.Secret {
				if character < 0x21 || character > 0x7e {
					valid = false
					break
				}
			}
			if !valid {
				prepared.Clear()
				if selection.Mode == "encrypted" {
					return nil, customerkey.ErrEnvelope
				}
				return nil, ErrByok
			}
		}
		return prepared, nil
	default:
		return nil, ErrByok
	}
}

type sharedCredential struct {
	value  *CachedCredential
	digest [32]byte
	bytes  int64
	refs   int
	policy *sharedCredentialPolicy
}

// A credential's identity, status and secret differ even when its policy is
// identical. Retain and parse that source once across those credentials.
type sharedCredentialPolicy struct {
	raw      json.RawMessage
	digest   [32]byte
	bytes    int64
	refs     int
	once     sync.Once
	document *policy.SourceDocument
	err      error
}

func (s *sharedCredentialPolicy) parse() (*policy.SourceDocument, error) {
	s.once.Do(func() {
		raw := s.raw
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			raw = []byte(`{}`)
		}
		s.document, s.err = policy.ParseSourceDocument(raw)
	})
	return s.document, s.err
}

// AvailableCredentials lists assigned credentials in order. An encrypted one
// stays in place without its root: planning fails, naming the root, if the
// request may try it (RequiredRoots). One sealed with an unregistered root is
// left out.
func (s *KeyConfigSnapshot) AvailableCredentials() map[string][]int {
	available := make(map[string][]int)
	if s == nil || s.Claims == nil || s.Config == nil {
		return available
	}
	for provider, selections := range s.Credentials {
		for index, selection := range selections {
			if selection.Mode == "encrypted" && (selection.ID == "" || selection.Credential == nil || selection.Credential.ID != selection.ID ||
				!customerkey.Registered(s.EncryptionKeys, selection.Credential.EncryptionKeyID)) {
				continue
			}
			available[provider] = append(available[provider], index)
		}
	}
	return available
}

// RequiredRoots lists the roots one pair needs: its encrypted credential's root,
// the roots of its encrypted saved policies, and those of the encrypted plugins
// that config, its activated policy, applies.
func (s *KeyConfigSnapshot) RequiredRoots(provider string, index int, config *policy.Config) []string {
	var ids []string
	if selections := s.Credentials[provider]; index >= 0 && index < len(selections) {
		if selection := selections[index]; selection.Mode == "encrypted" && selection.Credential != nil {
			ids = append(ids, selection.Credential.EncryptionKeyID)
		}
	}
	if config != nil {
		ids = append(ids, config.RequiredEncryptionKeys...)
		for _, encrypted := range config.ActiveEncryptedPlugins {
			ids = append(ids, encrypted.EncryptionKeyIDs()...)
		}
	}
	return ids
}

// assignedSelection returns an assigned credential if every root the request
// sent is right. Its policy needs no root, so planning names a missing one only
// for the pairs the request may try (RequiredRoots).
func (s *KeyConfigSnapshot) assignedSelection(provider string, index int, keys customerkey.Keys) (CredentialSelection, error) {
	selections := s.Credentials[provider]
	if index < 0 || index >= len(selections) {
		return CredentialSelection{}, ErrByokRequired
	}
	selection := selections[index]
	if selection.Mode == "encrypted" && (selection.ID == "" || selection.Credential == nil || selection.Credential.ID != selection.ID || s.Config == nil ||
		keys.Validate(s.EncryptionKeys) != nil || !customerkey.Registered(s.EncryptionKeys, selection.Credential.EncryptionKeyID)) {
		return CredentialSelection{}, customerkey.ErrKey
	}
	return selection, nil
}

// credentialSelection also needs the root that opens an encrypted secret and
// names it when the request did not send it.
func (s *KeyConfigSnapshot) credentialSelection(provider string, index int, keys customerkey.Keys) (CredentialSelection, error) {
	selection, err := s.assignedSelection(provider, index, keys)
	if err == nil && selection.Mode == "encrypted" {
		err = keys.Missing(s.EncryptionKeys, selection.Credential.EncryptionKeyID)
	}
	if err != nil {
		return CredentialSelection{}, err
	}
	return selection, nil
}

// credentialProviders names each provider a key may hold credentials for, and whether its
// credentials carry a cloud target.
var credentialProviders = map[string]bool{
	"anthropic": false, "aws": true, "azure": false, "chutes": false, "google-cloud": true, "openai": false,
}

// knownCredentials leaves out the providers and modes that this release does
// not know. The database lists them as soon as Control accepts them, while
// older releases still serve, and a release that refused them would refuse
// every request of a key that holds one. Without them, the key routes as if
// they were not assigned.
func knownCredentials(credentials map[string][]CredentialSelection) map[string][]CredentialSelection {
	for provider, selections := range credentials {
		if _, known := credentialProviders[provider]; !known {
			delete(credentials, provider)
			continue
		}
		kept := selections[:0]
		for _, selection := range selections {
			switch selection.Mode {
			case "managed", "stored", "encrypted":
				kept = append(kept, selection)
			}
		}
		if len(kept) == 0 {
			delete(credentials, provider)
		} else {
			credentials[provider] = kept
		}
	}
	return credentials
}

// A key may select every credential that its organization may hold, at most 10,000 when an
// operator raises the limit, and the managed choice, as the database allows.
const maxCredentialSelections = 10_001

// MaxCredentialWeight is the largest weight of a credential in a balanced list.
const MaxCredentialWeight = 1000

// DrawCredentials orders the indexes of a provider's credentials for one request. An ordered list
// keeps its order. A balanced list ranks its credentials by weighted rendezvous hashing: each
// scores ln(u)/weight, where u comes from SHA-256 of the request's seed and the credential's ID,
// and the highest score is first, so a credential is first in a share of seeds that its weight
// sets. One seed ranks one list alike on every gateway, and a credential added or removed moves
// only the seeds that it takes or held. Credentials of weight 0 follow the others in list order.
// seed runs only for a balanced list.
func (s *KeyConfigSnapshot) DrawCredentials(provider string, indexes []int, seed func() uint64) []int {
	if s == nil || len(indexes) < 2 {
		return indexes
	}
	selections := s.Credentials[provider]
	if len(selections) == 0 || selections[0].Weight == nil {
		return indexes
	}
	type scored struct {
		index int
		score float64
	}
	ranked := make([]scored, 0, len(indexes))
	var input [8 + 36]byte
	binary.BigEndian.PutUint64(input[:8], seed())
	for _, index := range indexes {
		if index < 0 || index >= len(selections) {
			continue
		}
		weight := *selections[index].Weight
		if weight == 0 {
			ranked = append(ranked, scored{index, math.Inf(-1)})
			continue
		}
		sum := sha256.Sum256(append(input[:8], selections[index].ID...))
		u := (float64(binary.BigEndian.Uint64(sum[:8])>>11) + 0.5) / (1 << 53)
		ranked = append(ranked, scored{index, math.Log(u) / float64(weight)})
	}
	slices.SortStableFunc(ranked, func(a, b scored) int { return cmp.Compare(b.score, a.score) })
	order := make([]int, len(ranked))
	for i, entry := range ranked {
		order[i] = entry.index
	}
	return order
}

func validateCredentials(claims *APIKeyClaims, credentials map[string][]CredentialSelection) error {
	if claims == nil || len(credentials) > len(credentialProviders) {
		return errors.New("invalid credential snapshot")
	}
	for provider, selections := range credentials {
		cloud, known := credentialProviders[provider]
		if !known {
			return errors.New("invalid credential provider")
		}
		if len(selections) > maxCredentialSelections {
			return errors.New("invalid credential selection count")
		}
		seen := make(map[string]bool, len(selections))
		for _, selection := range selections {
			if seen[selection.ID] {
				return errors.New("duplicate credential selection")
			}
			seen[selection.ID] = true
			if (selection.Weight == nil) != (selections[0].Weight == nil) ||
				selection.Weight != nil && (*selection.Weight < 0 || *selection.Weight > MaxCredentialWeight) {
				return errors.New("invalid credential weight")
			}
			switch selection.Mode {
			case "managed":
				if selection.ID != "" || selection.Credential != nil || provider != "chutes" {
					return errors.New("invalid unassigned credential")
				}
			case "stored", "encrypted":
				if selection.ID == "" {
					return errors.New("missing selected credential")
				}
				credential := selection.Credential
				id, err := uuid.Parse(selection.ID)
				if err != nil || id.Version() != 7 || id.String() != selection.ID || credential == nil || credential.ID != selection.ID ||
					credential.OrganizationID != claims.OrganizationID ||
					credential.Provider != provider || credential.Kind != selection.Mode {
					return errors.New("credential scope differs")
				}
				if credential.Kind == "stored" && (credential.EncryptedSecret == "" || credential.EncryptionKeyID != "") ||
					credential.Kind == "encrypted" && (credential.EncryptedSecret == "" || !validConfigDigest(credential.EncryptionKeyID)) {
					return errors.New("invalid credential material")
				}
				if credential.Policy.Scope != policy.CredentialScope || credential.Policy.ID != credential.ID || credential.Policy.Revision < 1 || len(credential.Policy.Source) == 0 {
					return errors.New("invalid credential policy")
				}
				if !credential.ModelAccess.Valid() {
					return errors.New("invalid credential model access")
				}
				// Routing reads an AWS or Google Cloud credential's target instead of its secret, and
				// an Azure credential's names the endpoint of its resource.
				target := credential.Target
				switch {
				case provider == "azure":
					if target == nil || target.Endpoint == "" || len(target.Hosting) != 0 || target.Region != "" {
						return errors.New("invalid credential target")
					}
				case cloud != (target != nil),
					cloud && (len(target.Hosting) == 0 || len(target.Hosting) > 2 || (provider == "aws") != (target.Region != "") ||
						target.Endpoint != "" || target.StorageLocation != "" || target.InstantProject != ""):
					return errors.New("invalid credential target")
				}
			default:
				return errors.New("invalid credential selection")
			}
		}
	}
	return nil
}

// restoreCredentialPolicySources puts each credential's policy source in its record. The
// database bounds the sources with the rest of the key's snapshot, whose weight it caps.
func restoreCredentialPolicySources(credentials map[string][]CredentialSelection, pins policySourcePins, sources []json.RawMessage) error {
	for _, selections := range credentials {
		for _, selection := range selections {
			if selection.Credential == nil {
				continue
			}
			record := &selection.Credential.Policy
			if index := record.SourceIndex; index != nil {
				if len(record.Source) != 0 || *index < 0 || *index >= len(sources) || len(sources[*index]) == 0 {
					return ErrGatewayUnavailable
				}
				record.Source, record.SourceIndex = sources[*index], nil
			}
			if len(record.Source) != 0 {
				continue
			}
			source := pins.byID[record.identity()]
			if source == nil || pins.known[record.identity()] != record.Revision || len(source.raw) == 0 {
				return ErrGatewayUnavailable
			}
			record.Source = source.raw
		}
	}
	return nil
}

// PolicyForCredential composes readable settings for one credential candidate.
// Encrypted dictionaries open only during selected-request transformation.
// The key cache owns successful combinations; failures are never cached.
func (s *KeyConfigSnapshot) PolicyForCredential(provider string, index int, key customerkey.Keys, now time.Time) (*PolicySnapshot, error) {
	if s == nil || s.Config == nil {
		return nil, ErrGatewayUnavailable
	}
	selection, err := s.assignedSelection(provider, index, key)
	if err != nil {
		return nil, err
	}
	compiled, err := s.selectionPolicy(selection, now)
	if err != nil {
		return nil, err
	}
	return compiled, compiled.checkEncryptionKeys(key)
}

// selectionPolicy composes the key's policies with the selected credential's
// policy, which applies just before the key's own.
func (s *KeyConfigSnapshot) selectionPolicy(selection CredentialSelection, now time.Time) (*PolicySnapshot, error) {
	if selection.ID == "" {
		return &s.PolicySnapshot, nil
	}
	if selection.Credential == nil {
		return nil, ErrByok
	}
	record := selection.Credential.Policy
	if record.expired(now) {
		return nil, policyResultErrors["credential_expired"]
	}
	if !record.Enabled {
		return nil, policyResultErrors["credential_disabled"]
	}
	c := s.owner
	if c == nil || s.Claims == nil || s.Versions == nil || len(s.sourceRefs) != len(*s.Versions) {
		return nil, ErrGatewayUnavailable
	}
	c.mu.Lock()
	compiled := s.credentialPolicies[selection.ID]
	c.mu.Unlock()
	if compiled != nil {
		return compiled, nil
	}
	stored := selection.Credential.policySource
	if stored == nil {
		return nil, ErrGatewayUnavailable
	}
	document, err := stored.parse()
	if err != nil {
		return nil, err
	}
	source, err := c.acquireSourceDocument(document, record.Source, s.Claims.OrganizationID, nil, true)
	if err != nil {
		return nil, err
	}
	defer c.releaseSources([]*sharedPolicySource{source})
	versions := make(PolicyVersions, 0, len(*s.Versions)+1)
	refs := make([]*sharedPolicySource, 0, len(s.sourceRefs)+1)
	for i, version := range *s.Versions {
		if version.Scope == policy.KeyScope {
			versions = append(versions, record.PolicyVersion)
			refs = append(refs, source)
		}
		versions = append(versions, version)
		refs = append(refs, s.sourceRefs[i])
	}
	values := make([]policy.ScopedSource, len(versions))
	for i, version := range versions {
		values[i] = policy.ScopedSource{Scope: version.Scope, ID: version.ID, Value: refs[i].value}
	}
	digest := policy.ChainDigest(values)
	config, err := c.composeSources(values, digest)
	if err != nil {
		return nil, err
	}
	compiled = &PolicySnapshot{Versions: &versions, Logged: loggedVersions(versions, refs), Config: config, EncryptionKeys: s.EncryptionKeys, Digest: digest, sourceRefs: refs, cacheBytes: config.CompositionBytes()}
	c.mu.Lock()
	defer c.mu.Unlock()
	if previous := s.credentialPolicies[selection.ID]; previous != nil {
		return previous, nil
	}
	s.credentialPolicies[selection.ID], s.memory = compiled, 0
	if s.retained {
		c.retainPolicyLocked(compiled)
		c.indexSourcesLocked(s.Claims, compiled)
		c.trimLocked()
	} else {
		// A request may finish preparation after its key was evicted. Retain
		// ordinary Go references without repopulating the bounded cache.
		compiled.shared = &sharedKeyPolicy{config: config, digest: digest, redactionID: redactionSourcesDigest(config)}
		seen := map[*sharedRedactionPlan]bool{}
		for _, ref := range refs {
			if ref.plan != nil && !seen[ref.plan] {
				compiled.matchers = append(compiled.matchers, ref.plan)
				seen[ref.plan] = true
			}
		}
	}
	return compiled, nil
}

func credentialContent(value *CachedCredential, source *sharedCredentialPolicy) ([32]byte, int64, error) {
	metadata := *value
	metadata.Policy.Source = nil
	encoded, err := json.Marshal(metadata)
	hash := sha256.New()
	hash.Write(encoded)
	hash.Write(source.digest[:])
	var digest [32]byte
	hash.Sum(digest[:0])
	return digest, int64(len(encoded))*3 + 512, err
}
