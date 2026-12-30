package catalog

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"slices"
)

// EffectiveDataHandling is the deployment's data handling with the facts that the credential's
// account options set, joined with that of each hosted tool that the request's content can reach.
func (r *ResolvedRequest) EffectiveDataHandling() DataHandling {
	return r.Deployment.effectiveDataHandling(r.accountOptions, r.contentUse())
}

// InferenceDataHandling is the data handling of the model call alone: the deployment's with the
// facts that the credential's account options set and a reply or conversation that the provider
// keeps, without any hosted tool, the container that one runs or the network that it reaches.
func (r *ResolvedRequest) InferenceDataHandling() DataHandling {
	use := r.contentUse()
	return r.Deployment.effectiveDataHandling(r.accountOptions, contentUse{keeps: use.inferenceKeeps, leavesAgreement: use.leavesAgreement})
}

// CalledDataHandling is the data handling of what a whole reply shows that the request did: the
// facts of EffectiveDataHandling with only the reached tools that the reply called or whose calls
// ran before the model wrote, and a container that got files or skills. A container keeps content
// and its code can reach the network only when the reply ran code in it. Policies read
// EffectiveDataHandling before the call, since nothing tells which tools the model will call.
func (r *ResolvedRequest) CalledDataHandling(called func(HostedTool) bool) DataHandling {
	code := called(HostedToolCodeInterpreter) || called(HostedToolShell)
	ran := func(tool HostedTool) bool {
		switch tool {
		case HostedToolCodeInterpreter, HostedToolShell:
			return called(tool) || r.tools.filled
		case HostedToolWebSearchCached:
			return called(HostedToolWebSearch) // No reply says whether a search kept off the live web.
		}
		return called(tool)
	}
	var tools []HostedTool
	for _, tool := range r.tools.reached {
		if ran(tool) || slices.Contains(r.tools.first, tool) {
			tools = append(tools, tool)
		}
	}
	return r.Deployment.effectiveDataHandling(r.accountOptions, contentUse{tools: tools,
		keeps:           r.providerState.Keeps || r.providerState.Container != "" && (code || r.tools.filled),
		unknown:         r.providerState.Network != "" && code || r.sendsUnknown(),
		leavesAgreement: r.leavesAgreement()})
}

// contentUse is what a request makes a deployment do with its content besides running the model.
// Together with the credential's facts it decides the request's data handling at a deployment.
type contentUse struct {
	// tools are the hosted tools that the content reaches.
	tools []HostedTool
	// keeps reports whether the provider keeps the content after the call, and inferenceKeeps
	// whether the model call alone makes it do so.
	keeps, inferenceKeeps bool
	// unknown reports whether the content can reach a place that no record describes.
	unknown bool
	// leavesAgreement reports whether the request has a part that the deployment's business associate agreement leaves
	// out, besides the tools.
	leavesAgreement bool
}

func (r *ResolvedRequest) contentUse() contentUse {
	return contentUse{tools: r.tools.reached, keeps: r.keeps(), inferenceKeeps: r.providerState.Keeps,
		unknown: r.providerState.Network != "" && r.tools.codeRuns || r.sendsUnknown(), leavesAgreement: r.leavesAgreement()}
}

// key returns the use as one string, which is empty for most requests.
func (u contentUse) key() string {
	if len(u.tools) == 0 && !u.keeps && !u.inferenceKeeps && !u.unknown && !u.leavesAgreement {
		return ""
	}
	return fmt.Sprint(u)
}

// keeps reports whether the provider keeps the request's content after the call: it stores the
// reply, adds the turn to a conversation, or runs a container that the request's content reaches,
// which keeps the files that its tool mounts and its code writes until it expires.
func (r *ResolvedRequest) keeps() bool {
	return r.providerState.Keeps || r.providerState.Container != "" &&
		(slices.Contains(r.tools.reached, HostedToolCodeInterpreter) || slices.Contains(r.tools.reached, HostedToolShell))
}

// HostedToolDataHandling is where a tool's own processing sends request content and what it
// keeps. Each set field can only make the deployment's value worse.
type HostedToolDataHandling struct {
	ProcessingLocation string       `json:"processingLocation,omitzero"`
	StorageLocation    string       `json:"storageLocation,omitzero"`
	RetentionDays      Stated[int]  `json:"retentionDays,omitzero"`
	TrainingUse        Stated[bool] `json:"trainingUse,omitzero"`
	ZeroDataRetention  *bool        `json:"zeroDataRetention,omitzero"`
	EndToEndEncrypted  *bool        `json:"endToEndEncrypted,omitzero"`
	TEE                *bool        `json:"tee,omitzero"`
	TEEVerified        *bool        `json:"teeVerified,omitzero"`
	// SharedWith lists the companies that the tool sends request content to.
	SharedWith []string `json:"sharedWith,omitzero"`
	// Certifications lists the deployment's certifications that cover the tool, empty when none
	// does. Nil keeps them all.
	Certifications []string `json:"certifications,omitzero"`
}

// Stated is a tool's retention or training use, which the catalog can state as unknown. Unset
// leaves the deployment's value; a nil Value is unknown.
type Stated[T any] struct {
	Set   bool
	Value *T
}

// MarshalJSON writes a set fact as the catalog states it: its value, or null when unknown.
func (s Stated[T]) MarshalJSON() ([]byte, error) { return jsonv2.Marshal(s.Value) }

func (s *Stated[T]) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	var value *T
	if err := jsonv2.UnmarshalDecode(decoder, &value); err != nil {
		return err
	}
	s.Set, s.Value = true, value
	return nil
}

// effectiveDataHandling gives the facts of one request: the deployment's data handling, with the
// facts that each account option of its credential sets, joined with that of each hosted tool that
// the request lets the model call, so a fact holds for everything the request can cause. Options
// come first and tools join after, so an option cannot hide what a tool does. Inference itself
// stays where the deployment's own facts say. A name never makes a tool hosted: only a tool's type
// and a shell's environment do (HostedToolOf), so a client's function named web_search changes
// nothing.
//
// A request that keeps content (ResolvedRequest.keeps) asks the provider to store it, which it
// then does for as long as it decides, OpenAI for at least 30 days and a conversation until
// someone deletes it, where the deployment keeps what it stores. No option's retention covers that
// content: OpenAI keeps it under Modified Abuse Monitoring. Zero Data Retention makes OpenAI ignore
// store, but no option states such a rule, so a request that stores reads as stored on every
// account. A container keeps the files that its tool mounts and its code writes until it expires,
// which each use postpones, and Zero Data Retention changes none of that. An agreement still
// covers stored content: a business associate agreement covers what the service keeps as well as
// what it processes, so its grant stays wherever the deployment and the tools are still eligible.
//
// A container that can reach the network (ProviderState.Network) can send content to the domains
// that it allows, third parties that the request or the container names, so the request reads as
// sending content where no fact holds, as a remote MCP tool does. So does a tool that the gateway does
// not know, which no offer describes.
//
// A part of the request that the business associate agreement leaves out (leavesAgreement) ends what rests on the
// agreement, and changes nothing else.
func (d Deployment) effectiveDataHandling(options []string, use contentUse) DataHandling {
	handling := d.DataHandling
	var applied []AccountOption
	for _, option := range d.AccountOptions {
		if slices.Contains(options, option.ID) {
			option.set(&handling, d.Hosting)
			applied = append(applied, option)
		}
	}
	if use.keeps {
		handling.RetentionDays = nil
		if handling.StorageLocation = d.DataHandling.StorageLocation; handling.StorageLocation == "none" {
			handling.StorageLocation = "unknown"
		}
	}
	// The repairs run before the tools join as well as after: what the options leave unknown, such
	// as how long a provider keeps the content that it trains on, must stay unknown when a tool
	// states a value of its own.
	d.repair(&handling)
	for _, tool := range use.tools {
		if offer, ok := d.HostedTools[tool]; ok {
			d.join(&handling, offer.DataHandling)
		}
	}
	if use.unknown {
		d.join(&handling, unknownDestination)
	}
	d.repair(&handling)
	if use.leavesAgreement {
		handling.Certifications = slices.DeleteFunc(slices.Clone(handling.Certifications), func(id string) bool { return id == hipaaEligible })
	}
	grant(&handling, applied)
	return handling
}

// repair makes the facts keep what a deployment's own must (validateDeploymentDataHandling). A
// provider keeps the content that it trains on, and keeps it somewhere: training use ends a
// retention of no days that another option set, and a retention ends a storage of none, for the
// deployment's own place or an unknown one. A tool that keeps or trains on content ends zero data
// retention whether or not its record says so, and one that leaves the TEE ends what rests on it.
func (d Deployment) repair(handling *DataHandling) {
	if isTrue(handling.TrainingUse) && handling.RetentionDays != nil && *handling.RetentionDays == 0 {
		handling.RetentionDays = nil
	}
	if handling.StorageLocation == "none" && (handling.RetentionDays == nil || *handling.RetentionDays != 0) {
		if handling.StorageLocation = d.DataHandling.StorageLocation; handling.StorageLocation == "none" {
			handling.StorageLocation = "unknown"
		}
	}
	handling.ZeroDataRetention = handling.ZeroDataRetention && handling.StorageLocation == "none" &&
		handling.RetentionDays != nil && *handling.RetentionDays == 0 && isFalse(handling.TrainingUse)
	handling.TEEVerified = handling.TEEVerified && handling.TEE
	handling.EndToEndEncrypted = handling.EndToEndEncrypted && handling.TEE
}

// join makes handling hold for what a tool's processing does too.
func (d Deployment) join(handling *DataHandling, effect HostedToolDataHandling) {
	if effect.ProcessingLocation != "" {
		handling.ProcessingLocation = d.Locations.Join(handling.ProcessingLocation, effect.ProcessingLocation)
	}
	if effect.StorageLocation != "" {
		handling.StorageLocation = d.Locations.Join(handling.StorageLocation, effect.StorageLocation)
	}
	if effect.RetentionDays.Set {
		switch {
		case handling.RetentionDays == nil:
		case effect.RetentionDays.Value == nil:
			handling.RetentionDays = nil
		case *effect.RetentionDays.Value > *handling.RetentionDays:
			days := *effect.RetentionDays.Value
			handling.RetentionDays = &days
		}
	}
	// Training use only worsens: false, then unknown, then true. A tool that states false changes
	// nothing, so an unknown that an earlier tool or the deployment left stays unknown.
	if effect.TrainingUse.Set && !isTrue(handling.TrainingUse) && !isFalse(effect.TrainingUse.Value) {
		handling.TrainingUse = effect.TrainingUse.Value
	}
	handling.ZeroDataRetention = handling.ZeroDataRetention && !isFalse(effect.ZeroDataRetention)
	handling.EndToEndEncrypted = handling.EndToEndEncrypted && !isFalse(effect.EndToEndEncrypted)
	handling.TEE = handling.TEE && !isFalse(effect.TEE)
	handling.TEEVerified = handling.TEEVerified && !isFalse(effect.TEEVerified)
	if len(effect.SharedWith) > 0 {
		handling.SharedWith = slices.Compact(slices.Sorted(slices.Values(slices.Concat(handling.SharedWith, effect.SharedWith))))
	}
	if effect.Certifications != nil {
		handling.Certifications = slices.DeleteFunc(slices.Clone(handling.Certifications), func(id string) bool {
			return !slices.Contains(effect.Certifications, id)
		})
	}
}

// unknownDestination is what sending content to a third party that the request names does, as the
// catalog states it for a remote MCP server: nothing is known of it, and no certification covers it.
var unknownDestination = HostedToolDataHandling{
	ProcessingLocation: "unknown", StorageLocation: "unknown",
	RetentionDays: Stated[int]{Set: true}, TrainingUse: Stated[bool]{Set: true},
	ZeroDataRetention: new(false), EndToEndEncrypted: new(false), TEE: new(false), TEEVerified: new(false),
	SharedWith: []string{HostingUnknown}, Certifications: []string{},
}

func isTrue(value *bool) bool { return value != nil && *value }

func isFalse(value *bool) bool { return value != nil && !*value }
