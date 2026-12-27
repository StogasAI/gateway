package stogas

import (
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// awsRegions are the commercial Regions that every AWS account has, and some that an account turns on.
var awsRegions = []string{
	"us-east-1", "us-east-2", "us-west-1", "us-west-2", "ca-central-1", "sa-east-1",
	"eu-central-1", "eu-north-1", "eu-west-1", "eu-west-2", "eu-west-3",
	"ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-south-1", "ap-southeast-1", "ap-southeast-2",
	"af-south-1", "ap-east-1", "ap-south-2", "ap-southeast-3", "ap-southeast-4", "ca-west-1", "eu-central-2", "eu-south-1", "eu-south-2", "il-central-1", "me-central-1",
}

// TestBedrockReachesEachDeploymentOnlyFromItsRegions takes a credential in every Region to every
// Bedrock deployment of the catalog that customers' credentials reach. A Region serves a deployment
// only inside the place where the deployment says that it processes requests, and one that lists its
// Regions is served from each of them and from no other. Its calls go to the endpoint of its route in
// the credential's Region and are signed for both, and a credential in any other Region is refused
// before a call, whatever chose the pair.
func TestBedrockReachesEachDeploymentOnlyFromItsRegions(t *testing.T) {
	catalogtest.UseFallback(t)
	var records map[string]struct {
		Hosting string
		Routes  map[string]json.RawMessage
	}
	if err := json.Unmarshal(activeCatalogRecords(t, "deployments"), &records); err != nil {
		t.Fatal(err)
	}
	endpoints := map[string]struct{ host, service string }{
		"aws-bedrock-runtime-messages":         {"bedrock-runtime.%.amazonaws.com", "bedrock"},
		"aws-bedrock-runtime-chat-completions": {"bedrock-runtime.%.amazonaws.com", "bedrock"},
		"aws-bedrock-runtime-responses":        {"bedrock-runtime.%.amazonaws.com", "bedrock"},
		"aws-bedrock-runtime-openai-responses": {"bedrock-runtime.%.amazonaws.com", "bedrock"},
		"aws-bedrock-mantle-messages":          {"bedrock-mantle.%.api.aws", "bedrock-mantle"},
		"aws-bedrock-mantle-chat-completions":  {"bedrock-mantle.%.api.aws", "bedrock-mantle"},
		"aws-bedrock-mantle-responses":         {"bedrock-mantle.%.api.aws", "bedrock-mantle"},
		"aws-bedrock-mantle-openai-responses":  {"bedrock-mantle.%.api.aws", "bedrock-mantle"},
	}
	secrets := map[string]string{}
	for _, region := range awsRegions {
		secrets[region] = awsIAMSecret(t, region, "")
	}
	body := []byte(`{"input":"hi"}`)
	routes := map[string]int{}
	for _, id := range slices.Sorted(maps.Keys(records)) {
		if !strings.HasPrefix(id, "aws-") || records[id].Hosting != hostingAmazon {
			continue
		}
		deployment, ok := testDeploymentForRoute(catalog.ProviderAWS, id, catalog.RouteChat)
		if !ok {
			t.Errorf("%s serves no request", id)
			continue
		}
		endpoint, ok := endpoints[deployment.RouteID]
		if !ok {
			t.Errorf("%s runs on %s", id, deployment.RouteID)
			continue
		}
		routes[deployment.RouteID]++
		var served []string
		for _, region := range awsRegions {
			target := &billing.CloudTarget{Hosting: []string{hostingAmazon}, Region: region}
			err := validateCloudCredential(catalog.ProviderAWS, secrets[region], target, deployment)
			if serves := cloudTargetServes(catalog.ProviderAWS, target, deployment); serves != (err == nil) || !serves && !errors.Is(err, billing.ErrByokTarget) {
				t.Errorf("%s from %s: serves %t, but the decrypted credential gives %v", id, region, serves, err)
			}
			if err != nil {
				continue
			}
			served = append(served, region)
			if place := "aws-" + region; !deployment.Locations.Place(place) || !deployment.Locations.Within(place, deployment.DataHandling.ProcessingLocation) {
				t.Errorf("%s processes in %s and is served from %s", id, deployment.DataHandling.ProcessingLocation, region)
			}
			request, err := newCloudRequest(catalog.ProviderAWS, testOrganizationID, secrets[region], deployment, false, cloudSignIns{})
			if err != nil {
				t.Errorf("%s from %s: %v", id, region, err)
				continue
			}
			if parsed, err := url.Parse(request.url); err != nil || parsed.Scheme != "https" || parsed.Host != strings.Replace(endpoint.host, "%", region, 1) {
				t.Errorf("%s from %s calls %s", id, region, request.url)
			}
			signed, failure := signCall(request.signIn, body)
			if failure != nil || signed["Authorization"] != sigV4Authorization(t, request.url, signed["X-Amz-Date"], endpoint.service, region, body) {
				t.Errorf("%s from %s is signed as %s (%v)", id, region, signed["Authorization"], failure)
			}
		}
		switch regions := deployment.Upstream.Regions; {
		case len(served) == 0:
			t.Errorf("%s is served from no Region", id)
		case regions != nil && !slices.Equal(slices.Sorted(slices.Values(regions)), slices.Sorted(slices.Values(served))):
			t.Errorf("%s runs in %v and is served from %v", id, regions, served)
		case deployment.Upstream.InferenceGeo == "global" && len(served) != len(awsRegions):
			t.Errorf("%s runs everywhere and is served only from %v", id, served)
		}
	}
	if len(routes) != len(endpoints) {
		t.Errorf("deployments by route: %v", routes)
	}
}

// TestCredentialsRouteToTheRegionsThatTheyName plans a request for a model with customers'
// credentials in several Regions, in the order that a new organization starts with. The global profile
// costs less than a deployment in one Region, which follows it as a fallback with a quota of its own.
// A policy or a deployment ID that asks for a place gets only the credentials whose Region runs the
// model there, on either of Bedrock's endpoints, and fails without one instead of leaving the place.
func TestCredentialsRouteToTheRegionsThatTheyName(t *testing.T) {
	catalogtest.UseFallback(t)
	const order = `"rules":{"default_order":{"mode":"default","routing":{"sort":[` +
		`{"by":"model.releaseDate","direction":"desc"},{"by":"blendedPrice(3, 1)"},{"by":"deployment.id"}]}}}`
	within := func(place string) string { return "'" + place + "' in deployment.dataHandling.processingWithin" }
	for _, test := range []struct {
		name, model, filter string
		regions             []string
		// want lists each pair as its deployment and the Region of its credential, in order, or
		// code is the error of a request that no pair serves.
		want []string
		code string
	}{
		{name: "London", model: "claude-opus-5-5", regions: []string{"eu-west-2"},
			want: []string{"aws-claude-opus-5-5 eu-west-2", "aws-claude-opus-5-5-eu-west-2 eu-west-2"}},
		{name: "N. Virginia, on both endpoints", model: "claude-opus-5-5", regions: []string{"us-east-1"},
			want: []string{"aws-claude-opus-5-5 us-east-1", "aws-claude-opus-5-5-us us-east-1", "aws-claude-opus-5-5-us-east-1 us-east-1"}},
		{name: "several Regions", model: "claude-opus-5-5", regions: []string{"eu-west-1", "eu-west-2", "ap-northeast-2"},
			want: []string{
				"aws-claude-opus-5-5 eu-west-1", "aws-claude-opus-5-5 eu-west-2", "aws-claude-opus-5-5 ap-northeast-2",
				"aws-claude-opus-5-5-ap-northeast-2 ap-northeast-2", "aws-claude-opus-5-5-eu eu-west-1", "aws-claude-opus-5-5-eu-west-2 eu-west-2",
			}},
		{name: "only the UK", model: "claude-opus-5-5", filter: within("GB"), regions: []string{"eu-west-1", "eu-west-2"},
			want: []string{"aws-claude-opus-5-5-eu-west-2 eu-west-2"}},
		{name: "only the UK, without a credential there", model: "claude-opus-5-5", filter: within("GB"), regions: []string{"eu-west-1"}, code: "model_unavailable"},
		{name: "only the EU, which London is not in", model: "claude-opus-5-5", filter: within("eu"), regions: []string{"eu-west-2", "eu-west-1", "eu-central-1"},
			want: []string{"aws-claude-opus-5-5-eu eu-west-1", "aws-claude-opus-5-5-eu eu-central-1"}},
		{name: "only South Korea", model: "claude-opus-5-5", filter: within("KR"), regions: []string{"ap-northeast-1", "ap-northeast-2"},
			want: []string{"aws-claude-opus-5-5-ap-northeast-2 ap-northeast-2"}},
		{name: "only Singapore", model: "claude-sonnet-5", filter: within("SG"), regions: []string{"ap-northeast-1", "ap-southeast-1"},
			want: []string{"aws-claude-sonnet-5-ap-southeast-1 ap-southeast-1"}},
		{name: "only Ireland, which only bedrock-mantle runs alone", model: "claude-opus-5", filter: within("IE"), regions: []string{"eu-west-1", "eu-central-1"},
			want: []string{"aws-claude-opus-5-eu-west-1 eu-west-1"}},
		{name: "only one Region of the US", model: "claude-opus-5", filter: "deployment.dataHandling.processingLocation == 'aws-us-east-1'", regions: []string{"us-west-2", "us-east-1"},
			want: []string{"aws-claude-opus-5-us-east-1 us-east-1"}},
		{name: "a deployment by its ID", model: "deployment:aws-claude-opus-5-5-eu-west-2", regions: []string{"eu-west-1", "eu-west-2"},
			want: []string{"aws-claude-opus-5-5-eu-west-2 eu-west-2"}},
		{name: "a deployment by its ID, without a credential there", model: "deployment:aws-claude-opus-5-5-eu-west-2", regions: []string{"eu-west-1"}, code: "byok_target_unavailable"},
		{name: "only bedrock-mantle", model: "route:aws-bedrock-mantle-messages claude-opus-5", regions: []string{"eu-west-2", "eu-north-1", "us-east-1"},
			want: []string{"aws-claude-opus-5-eu-north-1 eu-north-1", "aws-claude-opus-5-us-east-1 us-east-1"}},
		{name: "never bedrock-mantle", model: "claude-opus-5", filter: "route.id != 'aws-bedrock-mantle-messages'", regions: []string{"eu-west-1"},
			want: []string{"aws-claude-opus-5 eu-west-1", "aws-claude-opus-5-eu eu-west-1"}},
		{name: "a model that only bedrock-mantle runs", model: "gemma-4-31b", regions: []string{"eu-west-1", "us-east-2", "eu-central-1"},
			want: []string{"aws-gemma-4-31b-us us-east-2", "aws-gemma-4-31b-eu-central-1 eu-central-1"}},
		{name: "a model that no Region of the credentials runs", model: "gemma-4-31b", regions: []string{"eu-west-1"}, code: "byok_target_unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var selections []billing.CredentialSelection
			var available []int
			for i, region := range test.regions {
				available = append(available, i)
				selections = append(selections, billing.CredentialSelection{Mode: "stored", Credential: &billing.CachedCredential{
					Target: &billing.CloudTarget{Hosting: []string{hostingAmazon}, Region: region},
				}})
			}
			filter, _ := json.Marshal(cmp.Or(test.filter, "true"))
			simulation := catalog.SimulateRouting(catalog.RequestInput{
				AvailableCredentials: map[string][]int{"aws": available},
				CredentialTarget:     CredentialTarget(&billing.KeyConfigSnapshot{Credentials: map[string][]billing.CredentialSelection{"aws": selections}}),
				Policy:               organizationPolicy(t, `{"routing":{"filter":`+string(filter)+`},`+order+`}`),
				Body:                 []byte(`{"model":"` + test.model + `"}`),
			}, catalog.RouteChat)
			var got []string
			for _, pair := range simulation.Pairs {
				got = append(got, pair.Deployment.ID+" "+test.regions[pair.Credential])
			}
			if !slices.Equal(got, test.want) || catalog.PublicError(simulation.Err).Code != test.code {
				t.Fatalf("pairs %q, error %v, want %q and the code %q", got, simulation.Err, test.want, test.code)
			}
		})
	}
}

// TestBedrockRepliesNameTheModelThatRan checks the model that a reply reports. Bedrock's APIs write one
// model in several ways: with the geography of its inference profile or without it, and Claude also
// without its publisher. A reply that names another model, version or geography is a mismatch.
func TestBedrockRepliesNameTheModelThatRan(t *testing.T) {
	catalogtest.UseFallback(t)
	for deployment, reported := range map[string]struct{ takes, refuses []string }{
		"aws-claude-haiku-4-5-us": {
			// The first is what the Messages API of bedrock-runtime answered (capture aws/automatic-prompt-caching).
			[]string{"anthropic.claude-haiku-4-5-20251001-v1:0", "us.anthropic.claude-haiku-4-5-20251001-v1:0"},
			[]string{"global.anthropic.claude-haiku-4-5-20251001-v1:0", "anthropic.claude-haiku-4-5-20250901-v1:0", "claude-haiku-5-5"},
		},
		"aws-claude-opus-5-5": {
			[]string{"claude-opus-5-5", "anthropic.claude-opus-5-5", "global.anthropic.claude-opus-5-5", "claude-opus-5-5-20261103"},
			[]string{"claude-opus-5", "anthropic.claude-opus-5", "claude-opus-5-5-fast", "claude-sonnet-5-5", "us.anthropic.claude-opus-5-5", "anthropic.global.claude-opus-5-5"},
		},
		"aws-claude-opus-5-5-eu-west-2": {
			[]string{"claude-opus-5-5", "anthropic.claude-opus-5-5"},
			[]string{"claude-opus-5", "eu.anthropic.claude-opus-5-5", "global.anthropic.claude-opus-5-5"},
		},
		"aws-claude-opus-5-5-us-east-1": {
			// The first is what the Messages API of bedrock-mantle answers.
			[]string{"claude-opus-5-5", "anthropic.claude-opus-5-5"},
			[]string{"claude-opus-5", "us.anthropic.claude-opus-5-5"},
		},
		"aws-claude-opus-5-5-anthropic-hosted": {
			[]string{"claude-opus-5-5"},
			[]string{"claude-opus-5", "anthropic.claude-opus-5-5"},
		},
		"aws-kimi-k3": {
			[]string{"global.moonshotai.kimi-k3", "moonshotai.kimi-k3"},
			[]string{"kimi-k3", "us.moonshotai.kimi-k3", "moonshotai.kimi-k3.1-pro"},
		},
		"aws-gpt-oss-safeguard-20b-us": {
			[]string{"openai.gpt-oss-safeguard-20b"},
			[]string{"openai.gpt-oss-safeguard-120b", "gpt-oss-safeguard-20b"},
		},
		"aws-gemma-4-31b-us": {
			[]string{"google.gemma-4-31b"},
			[]string{"google.gemma-4-26b-a4b", "gemma-4-31b"},
		},
		"aws-grok-4.7": {
			[]string{"global.xai.grok-4.7", "xai.grok-4.7"},
			[]string{"xai.grok-4.6", "us.xai.grok-4.7", "grok-4.7"},
		},
	} {
		state, err := resolveAWSState(t, "/v1/chat/completions", `{"model":"deployment:`+deployment+`","messages":[{"role":"user","content":"hi"}]}`)
		if err != nil {
			t.Errorf("%s: %v", deployment, err)
			continue
		}
		for _, name := range reported.takes {
			if err := validateActualResponseModel(state, name); err != nil {
				t.Errorf("%s refused a reply of %s: %v", deployment, name, err)
			}
		}
		for _, name := range reported.refuses {
			if err := validateActualResponseModel(state, name); err != ErrProviderExecutionMismatch {
				t.Errorf("%s took a reply of %s: %v", deployment, name, err)
			}
		}
	}
}
