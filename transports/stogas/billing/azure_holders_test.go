package billing_test

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// The holders of a deployment are the only credentials whose targets can serve it, and those with
// one number serve it alike, so routing can read the first ones of each number in place of all.
func TestAzureHoldersAgreeWithEachCredentialsTarget(t *testing.T) {
	if err := catalogtest.Install(); err != nil {
		t.Fatal(err)
	}
	random := rand.New(rand.NewPCG(5, 8))
	served, sharing := 0, 0
	for _, id := range []string{"azure-gpt-5.6-sol", "azure-gpt-5.6-sol-eu", "azure-gpt-5.6-sol-instant", "azure-claude-opus-5-5-anthropic-hosted", "azure-gpt-oss-120b"} {
		resolved, err := catalog.ResolveRequest(catalog.RequestInput{
			Body: []byte(`{"model":"` + id + `","messages":[{"role":"user","content":"hi"}]}`), Method: "POST", Path: "/v1/chat/completions",
		})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		deployment := resolved.Deployment
		credentials := make([]billing.CredentialSelection, 200)
		for index := range credentials {
			credentials[index] = billing.CredentialSelection{Mode: "stored", ID: fmt.Sprint(index), Credential: &billing.CachedCredential{ID: fmt.Sprint(index)}}
			if random.IntN(10) == 0 {
				credentials[index] = billing.CredentialSelection{Mode: "managed"}
				continue
			}
			// A credential can hold a deployment of each version of the model, in any order.
			versions := deployment.Upstream.ModelVersions
			for range random.IntN(4) {
				binding := billing.AzureBinding{
					DeploymentName: "customer", DeploymentType: deployment.Upstream.DeploymentType, Endpoint: "https://example.openai.azure.com", Hosting: deployment.Hosting,
					ModelFormat: deployment.Upstream.ModelFormat, ModelName: deployment.Upstream.Model, ModelVersion: versions[random.IntN(len(versions))],
					ProcessingLocation: []string{"world", "eu", "SE", "unknown"}[random.IntN(4)], StorageLocation: []string{"US", "SE", "DE", "unknown", "nowhere"}[random.IntN(5)],
				}
				// A credential's Instant project serves every Instant model, and names none.
				if binding.DeploymentType == "instant" {
					binding.ModelFormat, binding.ModelName, binding.ModelVersion, binding.DeploymentName = "", "", "", ""
					binding.Endpoint = "https://example.services.ai.azure.com/api/projects/stogas"
				}
				switch random.IntN(8) {
				case 0:
					binding.ModelVersion = "other"
				case 1:
					binding.Endpoint = "https://example.com"
				}
				credentials[index].Credential.Bindings = append(credentials[index].Credential.Bindings, billing.AzureCredentialBinding{AzureBinding: binding})
			}
		}
		snapshot := billing.SnapshotOf(map[string][]billing.CredentialSelection{"azure": credentials})
		holders, only := stogas.CredentialHolders(snapshot)(schemas.Azure, deployment)
		if again, _ := stogas.CredentialHolders(snapshot)(schemas.Azure, deployment); !only || !slices.Equal(again, holders) {
			t.Fatalf("%s: holders %v, then %v", id, holders, again)
		}
		numbers := make(map[int]int)
		for _, holder := range holders {
			numbers[holder.Index] = holder.Target
		}
		type answer struct {
			storage string
			serves  bool
		}
		answers := make(map[int]answer)
		target := stogas.CredentialTarget(snapshot)
		for index := range credentials {
			storage, serves := target(schemas.Azure, index, deployment)
			number, holds := numbers[index]
			if !holds {
				if serves {
					t.Fatalf("%s: credential %d serves it and is not among its holders", id, index)
				}
				continue
			}
			if serves {
				served++
			}
			if first, found := answers[number]; !found {
				answers[number] = answer{storage, serves}
			} else if sharing++; first != (answer{storage, serves}) {
				t.Fatalf("%s: credential %d of target %d answers %q %v, the first one %+v", id, index, number, storage, serves, first)
			}
		}
	}
	if served == 0 || sharing == 0 {
		t.Fatalf("%d credentials serve a deployment, and %d share a target's number with an earlier one", served, sharing)
	}
	if holders, only := stogas.CredentialHolders(billing.SnapshotOf(nil))(schemas.OpenAI, catalog.Deployment{}); only || holders != nil {
		t.Fatal("a provider without deployments of its accounts has holders")
	}
}
