package billing

import (
	"strings"
	"testing"
)

func TestParseAzureBoundBindingNamesTheTarget(t *testing.T) {
	const binding = `{"id":"019a0000-0000-7000-8000-000000000001","deploymentName":"customer-sol","deploymentType":"global_standard","endpoint":"https://stogas-east.openai.azure.com","hosting":"microsoft","modelFormat":"OpenAI","modelName":"gpt-5.6-sol","modelVersion":"2026-07-09","processingLocation":"world","storageLocation":"US"}`
	bound, err := parseAzureBoundBinding(`{"schema":"stogas.azure-binding.v1","binding":` + binding + `}`)
	if err != nil {
		t.Fatal(err)
	}
	if bound.Binding.ID != "019a0000-0000-7000-8000-000000000001" {
		t.Fatalf("bound binding = %#v", bound)
	}
	var held Authorization
	raw := `{"schema":"stogas.azure-binding.v1","binding":` + binding + `}`
	if !held.bindAzure(&raw) || held.AzureBinding == nil || held.AzureBinding.DeploymentName != "customer-sol" {
		t.Fatalf("held binding = %#v", held)
	}
	if missing := (Authorization{}); missing.bindAzure(nil) || missing.AzureBinding != nil {
		t.Fatal("bound a missing binding")
	}
	// A key that a newer function adds, at either level, does not stop an older release.
	raw = `{"schema":"stogas.azure-binding.v1","extra":1,"binding":` + strings.Replace(binding, `{`, `{"extra":{"a":[1]},`, 1) + `}`
	if added := (Authorization{}); !added.bindAzure(&raw) || added.AzureBinding.ID != "019a0000-0000-7000-8000-000000000001" {
		t.Fatalf("binding with added keys = %#v", added)
	}
	for name, raw := range map[string]string{
		"no target ID":   `{"schema":"stogas.azure-binding.v1","binding":` + strings.Replace(binding, `"id":"019a0000-0000-7000-8000-000000000001",`, "", 1) + `}`,
		"another schema": `{"schema":"stogas.azure-binding.v2","binding":` + binding + `}`,
		"trailing JSON":  `{"schema":"stogas.azure-binding.v1","binding":` + binding + `} {}`,
	} {
		if _, err := parseAzureBoundBinding(raw); err == nil {
			t.Fatalf("%s: accepted %s", name, raw)
		}
	}
}
