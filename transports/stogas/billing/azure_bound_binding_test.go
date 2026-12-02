package billing

import (
	"strings"
	"testing"
)

func TestParseAzureBoundBindingNamesTheTargetAndItsAccount(t *testing.T) {
	const binding = `{"id":"019a0000-0000-7000-8000-000000000001","deploymentName":"customer-sol","deploymentType":"global_standard","endpoint":"https://stogas-east.openai.azure.com","hosting":"microsoft","modelFormat":"OpenAI","modelName":"gpt-5.6-sol","modelVersion":"2026-07-09","processingLocation":"world","storageLocation":"US","tokenScope":"https://ai.azure.com/.default"}`
	const account = "/subscriptions/00000000-0000-4000-8000-000000000003/resourcegroups/stogas/providers/microsoft.cognitiveservices/accounts/stogas-east"
	bound, err := parseAzureBoundBinding(`{"schema":"stogas.azure-binding.v1","accountId":"` + account + `","binding":` + binding + `}`)
	if err != nil {
		t.Fatal(err)
	}
	if bound.AccountID != account || bound.Binding.ID != "019a0000-0000-7000-8000-000000000001" {
		t.Fatalf("bound binding = %#v", bound)
	}
	var held Authorization
	raw := `{"schema":"stogas.azure-binding.v1","accountId":"` + account + `","binding":` + binding + `}`
	if !held.bindAzure(&raw) || held.AzureAccountID != account || held.AzureBinding == nil {
		t.Fatalf("held binding = %#v", held)
	}
	if missing := (Authorization{}); missing.bindAzure(nil) || missing.AzureBinding != nil {
		t.Fatal("bound a missing binding")
	}
	// A key that a newer function adds, at either level, does not stop an older release.
	raw = `{"schema":"stogas.azure-binding.v1","accountId":"` + account + `","verifiedAt":null,"extra":1,"binding":` + strings.Replace(binding, `{`, `{"extra":{"a":[1]},`, 1) + `}`
	if added := (Authorization{}); !added.bindAzure(&raw) || added.AzureBinding.ID != "019a0000-0000-7000-8000-000000000001" {
		t.Fatalf("binding with added keys = %#v", added)
	}
	for name, raw := range map[string]string{
		"no account":     `{"schema":"stogas.azure-binding.v1","verifiedAt":null,"binding":` + binding + `}`,
		"no target ID":   `{"schema":"stogas.azure-binding.v1","accountId":"` + account + `","verifiedAt":null,"binding":` + strings.Replace(binding, `"id":"019a0000-0000-7000-8000-000000000001",`, "", 1) + `}`,
		"another schema": `{"schema":"stogas.azure-binding.v2","accountId":"` + account + `","verifiedAt":null,"binding":` + binding + `}`,
		"trailing JSON":  `{"schema":"stogas.azure-binding.v1","accountId":"` + account + `","verifiedAt":null,"binding":` + binding + `} {}`,
	} {
		if _, err := parseAzureBoundBinding(raw); err == nil {
			t.Fatalf("%s: accepted %s", name, raw)
		}
	}
}
