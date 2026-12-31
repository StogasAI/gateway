package catalog

import "testing"

func TestCatalogDecodeRejectsAmbiguousMembers(t *testing.T) {
	for _, test := range []struct {
		into  any
		input string
	}{
		{&catalogRoot{}, `{"schema":"stogas.catalog.v1","schema":"stogas.catalog.v1"}`},
		{&catalogRoot{}, `{"schema":"stogas.catalog.v1","Schema":"stogas.catalog.v1"}`},
		{&catalogRoot{}, `{"locations":{"world":{"name":"World","parentIds":[],"name":"Earth"}}}`},
		{&catalogRoot{}, `{"locations":{"world":{"name":"World","parentIds":[],"childIds":[]}}}`},
		{&catalogRoot{}, `{"summaries":{"deployments":{}}}`},
		{&catalogRoot{}, `{"summaries":{"models":{"m":{"part":0,"notes":""}}}}`},
		{&catalogRoot{}, `{"summaries":{"models":{"m":{"part":0,"stogasByok":true}}}}`},
		{&catalogRoot{}, `{"parts":[{"notes":""}]}`},
		{&catalogRoot{}, `{"parts":[{"deployments":[{"models":{"m":["a"]},"stogasByok":true}]}]}`},
		{&catalogRoot{}, `{"parts":[{"deployments":[{"models":{"m":["a"],"m":["b"]}}]}]}`},
		{&catalogRoot{}, `{"chains":{"sha512":"","size":1,"through":null}}`},
		{&catalogRoot{}, `{"summaries":{"providers":{"openai":{"aliases":[],"stogasByok":true,"stogasManaged":false,"name":"OpenAI","retirementDate":null,"region":"us"}}}}`},
		{&catalogPart{}, `{"facts":{"pricing":[{"input_tokens":{"per_1m_tokens":"1","per_1m_tokens":"2"}}]}}`},
		{&catalogPart{}, `{"facts":{"notes":[""]}}`},
		{&catalogPart{}, `{"graph":{"deployments":{"a":{"pricing":{"input_tokens":{"per_1m_tokens":"1"}}}}}}`},
		{&catalogPart{}, `{"graph":{"deployments":{"a":{"pricing":0,"pricing":1}}}}`},
		{&catalogPart{}, `{"graph":{"deployments":{"a":{"routes":{"openai-responses":{"chainHash":"sha512:"}}}}}}`},
		{&catalogPart{}, `{"graph":{"routes":{"openai-responses":{"documentFormats":{"mediaTypes":[],"extensions":[],"remoteParser":"https://example.com"}}}}}`},
		{&catalogPart{}, `{"graph":{"models":{"m":{"capabilities":{},"description":"shown nowhere"}}}}`},
		{&catalogPart{}, `{"graph":{"providers":{}}}`},
		{&catalogChains{}, `{"graph":{"a":{"openai-responses":"1","openai-responses":"2"}}}`},
		{&catalogChains{}, `{"graph":{},"models":{}}`},
	} {
		if err := decodeStrict([]byte(test.input), test.into); err == nil {
			t.Fatalf("accepted ambiguous or unknown catalog member: %s", test.input)
		}
	}
}
