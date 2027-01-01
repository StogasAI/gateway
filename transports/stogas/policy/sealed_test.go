package policy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
)

// sealTest encrypts a value for its place in a policy, as stogas encrypt does.
func sealTest(t *testing.T, root []byte, organizationID, purpose, plaintext string) string {
	t.Helper()
	sum := sha512.Sum512(append([]byte("stogas.customer-key.v1\x00"), root...))
	keyID := hex.EncodeToString(sum[:])
	salt, nonce := make([]byte, 32), make([]byte, 12)
	rand.Read(salt)
	rand.Read(nonce)
	context := strings.Join([]string{"stogas.customer-content.v1", organizationID, purpose, keyID}, "\x00")
	derived, err := hkdf.Key(sha512.New, root, salt, context, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(derived)
	aead, _ := cipher.NewGCM(block)
	encode := base64.RawURLEncoding.EncodeToString
	return fmt.Sprintf(`{"encrypted":{"version":1,"keyId":%q,"salt":%q,"nonce":%q,"blob":%q}}`,
		keyID, encode(salt), encode(nonce), encode(aead.Seal(nil, nonce, []byte(plaintext), []byte(context))))
}

func sealTestKeys(t *testing.T, roots map[string][]byte) customerkey.Keys {
	t.Helper()
	encoded := map[string]string{}
	for label, root := range roots {
		encoded[label] = base64.RawURLEncoding.EncodeToString(root)
	}
	keys, err := customerkey.ParseKeys(encoded)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Clear)
	return keys
}

// Any value inside the sections export and redaction can be sealed on its own, under
// different roots, and opens back in its place. Purposes leave out array indexes,
// so reordering a list keeps its values readable.
func TestSealedValuesOpenInTheirPlace(t *testing.T) {
	first, second := make([]byte, 32), make([]byte, 32)
	rand.Read(first)
	rand.Read(second)
	const org = "org"
	url := sealTest(t, first, org, "policy/export/destinations/url", ` "https://logs.example.com/a?token=secret"   `)
	destination := sealTest(t, second, org, "policy/export/destinations",
		`{"url":"https://audit.example.com/b","headers":{"Authorization":"Bearer secret"}}`)
	group := sealTest(t, first, org, "policy/redaction/literals", `{"values":["Project Falcon"],"ignoreCase":true}`)
	for _, order := range [][2]string{{`{"url":` + url + `,"content":false}`, destination}, {destination, `{"url":` + url + `,"content":false}`}} {
		raw := `{"export":{"destinations":[` + order[0] + `,` + order[1] + `]},"redaction":{"literals":[` + group + `]}}`
		document, err := ParseSourceDocument([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if ids := document.EncryptionKeyIDs(); len(ids) != 2 || document.EncryptedUnits() != permissionExport|permissionRedaction {
			t.Fatalf("roots %v and units %v", ids, document.EncryptedUnits())
		}
		if _, err := document.Open(org, sealTestKeys(t, map[string][]byte{"first": first})); !errors.Is(err, customerkey.ErrKey) {
			t.Fatalf("opened without the second root: %v", err)
		}
		source, err := document.Open(org, sealTestKeys(t, map[string][]byte{"first": first, "second": second}))
		if err != nil {
			t.Fatal(err)
		}
		var urls []string
		for _, sent := range source.Config.Processing.Export.Destinations {
			urls = append(urls, sent.URL)
		}
		slices.Sort(urls)
		if !slices.Equal(urls, []string{"https://audit.example.com/b", "https://logs.example.com/a?token=secret"}) {
			t.Fatalf("destinations %v", urls)
		}
		literals, _ := json.Marshal(source.Config.Processing.Redaction)
		if !strings.Contains(strings.ToLower(string(literals)), "project falcon") {
			t.Fatalf("redaction %s", literals)
		}
	}
}

// The redaction of a destination can be sealed as a whole or in each of its values, and opens only as the
// redaction of a destination.
func TestTheSealedRedactionOfADestination(t *testing.T) {
	root := make([]byte, 32)
	rand.Read(root)
	keys := sealTestKeys(t, map[string][]byte{"root": root})
	const purpose = "policy/export/destinations/redaction"
	want, err := ruleSource(t, `{"export":{"destinations":[{"url":"https://logs.example.com","redaction":{"presets":["email_address"],"literals":[{"values":["Project Falcon"]}]}}]}}`).Config.Processing.Export.Destinations[0].Redaction.ForRecords()
	if err != nil {
		t.Fatal(err)
	}
	policy := func(redaction string) string {
		return `{"export":{"destinations":[{"url":"https://logs.example.com","redaction":` + redaction + `}]}}`
	}
	for name, redaction := range map[string]string{
		"whole":    sealTest(t, root, "org", purpose, `{"presets":["email_address"],"literals":[{"values":["Project Falcon"]}]}`),
		"literals": `{"presets":["email_address"],"literals":` + sealTest(t, root, "org", purpose+"/literals", `[{"values":["Project Falcon"]}]`) + `}`,
		"one text": `{"presets":["email_address"],"literals":[{"values":[` + sealTest(t, root, "org", purpose+"/literals/values", `"Project Falcon"`) + `]}]}`,
		"a preset": `{"presets":[` + sealTest(t, root, "org", purpose+"/presets", `"email_address"`) + `],"literals":[{"values":["Project Falcon"]}]}`,
	} {
		document, err := ParseSourceDocument([]byte(policy(redaction)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if document.EncryptedUnits() != permissionExport {
			t.Fatalf("%s: units %v", name, document.EncryptedUnits())
		}
		source, err := document.Open("org", keys)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := source.Config.Processing.Export.Destinations[0].Redaction.Digest(); got != want.Digest() {
			t.Errorf("%s opened as another redaction", name)
		}
	}
	for name, redaction := range map[string]string{
		"a policy's own redaction": sealTest(t, root, "org", "policy/redaction", `{"presets":["email_address"]}`),
		"a whole destination":      sealTest(t, root, "org", "policy/export/destinations", `{"presets":["email_address"]}`),
	} {
		document, err := ParseSourceDocument([]byte(policy(redaction)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := document.Open("org", keys); !errors.Is(err, customerkey.ErrEnvelope) {
			t.Errorf("%s opened as the redaction of a destination: %v", name, err)
		}
	}
	// What encryption hides is checked when a gateway opens it.
	for name, plaintext := range map[string]string{
		"empty":     `{}`,
		"an action": `{"presets":["email_address"],"action":"replace"}`,
	} {
		document, err := ParseSourceDocument([]byte(policy(sealTest(t, root, "org", purpose, plaintext))))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := document.Open("org", keys); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s was accepted: %v", name, err)
		}
	}
}

// A sealed value opens only in the setting and organization it was sealed for.
func TestSealedValuesStayInTheirSetting(t *testing.T) {
	root := make([]byte, 32)
	rand.Read(root)
	keys := sealTestKeys(t, map[string][]byte{"root": root})
	url := sealTest(t, root, "org", "policy/export/destinations/url", `"https://logs.example.com"`)
	whole := sealTest(t, root, "org", "policy/export", `{"destinations":[{"url":"https://logs.example.com"}]}`)
	for name, raw := range map[string]string{
		"a url as a whole destination": `{"export":{"destinations":[` + url + `]}}`,
		"a section as one destination": `{"export":{"destinations":[` + whole + `]}}`,
		"an export url in redaction":   `{"redaction":{"literals":[` + url + `]}}`,
	} {
		document, err := ParseSourceDocument([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := document.Open("org", keys); !errors.Is(err, customerkey.ErrEnvelope) {
			t.Fatalf("%s opened: %v", name, err)
		}
	}
	document, err := ParseSourceDocument([]byte(`{"export":{"destinations":[{"url":` + url + `}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := document.Open("other-org", keys); !errors.Is(err, customerkey.ErrEnvelope) {
		t.Fatalf("opened for another organization: %v", err)
	}
}

// Headers carry the receiver's credentials, so they are sealed only together
// with the URL that receives them.
func TestSealedHeadersNeedTheirURL(t *testing.T) {
	root := make([]byte, 32)
	rand.Read(root)
	for _, receivers := range []string{"export/destinations", "screening/services"} {
		section, list, _ := strings.Cut(receivers, "/")
		headers := sealTest(t, root, "org", "policy/"+receivers+"/headers", `{"Authorization":"Bearer secret"}`)
		value := sealTest(t, root, "org", "policy/"+receivers+"/headers/Authorization", `"Bearer secret"`)
		source := func(headers string) string {
			return `{"` + section + `":{"` + list + `":[{"url":"https://logs.example.com","headers":` + headers + `}]}}`
		}
		place := section + "." + list + ".0.headers"
		for want, raw := range map[string]string{
			place:                    source(headers),
			place + ".Authorization": source(`{"Authorization":` + value + `}`),
			"rules.eu." + place:      `{"rules":{"eu":` + source(headers) + `}}`,
		} {
			if _, err := ParseSourceDocument([]byte(raw)); err == nil || err.Error() != want+": Encrypt the whole entry, so that the headers stay with their url" {
				t.Fatalf("headers apart from their url: %v", err)
			}
		}
	}
	// A header can have the name of the mark that stogas policy edit encrypts.
	if _, err := CompileSource([]byte(`{"export":{"destinations":[{"url":"https://logs.example.com","headers":{"encrypt":"1"}}]}}`)); err != nil {
		t.Fatalf("the header encrypt: %v", err)
	}
}

// A service's URL, its signing secret and the whole service can be sealed, and a policy that
// seals any of them needs its key as a whole.
func TestSealedScreeningServicesOpen(t *testing.T) {
	root := make([]byte, 32)
	rand.Read(root)
	const org, secret = "org", "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	url := sealTest(t, root, org, "policy/screening/services/url", `"https://check.example/a?token=secret"`)
	signing := sealTest(t, root, org, "policy/screening/services/signingSecret", `"`+secret+`"`)
	service := sealTest(t, root, org, "policy/screening/services", `{"url":"https://check.example/b","headers":{"Authorization":"Bearer secret"},"onFailure":"allow"}`)
	whole := sealTest(t, root, org, "policy/screening", `{"services":[{"url":"https://check.example/c"}]}`)
	for raw, want := range map[string]string{
		`{"services":[{"url":` + url + `,"signingSecret":` + signing + `},` + service + `]}`: `[{"url":"https://check.example/a?token=secret","signingSecret":"` + secret + `"},{"url":"https://check.example/b","headers":{"Authorization":"Bearer secret"},"onFailure":"allow"}]`,
		whole: `[{"url":"https://check.example/c"}]`,
	} {
		document, err := ParseSourceDocument([]byte(`{"screening":` + raw + `}`))
		if err != nil {
			t.Fatal(err)
		}
		if document.EncryptedUnits() != permissionScreening {
			t.Fatalf("encrypted units %b", document.EncryptedUnits())
		}
		if _, err := document.Open(org, nil); !errors.Is(err, customerkey.ErrKey) {
			t.Fatalf("opened without its key: %v", err)
		}
		source, err := document.Open(org, sealTestKeys(t, map[string][]byte{"root": root}))
		if err != nil {
			t.Fatal(err)
		}
		if services, _ := json.Marshal(source.Config.Processing.Screening.Services); string(services) != want {
			t.Fatalf("services %s, want %s", services, want)
		}
	}
}

// The text of the instructions and the whole section can be sealed, also in a rule.
func TestSealedInstructionsOpen(t *testing.T) {
	root := make([]byte, 32)
	rand.Read(root)
	const org, text = "org", "The code name of the launch is Falcon."
	section := func(instructions string) string { return `"instructions":` + instructions + `` }
	inText := section(`{"text":` + sealTest(t, root, org, "policy/instructions/text", `"`+text+`"`) + `}`)
	whole := section(sealTest(t, root, org, "policy/instructions", `{"text":"`+text+`"}`))
	for _, raw := range []string{inText, whole} {
		if _, err := ParseSourceDocument([]byte(`{"rules":{"told":{` + raw + `}}}`)); err != nil {
			t.Fatal(err)
		}
		document, err := ParseSourceDocument([]byte(`{` + raw + `}`))
		if err != nil {
			t.Fatal(err)
		}
		if document.EncryptedUnits() != permissionInstructions {
			t.Fatalf("encrypted units %b", document.EncryptedUnits())
		}
		if _, err := document.Open(org, nil); !errors.Is(err, customerkey.ErrKey) {
			t.Fatalf("opened without its key: %v", err)
		}
		source, err := document.Open(org, sealTestKeys(t, map[string][]byte{"root": root}))
		if err != nil {
			t.Fatal(err)
		}
		combined, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: source}})
		if err != nil {
			t.Fatal(err)
		}
		active, err := combined.Activate(ruleValues{})
		if err != nil {
			t.Fatal(err)
		}
		if got := active.Instructions(); got != text {
			t.Fatalf("instructions %q", got)
		}
	}
}

// A mistake in a readable value keeps its place and its advice beside an encrypted one, and a pattern shows it when the
// policy is saved. Where an encrypted value of the same object can take part in it, the error names the section alone.
func TestMistakesBesideEncryptedValues(t *testing.T) {
	root := make([]byte, 32)
	rand.Read(root)
	keys := sealTestKeys(t, map[string][]byte{"root": root})
	seal := func(place, plaintext string) string { return sealTest(t, root, "org", "policy/"+place, plaintext) }
	const (
		hidden = "An encrypted value does not hold what its setting takes"
		syntax = "This regular expression does not work in RE2: missing closing )"
	)
	literals := seal("redaction/literals", `[{"values":["Project Falcon"]}]`)
	service := seal("screening/services", `{"url":"https://check.example"}`)
	destination := `{"url":` + seal("export/destinations/url", `"https://logs.example.com"`) + `}`
	for name, test := range map[string]struct{ policy, saved, opened string }{
		"a pattern": {
			policy: `{"redaction":{"literals":` + literals + `,"customPattern":"("}}`,
			saved:  "redaction.customPattern: " + syntax,
		},
		"a pattern that matches its placeholder": {
			policy: `{"redaction":{"literals":` + literals + `,"customPattern":"PROJECT_\\w+","placeholder":"PROJECT_CODE"}}`,
			saved:  "redaction.customPattern: This also matches placeholders such as <PROJECT_CODE>. Make it more specific",
		},
		"the pattern of an exception": {
			policy: `{"redaction":{"literals":` + literals + `,"exceptions":{"customPattern":".*"}}}`,
			saved:  "redaction.exceptions.customPattern: This also matches empty text. Make it match at least one character",
		},
		"the pattern of a destination": {
			policy: `{"export":{"destinations":[` + destination + `,{"url":"https://b.example","redaction":{"customPattern":"("}}]}}`,
			saved:  "export.destinations.1.redaction.customPattern: " + syntax,
		},
		"a pattern of a rule": {
			policy: `{"rules":{"night":{"redaction":{"literals":` + literals + `,"customPattern":"("}}}}`,
			saved:  "rules.night.redaction.customPattern: " + syntax,
		},
		"a setting of another service": {
			policy: `{"screening":{"services":[` + service + `,{"url":"https://b.example","onFailure":"alow"}]}}`,
			opened: `screening.services.1.onFailure: Use "refuse" | "allow"`,
		},
		"an unknown setting of another destination": {
			policy: `{"export":{"destinations":[` + destination + `,{"url":"https://b.example","contnet":false}]}}`,
			opened: `export.destinations.1.contnet: Unknown setting "contnet". Did you mean "content"?`,
		},
		"a part": {
			policy: `{"redaction":{"literals":` + literals + `,"parts":["request","user"]}}`,
			opened: `redaction.parts.1: "request" already includes "user". Remove one of them`,
		},
		"a setting that an encrypted one of its object explains": {
			policy: `{"screening":{"services":[{"url":"https://b.example","checks":` + seal("screening/services/checks", `["request"]`) + `,"streams":"parts"}]}}`,
			opened: "screening: " + hidden,
		},
		"a pattern that matches an encrypted placeholder": {
			policy: `{"redaction":{"customPattern":"PROJECT_\\w+","placeholder":` + seal("redaction/placeholder", `"PROJECT_CODE"`) + `}}`,
			opened: "redaction: " + hidden,
		},
		"an encrypted pattern": {
			policy: `{"redaction":{"presets":["email_address"],"customPattern":` + seal("redaction/customPattern", `"("`) + `}}`,
			opened: "redaction: " + hidden,
		},
		"an encrypted destination": {
			policy: `{"export":{"destinations":[` + seal("export/destinations", `{"url":"https://b.example","contnet":false}`) + `]}}`,
			opened: "export: " + hidden,
		},
		"no mistake": {
			policy: `{"redaction":{"literals":` + literals + `,"customPattern":"EMP-[0-9]{6}","placeholder":"EMPLOYEE_ID","exceptions":{"customPattern":"EMP-0+"}}}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			document, err := ParseSourceDocument([]byte(test.policy))
			if test.saved != "" {
				if !errors.Is(err, ErrInvalidConfig) || err.Error() != test.saved {
					t.Fatalf("saved: %v\nwant %s", err, test.saved)
				}
				return
			}
			if err != nil {
				t.Fatalf("saved: %v", err)
			}
			_, err = document.Open("org", keys)
			if test.opened == "" && err != nil || test.opened != "" && (!errors.Is(err, ErrInvalidConfig) || err.Error() != test.opened) {
				t.Fatalf("opened: %v\nwant %s", err, test.opened)
			}
		})
	}
}

// Sealed values count by their plaintext against the policy's size limit.
func TestSealedValuesCountTheirPlaintext(t *testing.T) {
	root := make([]byte, 32)
	rand.Read(root)
	large := `{"values":["` + strings.Repeat("a", 200) + `"]}` + strings.Repeat(" ", MaxSourceBytes/2)
	group := sealTest(t, root, "org", "policy/redaction/literals", large)
	raw := `{"redaction":{"literals":[` + group + `,` + group + `,` + group + `]}}`
	if _, err := ParseSourceDocument([]byte(raw)); err == nil {
		t.Fatal("accepted sealed values larger than the policy limit")
	}
}
