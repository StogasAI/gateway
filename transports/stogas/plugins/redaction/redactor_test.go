package redaction

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// redactJSON redacts a JSON value whose strings are general text.
func (r *Redactor) redactJSON(source []byte) ([]byte, bool, error) {
	return r.redactJSONContext(source, jsonContextGeneral)
}

// structuredExamples holds texts that one detector of personal data matches once.
var structuredExamples = []struct {
	name        string
	text        string
	placeholder string
}{
	{name: "email", text: "Contact Jane.Doe+legal@acme-corp.co.uk now", placeholder: "<EMAIL_ADDRESS>"},
	{name: "email before punctuation", text: "Contact alice@corp.io.", placeholder: "<EMAIL_ADDRESS>"},
	{name: "North American phone", text: "Call (415) 555-2671 today", placeholder: "<PHONE_NUMBER>"},
	{name: "dotted North American phone", text: "Call 415.555.2671 today", placeholder: "<PHONE_NUMBER>"},
	{name: "country-prefixed North American phone", text: "Call +1 415-555-2671 today", placeholder: "<PHONE_NUMBER>"},
	{name: "international phone", text: "Call +44 20 7946 0958 today", placeholder: "<PHONE_NUMBER>"},
	{name: "payment card", text: "Card 4532 0151 1283 0366", placeholder: "<PAYMENT_CARD>"},
	{name: "contextual payment number", text: "Credit card number 123456789012347", placeholder: "<PAYMENT_CARD>"},
	{name: "IBAN", text: "Send to GB82 WEST 1234 5698 7654 32", placeholder: "<IBAN>"},
	{name: "Belarus IBAN", text: "Send to BY13 NBRB 3600 9000 0000 2Z00 AB00", placeholder: "<IBAN>"},
	{name: "Burundi registered IBAN grouping", text: "Send to BI42 10000 10001 00003320451 81", placeholder: "<IBAN>"},
	{name: "US SSN", text: "SSN 856-45-6789", placeholder: "<US_SSN>"},
	{name: "US ITIN", text: "ITIN 900-70-0001", placeholder: "<US_ITIN>"},
	{name: "US ITIN 50 range", text: "ITIN 911-53-1234", placeholder: "<US_ITIN>"},
	{name: "US routing number", text: "ABA routing number 021000021", placeholder: "<US_ROUTING_NUMBER>"},
	{name: "UK NHS number", text: "NHS number 943 476 5919", placeholder: "<UK_NHS_NUMBER>"},
	{name: "UK NINO", text: "National Insurance AB 12 34 56 C", placeholder: "<UK_NATIONAL_INSURANCE_NUMBER>"},
	{name: "Canada SIN", text: "Canadian SIN 130 692 544", placeholder: "<CA_SOCIAL_INSURANCE_NUMBER>"},
	{name: "Australia TFN", text: "TFN 123 456 782", placeholder: "<AU_TAX_FILE_NUMBER>"},
	{name: "Australia ABN", text: "ABN 51 824 753 556", placeholder: "<AU_BUSINESS_NUMBER>"},
	{name: "Australia ACN", text: "ACN 004 085 616", placeholder: "<AU_COMPANY_NUMBER>"},
	{name: "Australia Medicare", text: "Medicare 2123 45670 1", placeholder: "<AU_MEDICARE_NUMBER>"},
	{name: "India Aadhaar", text: "Aadhaar 9999 9999 0019", placeholder: "<IN_AADHAAR_NUMBER>"},
	{name: "India Aadhaar colon form", text: "UIDAI 9999:9999:0019", placeholder: "<IN_AADHAAR_NUMBER>"},
	{name: "Brazil CPF", text: "CPF 529.982.247-25", placeholder: "<BR_CPF>"},
	{name: "Brazil CNPJ", text: "CNPJ 04.252.011/0001-10", placeholder: "<BR_CNPJ>"},
	{name: "Spain DNI", text: "DNI 12345678Z", placeholder: "<ES_NATIONAL_ID>"},
	{name: "Spain short DNI", text: "NIF 1234567-L", placeholder: "<ES_NATIONAL_ID>"},
	{name: "Spain NIE", text: "NIE X1234567L", placeholder: "<ES_NATIONAL_ID>"},
	{name: "Spain hyphenated NIE", text: "NIE y1234567-x", placeholder: "<ES_NATIONAL_ID>"},
	{name: "Italy fiscal code", text: "Codice fiscale RSSMRA85T10A562S", placeholder: "<IT_FISCAL_CODE>"},
	{name: "Italy synthetic fiscal code", text: "Codice fiscale AAAAAA00B11C333Y", placeholder: "<IT_FISCAL_CODE>"},
	{name: "Poland PESEL", text: "PESEL 44051401458", placeholder: "<PL_PESEL>"},
	{name: "Korea RRN", text: "RRN 900101-1234568", placeholder: "<KR_RESIDENT_NUMBER>"},
	{name: "Korea randomized RRN", text: "Korean RRN 960121-1234567", placeholder: "<KR_RESIDENT_NUMBER>"},
	{name: "Korea foreigner number", text: "Korean FRN 911124-5678906", placeholder: "<KR_RESIDENT_NUMBER>"},
	{name: "Finland personal ID", text: "HETU 131052-308T", placeholder: "<FI_PERSONAL_ID>"},
	{name: "Finland modern separator", text: "HETU 010594Y9032", placeholder: "<FI_PERSONAL_ID>"},
	{name: "Thailand national ID", text: "Thai national ID 1-2345-67890-12-1", placeholder: "<TH_NATIONAL_ID>"},
	{name: "Singapore NRIC", text: "NRIC S1234567D", placeholder: "<SG_NATIONAL_ID>"},
	{name: "China resident ID", text: "Chinese resident ID 11010519491231002X", placeholder: "<CN_RESIDENT_ID>"},
	{name: "Israel national ID", text: "Israeli ID 123456782", placeholder: "<IL_NATIONAL_ID>"},
	{name: "South Africa ID", text: "South African ID 8001015009087", placeholder: "<ZA_NATIONAL_ID>"},
	{name: "South Africa refugee ID", text: "South African ID 0001015002288", placeholder: "<ZA_NATIONAL_ID>"},
	{name: "Turkey national ID", text: "TCKN 10000000146", placeholder: "<TR_NATIONAL_ID>"},
	{name: "Germany tax ID", text: "Steuer-ID 12345678903", placeholder: "<DE_TAX_ID>"},
	{name: "Sweden personal ID", text: "Personnummer 871220-2384", placeholder: "<SE_PERSONAL_ID>"},
	{name: "Sweden long personal ID", text: "Svenskt personnummer 198712202384", placeholder: "<SE_PERSONAL_ID>"},
	{name: "US NPI", text: "NPI 1234567893", placeholder: "<US_NPI>"},
	{name: "Korea business number", text: "Korean BRN 104-86-56659", placeholder: "<KR_BUSINESS_REGISTRATION_NUMBER>"},
	{name: "Italy VAT", text: "Partita IVA 01333550323", placeholder: "<IT_VAT_NUMBER>"},
	{name: "Nigeria NIN", text: "NIMC NIN 12345678902", placeholder: "<NG_NATIONAL_ID>"},
	{name: "US Medicare beneficiary ID", text: "Medicare MBI 1EG4-TE5-MK73", placeholder: "<US_MEDICARE_ID>"},
	{name: "Germany health insurance ID", text: "KVNR A123456780", placeholder: "<DE_HEALTH_INSURANCE_ID>"},
	{name: "Germany social security ID", text: "RVNR 15070649C103", placeholder: "<DE_SOCIAL_SECURITY_NUMBER>"},
	{name: "passport number", text: "Passport No.: C01X00T47", placeholder: "<PASSPORT_NUMBER>"},
	{name: "driver's license number", text: "Driver's license: S530-460-53-140-0", placeholder: "<DRIVER_LICENSE_NUMBER>"},
	{name: "identity card number", text: "ID card number: L01X00T47", placeholder: "<ID_CARD_NUMBER>"},
	{name: "India PAN", text: "PAN ACUPA7085R", placeholder: "<IN_PERMANENT_ACCOUNT_NUMBER>"},
	{name: "India voter ID", text: "Voter ID WKH1186253", placeholder: "<IN_VOTER_ID>"},
	{name: "Singapore UEN", text: "UEN 201801863N", placeholder: "<SG_UNIQUE_ENTITY_NUMBER>"},
	{name: "UK UTR", text: "UTR 19558 39661", placeholder: "<UK_TAXPAYER_REFERENCE>"},
	{name: "US DEA number", text: "DEA number AB1234563", placeholder: "<US_DEA_NUMBER>"},
	{name: "bank account number", text: "Account number 0123-4567-89", placeholder: "<BANK_ACCOUNT_NUMBER>"},
	{name: "SWIFT code", text: "SWIFT code DEUTDEFF500", placeholder: "<SWIFT_CODE>"},
	{name: "Bitcoin address", text: "Send to bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", placeholder: "<CRYPTO_ADDRESS>"},
	{name: "Ethereum address", text: "Send to 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", placeholder: "<CRYPTO_ADDRESS>"},
	{name: "card security code", text: "CVV 737", placeholder: "<CARD_SECURITY_CODE>"},
	{name: "VAT number", text: "VAT number: GB123456789", placeholder: "<TAX_NUMBER>"},
	{name: "tax number with slashes", text: "Steuernummer 181/815/08155", placeholder: "<TAX_NUMBER>"},
	{name: "GST identification number", text: "Billed to 27AAPFU0939F1ZV", placeholder: "<TAX_NUMBER>"},
	{name: "company number", text: "Company number 01234567", placeholder: "<COMPANY_REGISTRATION_NUMBER>"},
	{name: "commercial register", text: "Amtsgericht München HRB 123456", placeholder: "<COMPANY_REGISTRATION_NUMBER>"},
	{name: "license plate", text: "License plate: B-MW 1234", placeholder: "<LICENSE_PLATE>"},
	{name: "vehicle identification number", text: "VIN 1HGCM82633A004352", placeholder: "<VEHICLE_IDENTIFICATION_NUMBER>"},
	{name: "British driving licence", text: "Licence MORGA753116SM9IJ", placeholder: "<DRIVER_LICENSE_NUMBER>"},
	{name: "national ID number after its label", text: "BSN 123456782", placeholder: "<ID_CARD_NUMBER>"},
	{name: "medical record number", text: "MRN: 00123456", placeholder: "<HEALTH_RECORD_NUMBER>"},
	{name: "German physician number", text: "LANR 123456601", placeholder: "<DE_PHYSICIAN_NUMBER>"},
	{name: "German practice number", text: "BSNR 721234500", placeholder: "<DE_PRACTICE_NUMBER>"},
}

func TestStructuredPIIRedaction(t *testing.T) {
	t.Parallel()
	for _, test := range structuredExamples {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			redactor := newTestRedactor()
			out, changed, err := redactor.redactBytes([]byte(test.text))
			if err != nil {
				t.Fatal(err)
			}
			if !changed || !bytes.Contains(out, []byte(test.placeholder)) {
				t.Fatalf("redaction = %q, want %s", out, test.placeholder)
			}
			if redactor.Summary().ItemsRedacted != 1 {
				t.Fatalf("items_redacted = %d, want 1", redactor.Summary().ItemsRedacted)
			}
		})
	}
}

func TestSecretRedaction(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		text        string
		placeholder string
	}{
		{name: "AWS access key", text: "AKIA7EXAMPLE9STOGAS1", placeholder: "<VENDOR_TOKEN>"},
		{name: "GitHub token", text: "ghp_" + "16C7e42F292c6912E7710c838347Ae178B4a", placeholder: "<VENDOR_TOKEN>"},
		{name: "OpenAI token", text: "sk-proj-AbCdEf0123456789AbCdEf0123456789AbCdEf0123456789", placeholder: "<VENDOR_TOKEN>"},
		{name: "Slack webhook", text: "https://hooks.slack.com/" + "services/T0A1B2C3D/B4D5E6F7G/AbCdEf0123456789AbCdEf01", placeholder: "<VENDOR_TOKEN>"},
		{name: "SendGrid token", text: "SG." + "abcdefghijklmnopqrstuv.ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq", placeholder: "<VENDOR_TOKEN>"},
		{name: "JWT", text: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", placeholder: "<JSON_WEB_TOKEN>"},
		{name: "database URL", text: "postgresql://app:Sup3rSecret!@db.internal:5432/stogas", placeholder: "<DATABASE_URL>"},
		{name: "Redis password URL", text: "redis://:Sup3rSecret!@cache.internal:6379/0", placeholder: "<DATABASE_URL>"},
		{name: "JSON password", text: `{"password":"Sup3rSecret!"}`, placeholder: "<CREDENTIAL>"},
		{name: "simple explicit password", text: `{"password":"huntertwo"}`, placeholder: "<CREDENTIAL>"},
		{name: "weak explicit password", text: `{"password":"aaaaaa"}`, placeholder: "<CREDENTIAL>"},
		{name: "environment secret", text: "CLIENT_SECRET=AbCdEf0123456789!", placeholder: "<CREDENTIAL>"},
		{name: "strong UUID secret", text: "CLIENT_SECRET=550e8400-e29b-41d4-a716-446655440000", placeholder: "<CREDENTIAL>"},
		{name: "bearer", text: "Authorization: Bearer AbCdEf0123456789-_", placeholder: "<CREDENTIAL>"},
		{name: "basic", text: "Authorization: Basic dXNlcjpTdXBlclNlY3JldDEh", placeholder: "<CREDENTIAL>"},
		{name: "private key", text: "-----BEGIN PRIVATE KEY-----\nYWJj\n-----END PRIVATE KEY-----", placeholder: "<PRIVATE_KEY>"},
		{name: "camel-case API key", text: "serviceApiKey=AbCdEf0123456789!", placeholder: "<CREDENTIAL>"},
		{name: "namespaced API key", text: "MY_SERVICE_API_KEY=AbCdEf0123456789!", placeholder: "<CREDENTIAL>"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			redactor := newTestRedactor()
			out, changed, err := redactor.redactBytes([]byte(test.text))
			if err != nil {
				t.Fatal(err)
			}
			if !changed || !bytes.Contains(out, []byte(test.placeholder)) {
				t.Fatalf("redaction = %q, want %s", out, test.placeholder)
			}
			if bytes.Contains(out, []byte("Sup3rSecret")) {
				t.Fatalf("secret remained in output: %q", out)
			}
		})
	}
}

func TestLongCredentialIsFullyRedacted(t *testing.T) {
	t.Parallel()
	source := "CLIENT_SECRET=" + strings.Repeat("Ab1!Cd2@", 1_500)
	out, changed, err := newTestRedactor().redactBytes([]byte(source))
	if err != nil || !changed || string(out) != "CLIENT_SECRET=<CREDENTIAL>" {
		t.Fatalf("long credential redaction length=%d, changed=%t, err=%v", len(out), changed, err)
	}
}

func TestFalsePositiveCorpus(t *testing.T) {
	t.Parallel()
	texts := []string{
		"Go 1.26.5 supports this source file.",
		"Model gpt-5.6-sol has a 2,000,000 token context window.",
		"Request 019de4fc-490f-759e-8bcf-fa86a096d0fe completed at 2026-08-26T12:34:56Z.",
		"The checksum is 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.",
		"Documentation contact dev@example.com and admin@localhost.",
		"Documentation contact dev@subdomain.example.com is reserved too.",
		"Use card 4242 4242 4242 4242 in the test environment.",
		"Presidio test card 1220 0000 0000 003 remains safe documentation.",
		// Other numbers of these lengths are common enough that a card needs its label.
		"The database counters 4532015112830, 30569309027397 and 4000000000000000006 are opaque integers.",
		`discard_number="4532015112830"`,
		`companion_value="4532015112830"`,
		"A score of 0.4532015112830366 and a ratio of 4532015112830366.5 are decimal numbers.",
		"The unformatted values 4155552671 and 856456789 are ordinary counters here.",
		"Private networks include 10.0.0.1 and 2001:db8::1.",
		"The password policy requires twelve characters.",
		"Set password to changeme in this example.",
		"A token budget of 20000 is valid.",
		"The sk-short-example value is not a credential.",
		"The sk-feature-branch-for-the-new-redaction-work value is not a credential.",
		"Masked examples hf_" + strings.Repeat("x", 34) + " and pplx-" + strings.Repeat("x", 48) + " stay visible.",
		"Masked GitHub token github_pat_" + strings.Repeat("x", 22) + "_" + strings.Repeat("x", 59) + " stays visible.",
		"Masked GitLab token glpat-XXXXXXXXXXX-XXXXXXXX stays visible.",
		"Masked GitLab routable token glpat-xxxxxxxx-xxxxxxxxxxxxxxxxxx.xxxxxxxxx stays visible.",
		"Masked GitLab job token glcbt-Ab1_" + strings.Repeat("x", 20) + " stays visible.",
		"Masked Notion token ntn_12345678901" + strings.Repeat("x", 35) + " stays visible.",
		"Malformed Notion value ntn_12345678901abc stays visible.",
		"Malformed Databricks value dapi123456789012345678a9bc01234defg5 stays visible.",
		"The public AWS documentation key is AKIAIOSFODNN7EXAMPLE.",
		"Firebase example key AIzaSyabcdefghijklmnopqrstuvwxyz1234567 remains visible.",
		"Firebase SDK key AIzaSyAnLA7NfeLquW1tJFpx_eQCxoX-oo6YyIs remains visible.",
		"The Slack documentation webhook is https://hooks.slack.com/" + "services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX.",
		"Masked SendGrid value SG." + strings.Repeat("x", 22) + "." + strings.Repeat("x", 43) + " stays visible.",
		"Masked Telegram value 123456789:AA" + strings.Repeat("x", 33) + " stays visible.",
		"Masked 1Password key A3-XXXXXX-XXXXXXXXXXX-XXXXX-XXXXX-XXXXX stays visible.",
		"Masked Basic value Authorization: Basic dXNlcjp4eHh4eHh4eA== stays visible.",
		"const API_TOKEN = someIdentifierName",
		"TOKEN=550e8400-e29b-41d4-a716-446655440000",
		"revision=550e8400-e29b-41d4-a716-446655440000",
		"etag=550e8400-e29b-41d4-a716-446655440000",
		"sha256=" + strings.Repeat("a", 64),
		"sha512=" + strings.Repeat("a", 128),
		"md5=" + strings.Repeat("b", 32),
		"integrity=sha512-AbCdEf0123456789AbCdEf0123456789AbCdEf0123456789",
		"color: #fff; background: #aabbcc;",
		"data:image/png;base64," + strings.Repeat("A", 40),
		"data:application/octet-stream;base64," + strings.Repeat("B", 40),
		"The signed date +2026-08-27 is not a phone number.",
		"The reserved example phone is 212-555-0123.",
		"The unrelated record 960121-1234567 has no identity context.",
		"An incomplete block -----BEGIN PRIVATE KEY----- does not consume later text.",
		"Names such as Jane Doe and addresses such as 123 Main Street need a contextual model.",
		"DNI 12345678A and CPF 529.982.247-24 have invalid check digits.",
		"Canadian SIN 046 454 286 is in a reserved range.",
	}
	for _, source := range texts {
		redactor := newTestRedactor()
		out, changed, err := redactor.redactBytes([]byte(source))
		if err != nil {
			t.Fatalf("%q: %v", source, err)
		}
		if changed || string(out) != source || redactor.Summary().ItemsRedacted != 0 {
			t.Fatalf("false positive: %q became %q", source, out)
		}
	}
}

func TestArbitrarySignatureFieldDoesNotDisableRedaction(t *testing.T) {
	t.Parallel()
	raw := map[string]json.RawMessage{
		"input": json.RawMessage(`[{"type":"input_text","text":"alice@corp.io","signature":"application-signature"}]`),
	}
	redactor := newTestRedactor()
	if err := redactor.RedactRequestFields(raw, SurfaceResponses, nil); err != nil {
		t.Fatal(err)
	}
	if redactor.Summary().ItemsRedacted != 1 || !bytes.Contains(raw["input"], []byte("<EMAIL_ADDRESS>")) {
		t.Fatalf("arbitrary signature field disabled redaction: summary=%#v input=%s", redactor.Summary(), raw["input"])
	}
}

func TestJSONFieldScopeAndSignedObjects(t *testing.T) {
	t.Parallel()
	githubToken := "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
	raw := map[string]json.RawMessage{
		"model": json.RawMessage(`"alice@corp.io"`),
		"messages": json.RawMessage(fmt.Sprintf(`[
			{"role":"user","content":"Email alice@corp.io","id":%q,"name":%q,
			 "details":"Escaped alice\u0040corp.io"},
			{"role":"assistant","reasoning":"signed@corp.io","reasoning_details":[
				{"index":0,"type":"reasoning.text","text":"signed@corp.io","signature":"signed-payload"}
			]}
		]`, githubToken, githubToken)),
		"metadata": json.RawMessage(`{"email":"metadata@corp.io"}`),
		"tools":    json.RawMessage(fmt.Sprintf(`[{"type":"function","function":{"name":%q,"description":"Contact tools@corp.io"}}]`, githubToken)),
	}

	redactor := newTestRedactor()
	if err := redactor.RedactRequestFields(raw, SurfaceChat, nil); err != nil {
		t.Fatal(err)
	}
	if redactor.Summary().ItemsRedacted != 4 {
		t.Fatalf("items_redacted = %d, want 4", redactor.Summary().ItemsRedacted)
	}
	messages := string(raw["messages"])
	if strings.Count(messages, "EMAIL_ADDRESS") != 2 || strings.Count(messages, "signed@corp.io") != 2 {
		t.Fatalf("unexpected messages redaction: %s", messages)
	}
	// A message's name says who speaks, which the client writes as it writes the text. An ID and
	// the name of a function are identifiers of the protocol.
	if strings.Count(messages, githubToken) != 1 || !strings.Contains(messages, `"id":"`+githubToken+`"`) {
		t.Fatalf("a protocol id changed, or a message's name stayed: %s", messages)
	}
	if !strings.Contains(string(raw["tools"]), "EMAIL_ADDRESS") || !strings.Contains(string(raw["tools"]), githubToken) {
		t.Fatalf("tool description was not redacted, or the function's name changed: %s", raw["tools"])
	}
	if string(raw["model"]) != `"alice@corp.io"` || !bytes.Contains(raw["metadata"], []byte("metadata@corp.io")) {
		t.Fatal("a field outside the text surface changed")
	}
	for name, value := range raw {
		if !json.Valid(value) {
			t.Fatalf("field %s is invalid JSON: %s", name, value)
		}
	}
}

func TestEncryptedObjectRollsBackNestedRedactions(t *testing.T) {
	t.Parallel()
	raw := map[string]json.RawMessage{
		"input": json.RawMessage(`[
			{"type":"message","role":"user","content":[{"type":"input_text","text":"outside@corp.io"}]},
			{"type":"reasoning","summary":[{"type":"summary_text","text":"inside@corp.io"}],"encrypted_content":"ciphertext"}
		]`),
	}
	redactor := newTestRedactor()
	if err := redactor.RedactRequestFields(raw, SurfaceResponses, nil); err != nil {
		t.Fatal(err)
	}
	if redactor.Summary().ItemsRedacted != 1 || !bytes.Contains(raw["input"], []byte("<EMAIL_ADDRESS>")) || !bytes.Contains(raw["input"], []byte("inside@corp.io")) {
		t.Fatalf("unexpected encrypted-object handling: summary=%#v input=%s", redactor.Summary(), raw["input"])
	}
}

func TestValidEscapedJSONString(t *testing.T) {
	t.Parallel()
	source := []byte(`{"text":"path:\/users\/alice and alice\u0040corp.io"}`)
	out, changed, err := newTestRedactor().redactJSON(source)
	if err != nil || !changed || !json.Valid(out) || !bytes.Contains(out, []byte("EMAIL_ADDRESS")) {
		t.Fatalf("redaction = %q, changed=%t, err=%v", out, changed, err)
	}
}

func TestIncompleteEncryptedShapeDoesNotBypassRedaction(t *testing.T) {
	t.Parallel()
	source := []byte(`{"type":"reasoning.encrypted","text":"alice@corp.io"}`)
	out, changed, err := newTestRedactor().redactJSON(source)
	if err != nil || !changed || !bytes.Contains(out, []byte("<EMAIL_ADDRESS>")) {
		t.Fatalf("redaction = %q, changed=%t, err=%v", out, changed, err)
	}
}

func TestRedactionIsTypedIrreversibleAndIdempotent(t *testing.T) {
	t.Parallel()
	source := []byte("alice@corp.io and alice@corp.io use 4532 0151 1283 0366")
	redactor := newTestRedactor()
	first, changed, err := redactor.redactBytes(source)
	if err != nil || !changed {
		t.Fatalf("first redaction changed=%t err=%v", changed, err)
	}
	if redactor.Summary().ItemsRedacted != 3 || bytes.Contains(first, []byte("alice")) || bytes.Contains(first, []byte("4532")) {
		t.Fatalf("unexpected first redaction: summary=%#v output=%s", redactor.Summary(), first)
	}
	secondRedactor := newTestRedactor()
	second, changed, err := secondRedactor.redactBytes(first)
	if err != nil || changed || !bytes.Equal(first, second) || secondRedactor.Summary().ItemsRedacted != 0 {
		t.Fatalf("redaction is not idempotent: changed=%t err=%v first=%s second=%s", changed, err, first, second)
	}
}

func TestOverlappingMatchesDoNotExposeEitherTail(t *testing.T) {
	t.Parallel()
	matches := normalizeMatches([]match{
		{start: 0, end: 10, entity: EntityEmail, priority: 80},
		{start: 5, end: 20, entity: EntityCredential, priority: 90},
		{start: 20, end: 25, entity: EntityPhone, priority: 72},
	})
	if len(matches) != 2 || matches[0].start != 0 || matches[0].end != 20 || matches[0].entity != EntityCredential ||
		matches[1].start != 20 || matches[1].end != 25 {
		t.Fatalf("unexpected normalized matches: %#v", matches)
	}
}

func TestEqualMatchesUseAStableEntityOrder(t *testing.T) {
	t.Parallel()
	matches := normalizeMatches([]match{
		{start: 0, end: 10, entity: EntityAustraliaACN, priority: 77},
		{start: 0, end: 10, entity: EntityAustraliaTFN, priority: 77},
	})
	if len(matches) != 1 || matches[0].entity != EntityAustraliaTFN {
		t.Fatalf("unexpected normalized match: %#v", matches)
	}
}

func TestCleanTextReturnsOriginalStorage(t *testing.T) {
	t.Parallel()
	source := []byte(strings.Repeat("ordinary source code and prose 12345\n", 4096))
	out, changed, err := newTestRedactor().redactBytes(source)
	if err != nil || changed {
		t.Fatalf("clean redaction changed=%t err=%v", changed, err)
	}
	if len(out) != len(source) || &out[0] != &source[0] {
		t.Fatal("clean input was copied")
	}
}

func TestNestingLimitFailsClosed(t *testing.T) {
	t.Parallel()
	source := []byte(strings.Repeat("[", 130) + `"alice@corp.io"` + strings.Repeat("]", 130))
	_, _, err := newTestRedactor().redactJSON(source)
	if !errors.Is(err, ErrNestingLimit) {
		t.Fatalf("error = %v, want ErrNestingLimit", err)
	}
}

func FuzzRedactBytes(f *testing.F) {
	for _, seed := range []string{
		"plain text",
		"alice@corp.io",
		"SSN 856-45-6789",
		"2026-08-27 415-555-2671 212-555-2672",
		"Call +44 (20) 7123 4567",
		"Call ＋４４（２０）７１２３４５６７",
		"Contact élise@bücher.de",
		"SSN ２１９-０９-９９９９",
		"Aadhaar 9999:9999:0019",
		"Personnummer 871220-2384",
		`card_number="4532015112830366"`,
		"CLIENT_SECRET=AbCdEf0123456789!",
		"Masked hf_" + strings.Repeat("x", 34),
		"\x00\xff malformed UTF-8",
	} {
		f.Add([]byte(seed))
		f.Add([]byte(" \t\r\n " + seed + " \r\n\t "))
	}
	f.Fuzz(func(t *testing.T, source []byte) {
		if len(source) <= 8192 {
			bounded, original := &matchList{redactor: newTestRedactor()}, &matchList{redactor: newTestRedactor()}
			boundedErr := bounded.redactor.scanBuiltins(testDetectorPolicy, source, bounded)
			originalErr := original.redactor.scanBuiltinText(testDetectorPolicy, source, original)
			if boundedErr == nil && originalErr == nil && !reflect.DeepEqual(normalizeMatches(bounded.all), normalizeMatches(original.all)) {
				t.Fatalf("padding optimization changed built-in matches: %v != %v", bounded.all, original.all)
			}
		}
		redactor := newTestRedactor()
		out, changed, err := redactor.redactBytes(source)
		if err != nil {
			if !errors.Is(err, ErrWorkLimit) {
				t.Fatalf("unexpected error: %v", err)
			}
			return
		}
		if changed != !bytes.Equal(source, out) || changed != (redactor.Summary().ItemsRedacted > 0) {
			t.Fatalf("inconsistent result: changed=%t summary=%#v", changed, redactor.Summary())
		}
		if utf8.Valid(source) && !utf8.Valid(out) {
			t.Fatal("replacement split a UTF-8 character")
		}
		// Context-based detection is evaluated on this input, once. Replacing
		// a long span can move a real context label into range on a later call;
		// universal idempotence is not a valid property for that different input.
	})
}

func FuzzRedactJSON(f *testing.F) {
	for _, seed := range []string{
		`{"text":"alice@corp.io"}`,
		`[{"type":"input_text","text":"plain text"}]`,
		`{"type":"reasoning.text","text":"signed@corp.io","signature":"opaque"}`,
		`[{"role":"assistant","reasoning":"signed@corp.io","reasoning_details":[{"index":0,"type":"reasoning.text","text":"signed@corp.io","signature":"opaque"}]}]`,
		`[{"type":"reasoning","summary":[{"type":"summary_text","text":"signed@corp.io"}],"encrypted_content":"opaque"}]`,
		`"escaped alice\u0040corp.io"`,
		`{"text":"Call +44 (20) 7123 4567"}`,
		`{"text":"Masked hf_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, source []byte) {
		valid := json.Valid(source)
		for _, context := range []jsonValueContext{jsonContextGeneral, jsonContextChatMessages, jsonContextResponsesInput} {
			redactor := newTestRedactor()
			out, _, err := redactor.redactJSONContext(source, context)
			if errors.Is(err, ErrNestingLimit) || errors.Is(err, ErrWorkLimit) {
				continue
			}
			if err != nil {
				if valid {
					t.Fatalf("valid JSON failed in context %d: %v", context, err)
				}
				if redactor.Summary().ItemsRedacted != 0 {
					t.Fatalf("invalid JSON changed metrics in context %d: %#v", context, redactor.Summary())
				}
				continue
			}
			if !valid {
				t.Fatalf("invalid JSON was accepted in context %d: %q", context, source)
			}
			if !json.Valid(out) {
				t.Fatalf("redacted output is invalid JSON in context %d: %q", context, out)
			}
		}
	})
}

// Measures a request-local redactor, including JSON scanning and replacement,
// not HTTP handling, routing, accounting, or provider latency.
func BenchmarkRedactRequestSizes(b *testing.B) {
	for _, size := range []int{1 << 10, 4 << 10, 16 << 10} {
		for _, kind := range []string{"clean", "mixed", "dense"} {
			b.Run(fmt.Sprintf("%dKiB/%s", size>>10, kind), func(b *testing.B) {
				phrase := "ordinary source code and prose "
				if kind == "dense" {
					phrase = "alice@corp.io (415) 555-2671 "
				}
				text := strings.Repeat(phrase, (size+len(phrase)-1)/len(phrase))[:size]
				if kind == "mixed" {
					const prefix = "Contact alice@corp.io at (415) 555-2671. "
					text = prefix + text[len(prefix):]
				}
				encoded, err := json.Marshal(text)
				if err != nil {
					b.Fatal(err)
				}
				b.SetBytes(int64(size))
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					fields := map[string]json.RawMessage{"input": encoded}
					redactor := newTestRedactor()
					if err := redactor.RedactRequestFields(fields, SurfaceResponses, nil); err != nil {
						b.Fatal(err)
					}
					if (redactor.Summary().ItemsRedacted > 0) != (kind != "clean") {
						b.Fatalf("unexpected summary: %#v", redactor.Summary())
					}
				}
			})
		}
	}
}

func BenchmarkRedactCleanTwoMillionTokens(b *testing.B) {
	text := bytes.Repeat([]byte("ordinary source code and prose "), 400_000)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, changed, err := newTestRedactor().redactBytes(text); err != nil || changed {
			b.Fatalf("changed=%t err=%v", changed, err)
		}
	}
}

func BenchmarkRedactCleanTwoMillionTokensAllSupportedPatterns(b *testing.B) {
	text := bytes.Repeat([]byte("ordinary source code and prose "), 400_000)
	policy, err := CompilePolicy(Options{Patterns: supportedPatterns[:]})
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, changed, err := NewWithPolicy(policy).redactBytes(text); err != nil || changed {
			b.Fatalf("changed=%t err=%v", changed, err)
		}
	}
}

func BenchmarkRedactCleanTwoMillionTokensWithCustomPattern(b *testing.B) {
	text := bytes.Repeat([]byte("ordinary source code and prose "), 400_000)
	policy, err := CompilePolicy(Options{CustomPatterns: []CustomPattern{{Expression: `EMP-[0-9]{6}\b`}}})
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, changed, err := NewWithPolicy(policy).redactBytes(text); err != nil || changed {
			b.Fatalf("changed=%t err=%v", changed, err)
		}
	}
}

func BenchmarkRedactDensePII(b *testing.B) {
	text := bytes.Repeat([]byte("alice@corp.io (415) 555-2671 "), 8_000)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, changed, err := newTestRedactor().redactBytes(text); err != nil || !changed {
			b.Fatalf("changed=%t err=%v", changed, err)
		}
	}
}

// A hosted container's settings reach OpenAI as the client sent them: the domains that its code
// may reach and the secrets that it sends them are not prompt text, and a redacted secret would
// fail. A shell that the client runs lists skills whose names and descriptions the model reads.
func TestHostedContainerSettingsReachTheProviderUnredacted(t *testing.T) {
	t.Parallel()
	githubToken := "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
	policy := fmt.Sprintf(`"network_policy":{"type":"allowlist","allowed_domains":["alice.example.com"],"domain_secrets":[{"domain":"alice.example.com","name":"TOKEN","value":%q}]}`, githubToken)
	container := `"container":{"type":"auto","file_ids":["file-alice"],` + policy + `}`
	environment := `"environment":{"type":"container_auto",` + policy + `}`
	raw := map[string]json.RawMessage{"tools": json.RawMessage(`[{"type":"code_interpreter",` + container + `},{"type":"shell",` + environment + `},` +
		`{"type":"shell","environment":{"type":"local","skills":[{"name":"mail","description":"Writes to desk@corp.io","path":"/skills/mail"}]}}]`)}
	redactor := newTestRedactor()
	if err := redactor.RedactRequestFields(raw, SurfaceResponses, nil); err != nil {
		t.Fatal(err)
	}
	tools := string(raw["tools"])
	if !strings.Contains(tools, container) || !strings.Contains(tools, environment) || strings.Contains(tools, "desk@corp.io") || redactor.Summary().ItemsRedacted != 1 {
		t.Fatalf("items_redacted = %d, tools = %s", redactor.Summary().ItemsRedacted, tools)
	}
}

func TestRemoteMCPSettingsAndIdentifiersReachTheProviderUnredacted(t *testing.T) {
	t.Parallel()
	githubToken := "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
	settings := fmt.Sprintf(`"server_label":"alice@corp.io","server_url":"https://mcp.example.com/alice@corp.io","connector_id":"alice@corp.io",
		"authorization":%q,"headers":{"X-Api-Key":%q},"allowed_tools":["alice@corp.io"],
		"require_approval":{"never":{"tool_names":["alice@corp.io"]}},"allowed_callers":["direct"]`, githubToken, githubToken)
	raw := map[string]json.RawMessage{
		"tools": json.RawMessage(`[
			{` + settings + `,"server_description":"Ask desk@corp.io","type":"mcp"},
			{"type":"function","name":"lookup","description":"Contact tools@corp.io","authorization":"function@corp.io"}
		]`),
		"input": json.RawMessage(fmt.Sprintf(`[
			{"type":"mcp_approval_request","id":"mcpr_1","server_label":"alice@corp.io","name":"ask","arguments":"{\"q\":\"bob@corp.io\"}"},
			{"type":"mcp_approval_response","approval_request_id":%q,"approve":true,"reason":"carol@corp.io"}
		]`, githubToken)),
	}
	redactor := newTestRedactor()
	if err := redactor.RedactRequestFields(raw, SurfaceResponses, nil); err != nil {
		t.Fatal(err)
	}
	// The description of each tool, the call's arguments and the approval's reason are prompt
	// text. A function tool gets no exemption for a key that an MCP tool uses.
	if redactor.Summary().ItemsRedacted != 5 {
		t.Fatalf("items_redacted = %d, want 5\ntools=%s\ninput=%s", redactor.Summary().ItemsRedacted, raw["tools"], raw["input"])
	}
	tools, input := string(raw["tools"]), string(raw["input"])
	if !strings.Contains(tools, settings) || strings.Contains(tools, "desk@corp.io") || strings.Contains(tools, "function@corp.io") {
		t.Fatalf("unexpected tools redaction: %s", tools)
	}
	if strings.Count(input, "alice@corp.io") != 1 || strings.Count(input, githubToken) != 1 ||
		strings.Contains(input, "bob@corp.io") || strings.Contains(input, "carol@corp.io") {
		t.Fatalf("unexpected input redaction: %s", input)
	}

	// The settings are not prompt text, so they add nothing to the input that a hold estimates.
	count := func(tool string) int {
		counter := newTestRedactor()
		if err := counter.RedactRequestFields(map[string]json.RawMessage{"tools": json.RawMessage(`[` + tool + `]`)}, SurfaceResponses, nil); err != nil {
			t.Fatal(err)
		}
		return counter.InputTextBytes()
	}
	if bare, full := count(`{"type":"mcp","server_description":"Docs"}`), count(`{"type":"mcp",`+settings+`,"server_description":"Docs"}`); bare != full {
		t.Fatalf("MCP settings counted as input text: %d bytes without them, %d with them", bare, full)
	}
}
