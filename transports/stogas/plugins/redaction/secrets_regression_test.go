package redaction

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestRepeatedSecretCandidatesHaveRequestWorkBound(t *testing.T) {
	out, changed, err := newTestRedactor().redactBytes([]byte(strings.Repeat("password=$password=", 5000)))
	if !errors.Is(err, ErrWorkLimit) || changed || out != nil {
		t.Fatalf("got output bytes=%d changed=%t err=%v", len(out), changed, err)
	}
}

// Source code and documentation name the first line of a key without the key.
func TestPrivateKeysWithoutAnEndHideNoneAfterThem(t *testing.T) {
	const key = "-----BEGIN PRIVATE KEY-----\nYWJj\n-----END PRIVATE KEY-----"
	mentions := strings.Repeat("-----BEGIN PRIVATE KEY-----\n-----BEGIN RSA PRIVATE KEY-----\n-----BEGIN KEY-----\n", 50_000)
	for _, test := range []struct{ name, source, want string }{
		{"no key", mentions, mentions},
		{"keys one after another", strings.Repeat(key+"\n", 1000), strings.Repeat("<PRIVATE_KEY>\n", 1000)},
		{"a key of another kind between", "-----BEGIN RSA PRIVATE KEY-----\n" + key + "\n-----END EC PRIVATE KEY-----",
			"-----BEGIN RSA PRIVATE KEY-----\n<PRIVATE_KEY>\n-----END EC PRIVATE KEY-----"},
		{"an end before its start", "-----END PRIVATE KEY-----\n" + key, "-----END PRIVATE KEY-----\n<PRIVATE_KEY>"},
		{"an end further away than a key is long", "-----BEGIN PRIVATE KEY-----" + strings.Repeat("A", 1<<20) + key,
			"-----BEGIN PRIVATE KEY-----" + strings.Repeat("A", 1<<20) + "<PRIVATE_KEY>"},
	} {
		redactor := newTestRedactor()
		out, _, err := redactor.redactBytes([]byte(test.source))
		if err != nil || string(out) != test.want {
			t.Errorf("%s: %d bytes, want %d, %v", test.name, len(out), len(test.want), err)
		}
	}
}

func TestAnUnclosedQuoteHoldsACredentialOfOneLine(t *testing.T) {
	for _, test := range []struct{ source, want string }{
		{"password=\"hunter2x9Q\nnext line doesn't matter", "password=\"<CREDENTIAL>\nnext line doesn't matter"},
		{"print(\"password='\")\nIt doesn't hold one", "print(\"password='\")\nIt doesn't hold one"},
		{"password='hunter2x9Q'\nnext", "password='<CREDENTIAL>'\nnext"},
	} {
		out, _, err := newTestRedactor().redactBytes([]byte(test.source))
		if err != nil || string(out) != test.want {
			t.Errorf("%q => %q, %v; want %q", test.source, out, err, test.want)
		}
	}
}

func TestJWTRequiresThreeCanonicalParts(t *testing.T) {
	t.Parallel()
	for _, source := range []string{
		"eyJhbGciOiJIUzI1NiJ9.cGxhaW4.SflKxwRJSMeK",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghi",
		"eyJ0eXAiOiJKV1QifQ.eyJzdWIiOiIxIn0.SflKxwRJSMeK",
	} {
		out, changed, err := newTestRedactor().redactBytes([]byte(source))
		if err != nil || changed || string(out) != source {
			t.Fatalf("malformed JWT %q was redacted as %q (err=%v)", source, out, err)
		}
	}
}

func TestBasicCredentialValidation(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"user:Sup3rSecret!", "müller:Sëcret123!"} {
		padded := base64.StdEncoding.EncodeToString([]byte(raw))
		rawEncoding := base64.RawStdEncoding.EncodeToString([]byte(raw))
		for _, encoded := range []string{padded, rawEncoding} {
			source := "Authorization: Basic " + encoded
			out, changed, err := newTestRedactor().redactBytes([]byte(source))
			if err != nil || !changed || string(out) != "Authorization: Basic <CREDENTIAL>" {
				t.Fatalf("redaction of %q = %q, changed=%t, err=%v", source, out, changed, err)
			}
		}
	}

	invalidDecoded := [][]byte{
		[]byte("missing-colon"),
		[]byte(":password"),
		[]byte("user:"),
		[]byte("user:xxxxxxxx"),
		append([]byte("user:"), 0, 's', 'e', 'c', 'r', 'e', 't'),
	}
	for _, decoded := range invalidDecoded {
		encoded := base64.StdEncoding.EncodeToString(decoded)
		source := "Authorization: Basic " + encoded
		out, changed, err := newTestRedactor().redactBytes([]byte(source))
		if err != nil || changed || !bytes.Equal(out, []byte(source)) {
			t.Fatalf("invalid Basic credential %q was redacted as %q (err=%v)", decoded, out, err)
		}
	}
	nonCanonical := "Authorization: Basic dXNlcjpzZWNyZXR="
	out, changed, err := newTestRedactor().redactBytes([]byte(nonCanonical))
	if err != nil || changed || string(out) != nonCanonical {
		t.Fatalf("non-canonical Basic value was redacted as %q (err=%v)", out, err)
	}
}

func TestDatabaseCredentialURLRequiresARealPassword(t *testing.T) {
	t.Parallel()
	positives := []string{
		"redis://:Sup3rSecret!@cache.internal:6379/0",
		"rediss://:Sup3rSecret!@cache.internal:6379/0",
		"postgresql://app:hunter2@db.internal/data",
		"mongodb+srv://app:Sup3rSecret!@cluster.internal/data?retryWrites=true",
	}
	for _, source := range positives {
		out, changed, err := newTestRedactor().redactBytes([]byte(source))
		if err != nil || !changed || string(out) != "<DATABASE_URL>" {
			t.Fatalf("redaction of %q = %q, changed=%t, err=%v", source, out, changed, err)
		}
	}
	for _, source := range []string{
		"postgresql://:Sup3rSecret!@db.internal/data",
		"postgresql://app@db.internal/data",
		"postgresql://app:@db.internal/data",
		"postgresql://db.internal/data",
		"postgresql://app:password@db.internal/data",
		"postgresql://app:changeme@db.internal/data",
		"postgresql://app:xxxxxxxx@db.internal/data",
		"postgresql://app:${DB_PASSWORD}@db.internal/data",
	} {
		found := &matchList{redactor: &Redactor{}}
		if scanDatabaseCredentials([]byte(source), found, allBuiltInEntityMask); len(found.all) != 0 {
			t.Fatalf("URL without valid userinfo %q produced matches=%#v", source, found.all)
		}
	}
}

func TestCredentialAssignmentForms(t *testing.T) {
	t.Parallel()
	for _, source := range []string{
		"export SERVICE_SECRET=AbCdEf0123456789GhIjKlMn",
		`{"client_secret":"AbCdEf0123456789GhIjKlMn"}`,
		"-e API_KEY=AbCdEf0123456789GhIjKlMn",
		"PASSWORD=huntertwo",
		`password: "correct horse battery staple"`,
	} {
		out, changed, err := newTestRedactor().redactBytes([]byte(source))
		if err != nil || !changed || !bytes.Contains(out, []byte("<CREDENTIAL>")) {
			t.Fatalf("credential redaction of %q = %q, changed=%t, err=%v", source, out, changed, err)
		}
	}
}

func TestCredentialsInGeneralURLs(t *testing.T) {
	t.Parallel()
	for _, source := range []string{
		"https://alice:Sup3rSecret!@api.internal/v1",
		"sftp://deploy:AbCdEf012345!@files.internal/releases",
	} {
		out, changed, err := newTestRedactor().redactBytes([]byte(source))
		if err != nil || !changed || string(out) != "<CREDENTIAL>" {
			t.Fatalf("redaction of %q = %q, changed=%t, err=%v", source, out, changed, err)
		}
	}
}

func TestJWTSentencePunctuationAndSuffixBoundaries(t *testing.T) {
	t.Parallel()
	token := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	for _, test := range []struct {
		source string
		want   string
	}{
		{source: token + ".", want: "<JSON_WEB_TOKEN>."},
		{source: "(" + token + ").", want: "(<JSON_WEB_TOKEN>)."},
		{source: token + ". next", want: "<JSON_WEB_TOKEN>. next"},
	} {
		out, changed, err := newTestRedactor().redactBytes([]byte(test.source))
		if err != nil || !changed || string(out) != test.want {
			t.Fatalf("JWT redaction of %q = %q, changed=%t, err=%v", test.source, out, changed, err)
		}
	}

	for _, source := range []string{token + ".extra", "prefix" + token} {
		out, changed, err := newTestRedactor().redactBytes([]byte(source))
		if err != nil || changed || string(out) != source {
			t.Fatalf("partial JWT %q was redacted as %q (err=%v)", source, out, err)
		}
	}
}
