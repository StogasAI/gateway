package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/x509roots/fallback/bundle"
)

func TestTrustedRootsLeaveOutRootsWithDistrustDates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "certs", "ca-certificates.crt")
	if err := writeTrustedRoots(path); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for block, rest := pem.Decode(written); block != nil; block, rest = pem.Decode(rest) {
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !certificate.IsCA {
			t.Fatalf("the bundle holds a block that is not a CA certificate: %v", err)
		}
		got[string(block.Bytes)] = true
	}
	want := 0
	for root := range bundle.Roots() {
		if root.Constraint == nil {
			want++
		} else if got[string(root.Certificate)] {
			t.Fatal("the bundle holds a root that has a distrust date")
		}
	}
	if len(got) != want || want == 0 {
		t.Fatalf("the bundle holds %d roots, want %d", len(got), want)
	}
}

func TestNameServersComeFromTheLease(t *testing.T) {
	directory := t.TempDir()
	leased, path := filepath.Join(directory, "pnp"), filepath.Join(directory, "resolv.conf")
	const lease = "#PROTO: DHCP\nnameserver 192.0.2.1\nnameserver 192.0.2.2\nbootserver 192.0.2.3\n"
	if err := os.WriteFile(leased, []byte(lease), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeResolvers(leased, path); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != lease+"options timeout:1 attempts:3\n" {
		t.Fatalf("resolv.conf = %q, %v", got, err)
	}
	if err := writeResolvers(filepath.Join(directory, "none"), path); err == nil {
		t.Fatal("a missing lease was accepted")
	}
}

// madt builds an ACPI MADT from its interrupt controller structures.
func madt(structures ...[]byte) []byte {
	table := make([]byte, 44)
	copy(table, "APIC")
	for _, structure := range structures {
		table = append(table, structure...)
	}
	return table
}

func localAPIC(id byte, enabled bool) []byte {
	structure := []byte{0, 8, id, id, 0, 0, 0, 0}
	if enabled {
		structure[4] = 1
	}
	return structure
}

func TestInitNeedsEveryListedCPUOnline(t *testing.T) {
	four := madt(localAPIC(0, true), localAPIC(1, true), localAPIC(2, true), localAPIC(3, true),
		// An I/O APIC and an interrupt source override, as the guest's table has after its vCPUs.
		[]byte{1, 12, 0, 0, 0, 0, 0xc0, 0xfe, 0, 0, 0, 0}, []byte{2, 10, 0, 9, 9, 0, 0, 0, 0x0d, 0})
	x2apic := []byte{9, 16, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0}
	for _, tc := range []struct {
		name   string
		madt   []byte
		online string
		ok     bool
	}{
		{"all started", four, "0-3\n", true},
		{"one failed", four, "0-2\n", false},
		// What the kernel reports when the host hides the interrupt controller: one vCPU
		// present and online.
		{"only the first", four, "0\n", false},
		{"a gap", four, "0-1,3\n", false},
		{"more than the table lists", four, "0-4\n", false},
		{"no online list", four, "", false},
		{"one vCPU", madt(localAPIC(0, true)), "0\n", true},
		{"a disabled entry does not count", madt(localAPIC(0, true), localAPIC(1, true), localAPIC(2, false)), "0-1\n", true},
		{"x2APIC entries count", madt(localAPIC(0, true), x2apic), "0-1\n", true},
		{"no table", nil, "0-3\n", false},
		{"a table with no vCPU", madt(), "0\n", false},
		{"a structure past the end", append(madt(localAPIC(0, true)), 0, 8, 1), "0\n", false},
		{"a structure with no length", append(madt(localAPIC(0, true)), 0, 0), "0\n", false},
		{"half a structure header", append(madt(localAPIC(0, true)), 0), "0\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			madtPath, onlinePath := filepath.Join(dir, "APIC"), filepath.Join(dir, "online")
			if tc.madt != nil {
				if err := os.WriteFile(madtPath, tc.madt, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.online != "" {
				if err := os.WriteFile(onlinePath, []byte(tc.online), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if allCPUsOnline(madtPath, onlinePath) != tc.ok {
				t.Fatalf("allCPUsOnline=%v; expected %v", !tc.ok, tc.ok)
			}
		})
	}
}

func TestForwardConfigEnvIsWhitelisted(t *testing.T) {
	t.Setenv("STOGAS_ENVIRONMENT", "")
	t.Setenv("STOGAS_CLOUDFLARE_ACCESS_CLIENT_ID", "")
	t.Setenv("STOGAS_CLOUDFLARE_ACCESS_CLIENT_SECRET", "")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("STOGAS_EVIDENCE_ORIGIN", "")

	path := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(path, []byte(`
STOGAS_ENVIRONMENT=staging
STOGAS_CLOUDFLARE_ACCESS_CLIENT_ID=access-client
STOGAS_CLOUDFLARE_ACCESS_CLIENT_SECRET=access-secret
OPENAI_API_KEY=host-openai
STOGAS_EVIDENCE_ORIGIN=https://host.example
`), 0o600); err != nil {
		t.Fatal(err)
	}

	loadEnv(io.Discard, path, forwardConfigKeys)

	if got := os.Getenv("STOGAS_ENVIRONMENT"); got != "staging" {
		t.Fatalf("STOGAS_ENVIRONMENT = %q, want staging", got)
	}
	if got := os.Getenv("STOGAS_CLOUDFLARE_ACCESS_CLIENT_ID"); got != "access-client" {
		t.Fatalf("STOGAS_CLOUDFLARE_ACCESS_CLIENT_ID = %q, want access-client", got)
	}
	if got := os.Getenv("STOGAS_CLOUDFLARE_ACCESS_CLIENT_SECRET"); got != "access-secret" {
		t.Fatalf("STOGAS_CLOUDFLARE_ACCESS_CLIENT_SECRET = %q, want access-secret", got)
	}
	if got := os.Getenv("OPENAI_API_KEY"); got != "" {
		t.Fatalf("OPENAI_API_KEY should not be accepted from forward config, got %q", got)
	}
	if got := os.Getenv("STOGAS_EVIDENCE_ORIGIN"); got != "" {
		t.Fatalf("STOGAS_EVIDENCE_ORIGIN should not be accepted from forward config, got %q", got)
	}
}

func TestFallbackEnvIsLocalOnly(t *testing.T) {
	if !localEnvironment("local") || !localEnvironment(" LOCAL ") {
		t.Fatal("expected the explicit local environment to allow fallback env")
	}
	if localEnvironment("") || localEnvironment("test") || localEnvironment("testing") || localEnvironment("staging") || localEnvironment("production") || localEnvironment("prod") {
		t.Fatal("non-local environments must not load fallback env")
	}
}

func TestLoadEnvReportsInvalidEnvironmentValues(t *testing.T) {
	t.Setenv("STOGAS_ENVIRONMENT", "local")
	var output bytes.Buffer

	path := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(path, []byte("STOGAS_ENVIRONMENT=staging\x00invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	loadEnv(&output, path, forwardConfigKeys)

	if got := os.Getenv("STOGAS_ENVIRONMENT"); got != "local" {
		t.Fatalf("STOGAS_ENVIRONMENT = %q, want unchanged local value", got)
	}
	const invalid = "{\"errorType\":\"Error\",\"event\":\"guest_init_warning\",\"reasonCode\":\"invalid_configuration_line\",\"severity\":\"warn\"}\n"
	if got := output.String(); got != invalid {
		t.Fatalf("init log = %q, want %q", got, invalid)
	}
}

func TestInitLogsContainOnlyFixedFields(t *testing.T) {
	var output bytes.Buffer

	path := filepath.Join(t.TempDir(), "secret-config-path")
	contents := "secret malformed line\nSECRET_KEY=secret-value\nOTHER_SECRET=other-value\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}

	loadEnv(&output, path, forwardConfigKeys)

	const invalid = "{\"errorType\":\"Error\",\"event\":\"guest_init_warning\",\"reasonCode\":\"invalid_configuration_line\",\"severity\":\"warn\"}\n"
	const unsupported = "{\"errorType\":\"Error\",\"event\":\"guest_init_warning\",\"reasonCode\":\"unsupported_configuration_key\",\"severity\":\"warn\"}\n"
	if got, want := output.String(), invalid+unsupported; got != want {
		t.Fatalf("init log = %q, want %q", got, want)
	}
	for _, secret := range []string{"secret-config-path", "secret malformed line", "SECRET_KEY", "secret-value", "OTHER_SECRET", "other-value"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("init log exposed %q: %s", secret, output.String())
		}
	}
}

func TestInitSuccessLogOmitsErrorType(t *testing.T) {
	var output bytes.Buffer

	writeInitEvent(&output, "guest_init_probe", "info", initUpstreamConnectionOK)

	const expected = "{\"event\":\"guest_init_probe\",\"reasonCode\":\"upstream_connection_succeeded\",\"severity\":\"info\"}\n"
	if output.String() != expected {
		t.Fatalf("init log = %q, want %q", output.String(), expected)
	}
}

func TestProbeAddressRequiresAnHTTPOrigin(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{input: "http://127.0.0.1/v1", want: "127.0.0.1:80"},
		{input: "https://api.example/v1", want: "api.example:443"},
		{input: "https://[2001:db8::1]:8443/v1", want: "[2001:db8::1]:8443"},
	} {
		got, err := probeAddress(test.input)
		if err != nil || got != test.want {
			t.Fatalf("probeAddress(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
	for _, input := range []string{"api.example/v1", "file:///etc/passwd", "http:///v1"} {
		if _, err := probeAddress(input); err == nil {
			t.Fatalf("probeAddress(%q) accepted an invalid upstream URL", input)
		}
	}
}
