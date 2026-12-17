package redaction

import (
	"bytes"
	"errors"
	"testing"
)

func TestIPAddressPresentations(t *testing.T) {
	t.Parallel()
	policy := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternIPAddress}})
	tests := []struct {
		source    string
		want      string
		wantItems uint32
	}{
		{source: "public 8.8.8.8.", want: "public <IP_ADDRESS>."},
		{source: "private 192.168.1.1, loopback 127.0.0.1", want: "private <IP_ADDRESS>, loopback <IP_ADDRESS>", wantItems: 2},
		{source: "bounds 0.0.0.0 and 255.255.255.255", want: "bounds <IP_ADDRESS> and <IP_ADDRESS>", wantItems: 2},
		{source: "port 10.0.0.1:8443", want: "port <IP_ADDRESS>:8443"},
		{source: "cidr 10.0.0.0/8", want: "cidr <IP_ADDRESS>/8"},
		{source: "v6 2001:4860:4860::8888", want: "v6 <IP_ADDRESS>"},
		{source: "full 2001:0DB8:85A3:0000:0000:8A2E:0370:7334", want: "full <IP_ADDRESS>"},
		{source: "loopback ::1.", want: "loopback <IP_ADDRESS>."},
		{source: "letters dead:beef::cafe", want: "letters <IP_ADDRESS>"},
		{source: "host DbServer/10.0.0.1:9042", want: "host DbServer/<IP_ADDRESS>:9042"},
		{source: "https://api.contoso.com/hosts/10.0.0.1-primary", want: "https://api.contoso.com/hosts/<IP_ADDRESS>-primary"},
		{source: "range 10.0.0.1-10.0.0.50", want: "range <IP_ADDRESS>-<IP_ADDRESS>", wantItems: 2},
		{source: "mapped ::ffff:192.0.2.128", want: "mapped <IP_ADDRESS>"},
		{source: "zone fe80::1%eth0", want: "zone <IP_ADDRESS>"},
		{source: "zone fe80::1%eth0.", want: "zone <IP_ADDRESS>."},
		// A colon may end a zone, and the run after it is matched on its own.
		{source: "zone fe80::1%eth0:443", want: "zone <IP_ADDRESS>:443"},
		{source: "zones fe80::1%eth0::2", want: "zones <IP_ADDRESS><IP_ADDRESS>", wantItems: 2},
		{source: "bracket [2001:db8::1]:443", want: "bracket [<IP_ADDRESS>]:443"},
		{source: "URL https://[2001:db8::2]/v1", want: "URL https://[<IP_ADDRESS>]/v1"},
		{source: "cidr 2001:db8::/32", want: "cidr <IP_ADDRESS>/32"},
		{source: "hex dead:beef:cafe:babe:feed:face:1234:5678", want: "hex <IP_ADDRESS>"},
		{source: "label IP:192.168.1.1", want: "label IP:<IP_ADDRESS>"},
		// An IPv6-like run that is not an address must not hide the IPv4 addresses in it.
		{source: "pair :0.0.0.0:0.0.0.0", want: "pair :<IP_ADDRESS>:<IP_ADDRESS>", wantItems: 2},
		{source: "tail a::b:c::10.0.0.1", want: "tail a::b:c::<IP_ADDRESS>"},
		// Its parts are then scanned as a second pass would see them.
		{source: "prefix 2001:db8::192.0.2.1:", want: "prefix <IP_ADDRESS><IP_ADDRESS>:", wantItems: 2},
	}
	for _, test := range tests {
		wantItems := test.wantItems
		if wantItems == 0 {
			wantItems = 1
		}
		redactor := NewWithPolicy(policy)
		out, changed, err := redactor.redactBytes([]byte(test.source))
		if err != nil || !changed || string(out) != test.want || redactor.Summary().ItemsRedacted != wantItems {
			t.Errorf("redaction of %q = %q, want %q, changed=%t summary=%#v err=%v", test.source, out, test.want, changed, redactor.Summary(), err)
		}
	}
}

func TestInvalidAndEmbeddedIPLikeValuesRemainVisible(t *testing.T) {
	t.Parallel()
	policy := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternIPAddress}})
	for _, source := range []string{
		"192.168.1",
		"192.168.1.256",
		"192.168.001.1",
		"1.2.3.4.5",
		"x192.168.1.1",
		"192.168.1.1x",
		"v1.2.3.4",
		"12:30:45",
		"aa:bb:cc:dd:ee:ff",
		"2001:db8:::1",
		"2001:db8::g1",
		"2001:db8::1x",
		"1:2:3:4:5:6:7:8:9",
		"::ffff:999.1.1.1",
		"library-1.2.3.4.tar.gz",
		// Versions and sections.
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36 Edg/119.0.0.0",
		"rv:1.9.2.28", "Version=4.0.0.0, Culture=neutral", `[assembly: AssemblyVersion("1.0.0.0")]`, `"fileVersion": "1.2.3.4"`, "<FileVersion>1.0.0.0</FileVersion>",
		`<bindingRedirect oldVersion="0.0.0.0-4.5.0.0" newVersion="4.5.0.0" />`, "release/1.2.3.4", "v8: '14.3.127.18-node.10'", "1.2.3.4-rc1", "1.2.0.4+metadata", "6.2.1.4-r0",
		"According to RFC 5280, Section 4.2.1.6", "https://tools.ietf.org/html/rfc7231#section-3.1.3.2", "§7.17.7.4 and § 13.2.5.73",
		// The scope operator.
		"main :: IO ()", "std::cout << A::B << Cafe::Face();", "use crate::ab::{self, cd};", "$1::bigint",
		"550e8400-e29b-41d4-a716-446655440000",
		"https://host.invalid:443",
	} {
		redactor := NewWithPolicy(policy)
		out, changed, err := redactor.redactBytes([]byte(source))
		if err != nil || changed || string(out) != source || redactor.Summary().ItemsRedacted != 0 {
			t.Errorf("invalid IP-like value %q became %q, changed=%t summary=%#v err=%v", source, out, changed, redactor.Summary(), err)
		}
	}
}

func TestIPAddressesAreOptInAndExactlyCounted(t *testing.T) {
	t.Parallel()
	source := []byte("alice@corp.io 10.0.0.1 [2001:db8::1]")
	defaultRedactor := newTestRedactor()
	defaultOut, changed, err := defaultRedactor.redactBytes(source)
	if err != nil || !changed || string(defaultOut) != "<EMAIL_ADDRESS> 10.0.0.1 [2001:db8::1]" || defaultRedactor.Summary().ItemsRedacted != 1 {
		t.Fatalf("default IP behavior output=%q changed=%t summary=%#v err=%v", defaultOut, changed, defaultRedactor.Summary(), err)
	}

	policy := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternIPAddress}})
	ipRedactor := NewWithPolicy(policy)
	ipOut, changed, err := ipRedactor.redactBytes(source)
	if err != nil || !changed || string(ipOut) != "alice@corp.io <IP_ADDRESS> [<IP_ADDRESS>]" || ipRedactor.Summary().ItemsRedacted != 2 {
		t.Fatalf("IP-only behavior output=%q changed=%t summary=%#v err=%v", ipOut, changed, ipRedactor.Summary(), err)
	}
}

func FuzzIPAddressRedaction(f *testing.F) {
	for _, seed := range []string{
		"8.8.8.8",
		"192.168.001.1",
		"[2001:db8::1]:443",
		"fe80::1%eth0",
		"::ffff:192.0.2.128",
		"aa:bb:cc:dd:ee:ff",
		"\x00\xff malformed",
	} {
		f.Add([]byte(seed))
	}
	policy, err := CompilePolicy(Options{Patterns: []Pattern{PatternIPAddress}})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, source []byte) {
		redactor := NewWithPolicy(policy)
		out, changed, err := redactor.redactBytes(source)
		if errors.Is(err, ErrMatchLimit) {
			return
		}
		if err != nil || changed != !bytes.Equal(source, out) || changed != (redactor.Summary().ItemsRedacted > 0) {
			t.Fatalf("IP result output=%q changed=%t summary=%#v err=%v", out, changed, redactor.Summary(), err)
		}
		stable, changed, err := NewWithPolicy(policy).redactBytes(out)
		if err != nil || changed || !bytes.Equal(stable, out) {
			t.Fatalf("IP output was not stable: output=%q changed=%t err=%v", stable, changed, err)
		}
	})
}
