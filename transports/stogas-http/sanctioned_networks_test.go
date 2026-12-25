package stogashttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestSanctionedNetworksMergeRangesAndFindBoundaries(t *testing.T) {
	lists := testLists(t)
	lists.store("sanctioned", "dbip-city-lite-2026-11 CU", gzipLines(t,
		"2001:db8::,2001:db8::ffff,IR",
		"198.51.100.16,198.51.100.31,CU",
		"198.51.100.0,198.51.100.15,CU",
		"198.51.100.8,198.51.100.20,CU",
		"::ffff:192.0.2.0,::ffff:192.0.2.255,KP",
		"255.255.255.255,255.255.255.255,CU",
		"::,::,IR",
	))
	n := startNetworkLists(t.Context(), lists)
	defer n.close()
	if got := len(n.tables.Load().sanctioned); got != 5 {
		t.Fatalf("merged ranges = %d, want 5", got)
	}
	for address, want := range map[string]bool{
		"192.0.1.255": false, "192.0.2.0": true, "192.0.2.255": true, "192.0.3.0": false,
		"198.51.100.0": true, "198.51.100.31": true, "198.51.100.32": false,
		"255.255.255.254": false, "255.255.255.255": true, "::": true, "::1": false,
		"2001:db8::ffff": true, "2001:db8::1:0": false,
	} {
		if got, loaded := n.sanctioned(netip.MustParseAddr(address)); got != want || !loaded {
			t.Errorf("sanctioned(%s) = %v, want %v", address, got, want)
		}
	}
	for _, invalid := range [][]networkRange{
		{{First: netip.MustParseAddr("198.51.100.1"), Last: netip.MustParseAddr("198.51.100.0")}},
		{{First: netip.MustParseAddr("198.51.100.0"), Last: netip.MustParseAddr("2001:db8::")}},
		{{Last: netip.MustParseAddr("198.51.100.0")}},
	} {
		if _, err := mergeNetworkRanges(invalid); err == nil {
			t.Errorf("accepted invalid range %v", invalid)
		}
	}
}

func TestSanctionedNetworksRefuseClientsBeforeReadingRequests(t *testing.T) {
	lists := testLists(t)
	lists.store("sanctioned", "dbip-city-lite-2026-11 CU", gzipLines(t, "198.51.100.0,198.51.100.15,CU"))
	n := startNetworkLists(t.Context(), lists)
	defer n.close()
	s := &Server{networkLists: n, requests: newRequestDrain()}
	called := false
	handler := s.admitLocation(func(*requestContext) { called = true })
	refusal := func(remoteAddr string) (*httptest.ResponseRecorder, string) {
		t.Helper()
		body := &countingRequestReader{reader: strings.NewReader("{}")}
		request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", body)
		request.RemoteAddr = remoteAddr
		response := httptest.NewRecorder()
		handler.ServeHTTP(&testResponseWriter{response}, request)
		if body.reads != 0 {
			t.Fatal("read the body before the client's place was known")
		}
		var answer struct {
			Error struct{ Code string } `json:"error"`
		}
		_ = json.Unmarshal(response.Body.Bytes(), &answer)
		return response, answer.Error.Code
	}

	response, code := refusal("[::ffff:198.51.100.15]:9000")
	if called || response.Code != http.StatusUnavailableForLegalReasons || code != "region_unavailable" ||
		response.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("sanctioned client: %d %s", response.Code, response.Body)
	}
	if refusal("198.51.100.16:9000"); !called {
		t.Fatal("client outside the list was refused")
	}
	called = false
	if response, _ := refusal("nowhere"); called || response.Code != http.StatusServiceUnavailable {
		t.Fatalf("client without an address: %d %s", response.Code, response.Body)
	}
	if !s.admissionReady() {
		t.Fatal("a gateway with the list is not ready")
	}
	// Access policies read the other lists, so each one must load too.
	withoutTor := *n.tables.Load()
	withoutTor.torExits = nil
	n.tables.Store(&withoutTor)
	if s.admissionReady() {
		t.Fatal("a gateway without the Tor exit list is ready")
	}

	// Without the list the gateway cannot tell, so the client's SDK tries
	// another gateway, and the load balancer sends it no connection.
	n.tables.Store(&networkTables{sources: map[string]string{}})
	called = false
	if response, code := refusal("198.51.100.16:9000"); called || response.Code != http.StatusServiceUnavailable ||
		code != "gateway_unavailable" || response.Header().Get("Stogas-Refused") != "?1" {
		t.Fatalf("client admitted without the list: %d %s", response.Code, response.Body)
	}
	if s.admissionReady() {
		t.Fatal("a gateway without the list is ready")
	}
}
