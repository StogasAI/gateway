package stogashttp

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func gzipLines(t *testing.T, lines ...string) []byte {
	t.Helper()
	var out bytes.Buffer
	writer := gzip.NewWriter(&out)
	if _, err := writer.Write([]byte(strings.Join(lines, "\n") + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// storedLists stands for the evidence origins, which deliver the index that
// names each list's version and the bytes of each version.
type storedLists struct {
	mu         sync.Mutex
	generation int64
	versions   map[string]int64
	sources    map[string]string
	data       map[string][]byte
	// err makes every origin fail to deliver the index, and undelivered the
	// versions.
	err         error
	undelivered bool
	downloads   int
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *storedLists) NetworkListIndex(context.Context, int64) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	index := networkListIndex{Generation: s.generation, Lists: map[string]networkListVersion{}}
	for kind, source := range s.sources {
		index.Lists[kind] = networkListVersion{Version: s.versions[kind], Source: source, SHA256: digestOf(s.data[kind]), Size: int64(len(s.data[kind]))}
	}
	return json.Marshal(index)
}

func (s *storedLists) NetworkList(_ context.Context, version int64, digest string, size, limit int64) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.downloads++
	if s.undelivered {
		return nil, errors.New("no origin delivered the list")
	}
	for kind, data := range s.data {
		if s.versions[kind] == version && digestOf(data) == digest && int64(len(data)) == size && size <= limit {
			return data, nil
		}
	}
	return nil, errors.New("artifact delivery failed with HTTP 404")
}

func (s *storedLists) store(kind, source string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.generation++
	s.versions[kind], s.sources[kind], s.data[kind] = s.generation, source, data
}

func testLists(t *testing.T) *storedLists {
	return &storedLists{
		generation: 1,
		versions:   map[string]int64{"countries": 1, "asns": 1, "tor": 1, "vpn": 1, "hosting": 1, "sanctioned": 1},
		sources: map[string]string{
			"countries": "dbip-country-lite-2026-11", "asns": "dbip-asn-lite-2026-11", "tor": "sha256-1", "vpn": "x4bnet-1",
			"hosting": "x4bnet-1", "sanctioned": "dbip-city-lite-2026-11 CU,IR",
		},
		data: map[string][]byte{
			// DB-IP's files start at the first address, leave gaps and end with IPv6.
			"countries": gzipLines(t,
				"0.0.0.0,0.255.255.255,ZZ", "1.0.0.0,1.0.0.255,AU", "198.51.100.0,198.51.100.127,US",
				"198.51.100.128,198.51.100.255,DE", "2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,FR"),
			"asns": gzipLines(t,
				`1.0.0.0,1.0.0.255,13335,"Cloudflare, Inc."`, `198.51.100.0,198.51.100.255,64496,"Example"`,
				`203.0.113.0,203.0.113.255,64497,"Hosting, Inc."`, `2001:db8::,2001:db8::ffff,64498,"Six"`),
			"tor":     gzipLines(t, "198.51.100.7", "2001:db8::7"),
			"vpn":     gzipLines(t, "64496"),
			"hosting": gzipLines(t, "64497", "64498"),
			// Control keeps a place's ranges from an earlier month after the
			// ranges of the current one, so they come in any order.
			"sanctioned": gzipLines(t, "203.0.113.0,203.0.113.15,CU", "2001:db8::,2001:db8::ffff,IR", "198.51.100.200,198.51.100.210,IR"),
		},
	}
}

func TestNetworkListsGiveEachAddressItsFacts(t *testing.T) {
	lists := testLists(t)
	n := startNetworkLists(t.Context(), lists, nil)
	defer n.close()
	for address, want := range map[string]policy.Client{
		// A gap between ranges and the space after the last range have no facts.
		"0.0.0.1":         {},
		"1.0.0.0":         {Country: "AU", AS: 13335},
		"1.0.1.0":         {},
		"198.51.100.7":    {Country: "US", AS: 64496, TorExit: true, VPN: true},
		"198.51.100.127":  {Country: "US", AS: 64496, VPN: true},
		"198.51.100.128":  {Country: "DE", AS: 64496, VPN: true},
		"198.51.100.255":  {Country: "DE", AS: 64496, VPN: true},
		"198.51.101.0":    {},
		"203.0.113.9":     {AS: 64497, Hosting: true},
		"255.255.255.255": {},
		"2001:db8::7":     {Country: "FR", AS: 64498, TorExit: true, Hosting: true},
		"2001:db8::1:0":   {Country: "FR"},
		"2001:db9::":      {},
		"::":              {},
	} {
		want.Address = netip.MustParseAddr(address)
		if got := n.client(want.Address); got != want {
			t.Errorf("%s: %+v, want %+v", address, got, want)
		}
	}
	status := n.diagnostics()
	if len(status.Sources) != 6 || status.CheckedAt.IsZero() {
		t.Fatalf("status %+v", status)
	}
	// Without its lists the gateway knows nothing about an address.
	var none *networkLists
	if got := none.client(netip.MustParseAddr("198.51.100.7")); got.Missing != policy.CountryList|policy.ASList|policy.TorExitList|policy.VPNList|policy.HostingList {
		t.Fatalf("no lists: %+v", got)
	}
}

func TestNetworkListsRefuseMalformedLists(t *testing.T) {
	for kind, lines := range map[string][]string{
		"countries":  {"198.51.100.0,198.51.100.255,us"},
		"asns":       {"198.51.100.0,198.51.100.255,AS64496"},
		"tor":        {"198.51.100.7", "exit"},
		"vpn":        {"0"},
		"hosting":    {"AS64496"},
		"sanctioned": {"198.51.100.0,198.51.100.255", "203.0.113.0,203.0.113.255,CU"},
	} {
		if err := (&networkTables{}).read(kind, gzipLines(t, lines...)); err == nil {
			t.Errorf("%s accepted %q", kind, lines)
		}
	}
	for name, lines := range map[string][]string{
		"overlap":  {"198.51.100.0,198.51.100.255,US", "198.51.100.255,198.51.101.0,US"},
		"order":    {"198.51.101.0,198.51.101.255,US", "198.51.100.0,198.51.100.255,US"},
		"reversed": {"198.51.100.255,198.51.100.0,US"},
		"families": {"198.51.100.0,2001:db8::,US"},
		"mapped":   {"::ffff:198.51.100.0,::ffff:198.51.100.255,US"},
		"fields":   {"198.51.100.0,198.51.100.255"},
	} {
		if err := (&networkTables{}).read("countries", gzipLines(t, lines...)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := (&networkTables{}).read("countries", []byte("not gzip")); err == nil {
		t.Fatal("read text that is not gzip")
	}
}

// A list that fails to load keeps its last version, and a list that never
// loaded stays missing, while the other lists load.
func TestNetworkListsKeepTheirLastVersion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Two hours hold at least one check at any point of the schedule.
		checkAgain := func() {
			time.Sleep(2 * networkListsCheckInterval)
			synctest.Wait()
		}
		lists := testLists(t)
		lists.store("tor", "sha256-bad", gzipLines(t, "exit"))
		n := startNetworkLists(t.Context(), lists, nil)
		defer n.close()
		address := netip.MustParseAddr("198.51.100.7")
		if got := n.client(address); got.Missing != policy.TorExitList || got.Country != "US" {
			t.Fatalf("a malformed list loaded: %+v", got)
		}
		if !n.diagnostics().CheckedAt.IsZero() {
			t.Fatal("a failed check counted as a success")
		}
		// Its bytes cannot change, so the version that does not parse is not
		// downloaded again.
		downloads := lists.downloads
		checkAgain()
		if lists.downloads != downloads || n.client(address).Missing != policy.TorExitList {
			t.Fatalf("downloads %d after %d", lists.downloads, downloads)
		}

		lists.store("tor", "sha256-2", gzipLines(t, "198.51.100.7"))
		lists.store("countries", "dbip-country-lite-2026-12", gzipLines(t, "198.51.100.0,198.51.100.255,CA"))
		checkAgain()
		if got := n.client(address); got.Missing != 0 || !got.TorExit || got.Country != "CA" {
			t.Fatalf("changed lists did not load: %+v", got)
		}
		// Only the changed lists were downloaded again.
		if lists.downloads-downloads != 2 || n.diagnostics().CheckedAt.IsZero() {
			t.Fatalf("downloads %d after %d, status %+v", lists.downloads, downloads, n.diagnostics())
		}

		lists.store("countries", "dbip-country-lite-2027-01", gzipLines(t, "bad"))
		lists.mu.Lock()
		delete(lists.sources, "tor")
		lists.mu.Unlock()
		checked := n.diagnostics().CheckedAt
		checkAgain()
		if got := n.client(address); got.Country != "CA" || !got.TorExit {
			t.Fatalf("a failed reload replaced a list: %+v", got)
		}
		if status := n.diagnostics(); !status.CheckedAt.Equal(checked) || status.Sources["countries"] != "dbip-country-lite-2026-12" {
			t.Fatalf("status %+v", status)
		}

		// Origins that deliver nothing leave the loaded lists in place, and the
		// list loads once they deliver it.
		lists.store("countries", "dbip-country-lite-2027-02", gzipLines(t, "198.51.100.0,198.51.100.255,MX"))
		lists.mu.Lock()
		lists.undelivered = true
		lists.mu.Unlock()
		checkAgain()
		if got := n.client(address); got.Country != "CA" {
			t.Fatalf("an undelivered list replaced the loaded one: %+v", got)
		}
		lists.mu.Lock()
		lists.undelivered = false
		lists.mu.Unlock()
		checkAgain()
		if got := n.client(address); got.Country != "MX" {
			t.Fatalf("the delivered list did not load: %+v", got)
		}

		// An older index, as a replica that lags serves, changes nothing.
		lists.mu.Lock()
		newest := lists.generation
		lists.generation, lists.sources["countries"], lists.data["countries"] = 1, "dbip-country-lite-2026-11", gzipLines(t, "198.51.100.0,198.51.100.255,US")
		lists.mu.Unlock()
		checkAgain()
		if got := n.client(address); got.Country != "MX" {
			t.Fatalf("an older index replaced a list: %+v", got)
		}
		lists.mu.Lock()
		lists.generation = newest
		lists.mu.Unlock()
		lists.store("countries", "dbip-country-lite-2027-03", gzipLines(t, "198.51.100.0,198.51.100.255,BR"))
		checkAgain()
		if got := n.client(address); got.Country != "BR" {
			t.Fatalf("a newer index did not load: %+v", got)
		}

		// An index that no origin delivers changes nothing, and a gateway that
		// starts without one loads the lists once an origin delivers it.
		lists.store("tor", "sha256-3", gzipLines(t, "198.51.100.7"))
		lists.mu.Lock()
		lists.err = errors.New("no origin delivered the index")
		lists.mu.Unlock()
		checkAgain()
		if got := n.client(address); got.Country != "BR" {
			t.Fatalf("a failed check dropped the lists: %+v", got)
		}
		started := startNetworkLists(t.Context(), lists, nil)
		defer started.close()
		if _, loaded := started.sanctioned(address); loaded {
			t.Fatal("lists loaded without an index")
		}
		lists.mu.Lock()
		lists.err = nil
		lists.mu.Unlock()
		time.Sleep(2 * networkListsLoadInterval)
		synctest.Wait()
		if got := started.client(address); got.Missing != 0 || got.Country != "BR" {
			t.Fatalf("the lists did not load once an origin delivered the index: %+v", got)
		}
	})
}

// A gateway checks once an hour, and every minute while a list has never
// loaded, such as one that Control has not stored yet.
func TestNetworkListsCheckHourlyAndEveryMinuteWhileAListIsMissing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lists := testLists(t)
		lists.mu.Lock()
		delete(lists.sources, "sanctioned")
		lists.mu.Unlock()
		n := startNetworkLists(t.Context(), lists, nil)
		defer n.close()
		address := netip.MustParseAddr("203.0.113.1")
		if _, loaded := n.sanctioned(address); loaded || !n.diagnostics().CheckedAt.IsZero() {
			t.Fatal("a list that Control has not stored counted as loaded")
		}
		lists.store("sanctioned", "dbip-city-lite-2026-12 CU", gzipLines(t, "203.0.113.0,203.0.113.15,CU"))
		// The check that loads the list comes within the second before loadedAt.
		started := time.Now()
		for {
			time.Sleep(time.Second)
			synctest.Wait()
			if _, loaded := n.sanctioned(address); loaded {
				break
			}
		}
		loadedAt := time.Now()
		if retry := loadedAt.Sub(started); retry < networkListsLoadInterval*9/10 || retry > networkListsLoadInterval*11/10+time.Second {
			t.Fatalf("the missing list loaded after %s", retry)
		}
		if listed, _ := n.sanctioned(address); !listed || n.diagnostics().CheckedAt.IsZero() {
			t.Fatal("the stored list did not complete the check")
		}

		lists.store("tor", "sha256-2", gzipLines(t, "203.0.113.1"))
		time.Sleep(networkListsCheckInterval*9/10 - 2*time.Second)
		synctest.Wait()
		if n.client(address).TorExit {
			t.Fatal("a gateway with every list loaded checked again within the hour")
		}
		time.Sleep(networkListsCheckInterval/5 + 2*time.Second)
		synctest.Wait()
		if !n.client(address).TorExit {
			t.Fatal("the hourly check did not load a changed list")
		}
	})
}
