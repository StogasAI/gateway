package stogashttp

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// Control replaces the Tor exit list about every hour and the other lists
// monthly or when it deploys. A check reads one short row a list from the
// database and downloads only the lists whose version changed, so a gateway
// checks once an hour. Its first check comes at a random point of the first
// hour and each later wait varies by a tenth, so a fleet that starts together
// downloads a new list at different times instead of all at once.
const networkListsCheckInterval = time.Hour

// A check that leaves a list unloaded or out of date is tried again after a
// minute, and after twice as long each further time, up to the check
// interval. This loads the lists soon after Control stores them in a new or
// reset database, without downloading a list every minute while an origin
// fails.
const networkListsRetryInterval = time.Minute

// The largest list, DB-IP's AS numbers, is about 30 MiB of text. A list four
// times larger, as text or as gzip, is not one that Control stored.
const maxNetworkListBytes = 128 << 20

// networkListKinds are the lists that access policies read, by the kind that
// Control stores each one as.
var networkListKinds = map[string]policy.NetworkLists{
	"countries": policy.CountryList, "asns": policy.ASList, "tor": policy.TorExitList,
	"vpn": policy.VPNList, "hosting": policy.HostingList,
}

// sanctionedListKind is the list of networks in sanctioned places, which the
// gateway refuses before it reads a request.
const sanctionedListKind = "sanctioned"

func knownNetworkList(kind string) bool {
	_, known := networkListKinds[kind]
	return known || kind == sanctionedListKind
}

// networkListVersions names the current version of each list.
type networkListVersions interface {
	NetworkLists(context.Context) (map[string]billing.NetworkListVersion, error)
}

// networkListFiles downloads a version of a list by its SHA-256.
type networkListFiles interface {
	NetworkList(ctx context.Context, digest string, size, limit int64) ([]byte, error)
}

// networkLists holds the lists that admission and access policies read. A
// failed reload keeps the previous version of a list, and a list that never
// loaded fails the requests that need it until it does.
type networkLists struct {
	tables atomic.Pointer[networkTables]
	status atomic.Pointer[networkListsStatus]
	// refused names the version of each list that downloaded intact and did
	// not parse. Its bytes never change, so it is not downloaded again. Only
	// the start and then the refresh goroutine use it, one after the other.
	refused map[string]string
	stop    context.CancelFunc
	done    chan struct{}
}

// networkTables is one immutable set of loaded lists. A nil table is a list
// that has not loaded.
type networkTables struct {
	// digests and sources name the loaded version of each list.
	digests map[string]string
	sources map[string]string
	// countries gives each address the index of its code in countryCodes,
	// where 0 is no country.
	countries    *addressTable[uint8]
	countryCodes []string
	asns         *addressTable[uint32]
	torExits     map[netip.Addr]struct{}
	vpn, hosting map[uint32]struct{}
	// sanctioned holds sorted ranges, which do not touch one another.
	sanctioned []networkRange
}

// networkListsStatus names the version of each list in use and when a check
// last found every list loaded and current. A failing check leaves CheckedAt
// behind, and it stays empty until every list has loaded, which the monitor
// reports.
type networkListsStatus struct {
	Sources   map[string]string `json:"sources"`
	CheckedAt time.Time         `json:"checkedAt,omitzero"`
}

// startNetworkLists loads the lists before the gateway accepts requests. Only
// a failed database read stops the start: a list that Control has not stored,
// that no origin delivers or that does not parse fails only the requests that
// need it.
func startNetworkLists(ctx context.Context, versions networkListVersions, files networkListFiles, logger schemas.Logger) (*networkLists, error) {
	n := &networkLists{refused: map[string]string{}, done: make(chan struct{})}
	n.tables.Store(&networkTables{digests: map[string]string{}, sources: map[string]string{}})
	n.status.Store(&networkListsStatus{Sources: map[string]string{}})
	current, err := versions.NetworkLists(ctx)
	if err != nil {
		return nil, err
	}
	failures, wait := 0, rand.N(networkListsCheckInterval)
	if err := n.install(ctx, files, current); err != nil {
		failures, wait = 1, nextNetworkListsCheck(1)
		if logger != nil {
			logger.Warn("network lists: %s", err)
		}
	}
	refresh, stop := context.WithCancel(context.Background())
	n.stop = stop
	go func() {
		defer close(n.done)
		timer := time.NewTimer(wait)
		defer timer.Stop()
		for {
			select {
			case <-refresh.Done():
				return
			case <-timer.C:
				if err := n.load(refresh, versions, files); err == nil {
					failures = 0
				} else if refresh.Err() == nil {
					failures++
					if logger != nil {
						logger.Warn("network list refresh failed: %s", err)
					}
				}
				timer.Reset(nextNetworkListsCheck(failures))
			}
		}
	}()
	return n, nil
}

// nextNetworkListsCheck is the wait after a check that ended with the given
// number of failed checks in a row, varied by a tenth.
func nextNetworkListsCheck(failures int) time.Duration {
	wait := networkListsCheckInterval
	if failures > 0 {
		wait = min(networkListsRetryInterval<<min(failures-1, 8), networkListsCheckInterval)
	}
	return wait - wait/10 + rand.N(wait/5)
}

func (n *networkLists) load(ctx context.Context, versions networkListVersions, files networkListFiles) error {
	current, err := versions.NetworkLists(ctx)
	if err != nil {
		return err
	}
	return n.install(ctx, files, current)
}

// install downloads and reads each list whose version changed. A kind that
// Control no longer stores keeps its loaded version, and one that Control has
// never stored fails the check.
func (n *networkLists) install(ctx context.Context, files networkListFiles, versions map[string]billing.NetworkListVersion) error {
	current := n.tables.Load()
	next := *current
	next.digests, next.sources = maps.Clone(current.digests), maps.Clone(current.sources)
	var failures []error
	for _, kind := range slices.Sorted(maps.Keys(networkListKinds)) {
		if _, stored := versions[kind]; !stored && !next.loaded(kind) {
			failures = append(failures, fmt.Errorf("%s: Control has not stored the list", kind))
		}
	}
	if _, stored := versions[sanctionedListKind]; !stored && next.sanctioned == nil {
		failures = append(failures, fmt.Errorf("%s: Control has not stored the list", sanctionedListKind))
	}
	for _, kind := range slices.Sorted(maps.Keys(versions)) {
		version := versions[kind]
		if !knownNetworkList(kind) || current.digests[kind] == version.SHA256 {
			continue
		}
		if n.refused[kind] == version.SHA256 {
			failures = append(failures, fmt.Errorf("%s: version %s does not parse", kind, version.Source))
			continue
		}
		data, err := files.NetworkList(ctx, version.SHA256, version.SizeBytes, maxNetworkListBytes)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", kind, err))
			continue
		}
		if err := next.read(kind, data); err != nil {
			n.refused[kind] = version.SHA256
			failures = append(failures, fmt.Errorf("%s: %w", kind, err))
			continue
		}
		next.digests[kind], next.sources[kind] = version.SHA256, version.Source
	}
	n.tables.Store(&next)
	status := &networkListsStatus{Sources: next.sources, CheckedAt: n.status.Load().CheckedAt}
	if len(failures) == 0 {
		status.CheckedAt = time.Now().UTC()
	}
	n.status.Store(status)
	return errors.Join(failures...)
}

// loaded says whether a policy list has loaded.
func (t *networkTables) loaded(kind string) bool {
	switch kind {
	case "countries":
		return t.countries != nil
	case "asns":
		return t.asns != nil
	case "tor":
		return t.torExits != nil
	case "vpn":
		return t.vpn != nil
	default:
		return t.hosting != nil
	}
}

// read replaces one list with gzip text: lines of first,last,value for the
// countries and AS numbers, of which DB-IP adds further fields to the AS
// numbers; one address a line for the Tor exits; one AS number a line for
// VPN and hosting networks; lines of first,last,place for the sanctioned
// networks, in any order. A list that does not parse leaves t unchanged.
func (t *networkTables) read(kind string, data []byte) error {
	unzipped, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	limited := &io.LimitedReader{R: unzipped, N: maxNetworkListBytes + 1}
	lines := bufio.NewScanner(limited)
	lines.Buffer(make([]byte, 0, 64<<10), 64<<10)
	next := *t
	switch kind {
	case "countries":
		codes := []string{""}
		index := map[string]uint8{"": 0}
		next.countries, err = readAddressTable(lines, func(value string) (uint8, error) {
			if value == "ZZ" {
				return 0, nil
			}
			if len(value) != 2 || value[0] < 'A' || value[0] > 'Z' || value[1] < 'A' || value[1] > 'Z' {
				return 0, fmt.Errorf("%q is not a country code", value)
			}
			if _, ok := index[value]; !ok {
				if len(codes) == 256 {
					return 0, errors.New("too many country codes")
				}
				index[value] = uint8(len(codes))
				codes = append(codes, value)
			}
			return index[value], nil
		})
		next.countryCodes = codes
	case "asns":
		next.asns, err = readAddressTable(lines, parseASN)
	case "tor":
		exits := map[netip.Addr]struct{}{}
		for err == nil && lines.Scan() {
			address, parseErr := netip.ParseAddr(lines.Text())
			if parseErr != nil || address.Zone() != "" {
				err = fmt.Errorf("%q is not an address", lines.Text())
			}
			exits[address.Unmap()] = struct{}{}
		}
		next.torExits = exits
	case "vpn", "hosting":
		numbers := map[uint32]struct{}{}
		for err == nil && lines.Scan() {
			number, parseErr := parseASN(lines.Text())
			if parseErr != nil || number == 0 {
				err = fmt.Errorf("%q is not an AS number", lines.Text())
			}
			numbers[number] = struct{}{}
		}
		if kind == "vpn" {
			next.vpn = numbers
		} else {
			next.hosting = numbers
		}
	case sanctionedListKind:
		ranges := []networkRange{}
		for err == nil && lines.Scan() {
			fields := strings.Split(lines.Text(), ",")
			if len(fields) != 3 || fields[2] == "" {
				err = fmt.Errorf("%q is not first,last,place", lines.Text())
				break
			}
			first, errFirst := netip.ParseAddr(fields[0])
			last, errLast := netip.ParseAddr(fields[1])
			if errFirst != nil || errLast != nil {
				err = fmt.Errorf("%q is not a range", lines.Text())
			}
			ranges = append(ranges, networkRange{First: first, Last: last})
		}
		if err == nil {
			next.sanctioned, err = mergeNetworkRanges(ranges)
		}
	}
	if err == nil {
		err = lines.Err()
	}
	if err == nil && limited.N == 0 {
		err = errors.New("list exceeds its size limit")
	}
	if err == nil {
		err = unzipped.Close()
	}
	if err == nil {
		*t = next
	}
	return err
}

func parseASN(value string) (uint32, error) {
	number, err := strconv.ParseUint(value, 10, 32)
	return uint32(number), err
}

// client returns what the lists say about an address.
func (n *networkLists) client(address netip.Addr) policy.Client {
	client := policy.Client{Address: address}
	if n == nil {
		client.Missing = policy.CountryList | policy.ASList | policy.TorExitList | policy.VPNList | policy.HostingList
		return client
	}
	t := n.tables.Load()
	if t.countries == nil {
		client.Missing |= policy.CountryList
	} else {
		client.Country = t.countryCodes[t.countries.lookup(address)]
	}
	if t.asns == nil {
		client.Missing |= policy.ASList
	} else {
		client.AS = t.asns.lookup(address)
	}
	if t.torExits == nil {
		client.Missing |= policy.TorExitList
	} else {
		_, client.TorExit = t.torExits[address]
	}
	if t.vpn == nil {
		client.Missing |= policy.VPNList
	} else if client.AS != 0 {
		_, client.VPN = t.vpn[client.AS]
	}
	if t.hosting == nil {
		client.Missing |= policy.HostingList
	} else if client.AS != 0 {
		_, client.Hosting = t.hosting[client.AS]
	}
	return client
}

func (n *networkLists) diagnostics() *networkListsStatus {
	if n == nil {
		return nil
	}
	return n.status.Load()
}

func (n *networkLists) close() {
	if n != nil && n.stop != nil {
		n.stop()
		<-n.done
	}
}

// addressTable gives each address the value of the range that holds it. It
// keeps the first address of each range and of each gap between ranges, in
// order, so the last first address at or before an address gives its value.
// A gap has the zero value.
type addressTable[V comparable] struct {
	v4       []uint32
	v4Values []V
	v6       [][2]uint64
	v6Values []V
}

// readAddressTable reads lines of first,last,value, in order of first address
// and without overlaps, as DB-IP lists them. Further fields are ignored.
func readAddressTable[V comparable](lines *bufio.Scanner, parse func(string) (V, error)) (*addressTable[V], error) {
	table := &addressTable[V]{}
	var zero V
	// next4 and next6 are the first addresses after the last range, from which
	// a gap starts.
	var next4 uint64
	var next6 [2]uint64
	var end6 bool
	for lines.Scan() {
		fields := strings.SplitN(lines.Text(), ",", 4)
		if len(fields) < 3 {
			return nil, fmt.Errorf("%q is not first,last,value", lines.Text())
		}
		first, errFirst := netip.ParseAddr(fields[0])
		last, errLast := netip.ParseAddr(fields[1])
		if errFirst != nil || errLast != nil || first.Zone() != "" || last.Zone() != "" || first.Is4() != last.Is4() ||
			last.Less(first) || first.Is4In6() || last.Is4In6() {
			return nil, fmt.Errorf("%q is not a range", lines.Text())
		}
		value, err := parse(fields[2])
		if err != nil {
			return nil, err
		}
		if first.Is4() {
			start := uint64(binary.BigEndian.Uint32(first.AsSlice()))
			if start < next4 {
				return nil, fmt.Errorf("%s overlaps or precedes the range before it", first)
			}
			if start > next4 {
				table.v4, table.v4Values = append(table.v4, uint32(next4)), append(table.v4Values, zero)
			}
			table.v4, table.v4Values = append(table.v4, uint32(start)), append(table.v4Values, value)
			next4 = uint64(binary.BigEndian.Uint32(last.AsSlice())) + 1
			continue
		}
		start := key6(first)
		if end6 || compare6(start, next6) < 0 {
			return nil, fmt.Errorf("%s overlaps or precedes the range before it", first)
		}
		if compare6(start, next6) > 0 {
			table.v6, table.v6Values = append(table.v6, next6), append(table.v6Values, zero)
		}
		table.v6, table.v6Values = append(table.v6, start), append(table.v6Values, value)
		next6, end6 = key6(last.Next()), !last.Next().IsValid()
	}
	if len(table.v4) > 0 && next4 <= math.MaxUint32 {
		table.v4, table.v4Values = append(table.v4, uint32(next4)), append(table.v4Values, zero)
	}
	if len(table.v6) > 0 && !end6 {
		table.v6, table.v6Values = append(table.v6, next6), append(table.v6Values, zero)
	}
	return table, lines.Err()
}

func key6(address netip.Addr) [2]uint64 {
	bytes := address.As16()
	return [2]uint64{binary.BigEndian.Uint64(bytes[:8]), binary.BigEndian.Uint64(bytes[8:])}
}

func compare6(a, b [2]uint64) int {
	if order := cmp.Compare(a[0], b[0]); order != 0 {
		return order
	}
	return cmp.Compare(a[1], b[1])
}

func (t *addressTable[V]) lookup(address netip.Addr) V {
	var zero V
	if address.Is4() {
		index, found := slices.BinarySearch(t.v4, binary.BigEndian.Uint32(address.AsSlice()))
		if !found {
			index--
		}
		if index < 0 {
			return zero
		}
		return t.v4Values[index]
	}
	index, found := slices.BinarySearchFunc(t.v6, key6(address), compare6)
	if !found {
		index--
	}
	if index < 0 {
		return zero
	}
	return t.v6Values[index]
}
