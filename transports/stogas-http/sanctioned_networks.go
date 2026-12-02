package stogashttp

import (
	"errors"
	"net/http"
	"net/netip"
	"slices"
)

// networkRange is an inclusive client address range in one address family.
type networkRange struct{ First, Last netip.Addr }

// mergeNetworkRanges sorts the ranges and joins overlapping or adjacent ones,
// so one binary search finds any address.
func mergeNetworkRanges(ranges []networkRange) ([]networkRange, error) {
	for i, item := range ranges {
		item.First, item.Last = item.First.Unmap(), item.Last.Unmap()
		if !item.First.IsValid() || item.First.Zone() != "" || item.Last.Zone() != "" ||
			item.First.BitLen() != item.Last.BitLen() || item.Last.Less(item.First) {
			return nil, errors.New("invalid sanctioned network range")
		}
		ranges[i] = item
	}
	slices.SortFunc(ranges, func(a, b networkRange) int { return a.First.Compare(b.First) })
	merged := ranges[:0]
	for _, item := range ranges {
		if n := len(merged); n > 0 && (item.First.Compare(merged[n-1].Last) <= 0 || item.First == merged[n-1].Last.Next()) {
			if merged[n-1].Last.Less(item.Last) {
				merged[n-1].Last = item.Last
			}
			continue
		}
		merged = append(merged, item)
	}
	return merged, nil
}

// sanctioned says whether the sanctions list holds an address, and whether
// the list has loaded. Only servers that tests build have no lists, and they
// admit every client.
func (n *networkLists) sanctioned(address netip.Addr) (listed, loaded bool) {
	if n == nil {
		return false, true
	}
	ranges := n.tables.Load().sanctioned
	if ranges == nil {
		return false, false
	}
	_, listed = slices.BinarySearchFunc(ranges, address, func(item networkRange, address netip.Addr) int {
		if item.Last.Less(address) {
			return -1
		}
		if address.Less(item.First) {
			return 1
		}
		return 0
	})
	return listed, true
}

// admitLocation refuses clients in sanctioned places before reading their
// requests, and every client while the list has not loaded, so the client's
// SDK tries another gateway. admitIP rejects addresses that do not parse.
func (s *Server) admitLocation(ctx *requestContext) bool {
	peer, err := netip.ParseAddrPort(ctx.request.RemoteAddr)
	if err != nil {
		return true
	}
	listed, loaded := s.networkLists.sanctioned(peer.Addr().Unmap())
	if loaded && !listed {
		return true
	}
	closeUnreadRequest(ctx)
	if !loaded {
		s.rejectAdmission(ctx)
		return false
	}
	ctx.writer.Header().Set("Cache-Control", "no-store")
	ctx.writer.Header().Set("Access-Control-Allow-Origin", "*")
	s.writeError(ctx, http.StatusUnavailableForLegalReasons, map[string]any{"error": map[string]any{
		"type": "permission_denied", "code": "region_unavailable", "message": "Our service is not available in your region",
	}})
	return false
}
