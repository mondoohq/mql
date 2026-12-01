// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"cmp"
	"context"
	"net"
	"slices"
	"strings"

	"github.com/databricks/databricks-sdk-go/service/provisioning"
	"github.com/databricks/databricks-sdk-go/service/settings"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// workspacePublicAccess reports whether a workspace accepts connections over
// the public internet, and whether that can be told at all.
//
// Front-end private connectivity (AWS PrivateLink, GCP Private Service Connect)
// needs private access settings attached to the workspace, so a workspace
// without them is reached over its public URL, and one with them follows their
// publicAccessEnabled flag. An Azure workspace's public network access is set
// on the Azure resource, which the account API does not report, and settings
// that are referenced but not listed cannot be read; both are unknown.
func workspacePublicAccess(cloud, pasID string, pas *provisioning.PrivateAccessSettings) (public bool, known bool) {
	if pasID != "" {
		if pas == nil {
			return false, false
		}
		return pas.PublicAccessEnabled, true
	}
	switch strings.ToLower(cloud) {
	case "aws", "gcp":
		return true, true
	}
	return false, false
}

// ipAccessListsAdmitInternet reports whether a workspace's IP access lists let
// the internet reach it.
//
// IP access lists are enforced only while the enableIpAccessLists conf key is
// true; it is off until set. While enforced, an address may connect when an
// enabled ALLOW list contains it, or when there is no enabled ALLOW list at
// all, and an enabled BLOCK list excludes an address even when an ALLOW list
// contains it. The addresses left once the blocks are taken away must admit
// the internet in the sense of spansAdmitInternet. Databricks accepts IPv4
// entries only, so the implicit allow-everything of a workspace with no ALLOW
// list covers IPv4 alone.
func ipAccessListsAdmitInternet(enforced bool, lists []settings.IpAccessListInfo) bool {
	if !enforced {
		return true
	}
	var allow4, allow6, block4, block6 []addrSpan
	hasAllow := false
	for i := range lists {
		l := lists[i]
		if !l.Enabled {
			continue
		}
		v4, v6 := entrySpans(l.IpAddresses)
		switch l.ListType {
		case settings.ListTypeAllow:
			hasAllow = true
			allow4 = append(allow4, v4...)
			allow6 = append(allow6, v6...)
		case settings.ListTypeBlock:
			block4 = append(block4, v4...)
			block6 = append(block6, v6...)
		}
	}
	if !hasAllow {
		allow4 = []addrSpan{{0, 1<<32 - 1}}
	}
	return spansAdmitInternet(subtractSpans(allow4, block4), subtractSpans(allow6, block6))
}

// entrySpans converts IP access list entries, each a single address or a CIDR
// range, to spans per family. Entries that do not parse admit nothing and are
// skipped.
func entrySpans(entries []string) (v4, v6 []addrSpan) {
	for _, e := range entries {
		span, isV4, ok := sourceSpan(e)
		switch {
		case !ok:
		case isV4:
			v4 = append(v4, span)
		default:
			v6 = append(v6, span)
		}
	}
	return v4, v6
}

// sourceSpan converts a single address or a CIDR range to the span it covers
// and reports its family.
func sourceSpan(entry string) (addrSpan, bool, bool) {
	entry = strings.TrimSpace(entry)
	if strings.Contains(entry, "/") {
		_, n, err := net.ParseCIDR(entry)
		if err != nil {
			return addrSpan{}, false, false
		}
		return ipNetSpan(*n)
	}
	ip := net.ParseIP(entry)
	if ip == nil {
		return addrSpan{}, false, false
	}
	if v4 := ip.To4(); v4 != nil {
		return ipNetSpan(net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
	}
	return ipNetSpan(net.IPNet{IP: ip, Mask: net.CIDRMask(64, 128)})
}

// subtractSpans returns the addresses in from that are not in remove.
func subtractSpans(from, remove []addrSpan) []addrSpan {
	out := []addrSpan{}
	rm := mergeSpans(remove)
	for _, sp := range mergeSpans(from) {
		lo := sp.lo
		done := false
		for _, r := range rm {
			if r.hi < lo || r.lo > sp.hi {
				continue
			}
			if r.lo > lo {
				out = append(out, addrSpan{lo, r.lo - 1})
			}
			if r.hi >= sp.hi {
				done = true
				break
			}
			lo = r.hi + 1
		}
		if !done {
			out = append(out, addrSpan{lo, sp.hi})
		}
	}
	return out
}

// workspacePrivateAccessSettings returns the private access settings the
// workspace references, or nil when it references none or they are not listed.
func (r *mqlDatabricksWorkspace) workspacePrivateAccessSettings() (*provisioning.PrivateAccessSettings, error) {
	if r.cachePrivateAccessSettingsId == "" {
		return nil, nil
	}
	byID, err := cachedPrivateAccessSettings(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	pas, ok := byID[r.cachePrivateAccessSettingsId]
	if !ok {
		return nil, nil
	}
	return &pas, nil
}

func (r *mqlDatabricksWorkspace) publicNetworkAccess() (bool, error) {
	pas, err := r.workspacePrivateAccessSettings()
	if err != nil {
		return false, err
	}
	public, known := workspacePublicAccess(r.Cloud.Data, r.cachePrivateAccessSettingsId, pas)
	if !known {
		r.PublicNetworkAccess.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return public, nil
}

// internetReachable reads the workspace's IP access lists through a workspace
// client built from the account connection's credentials, so it needs those
// credentials to be accepted by the workspace with admin rights.
func (r *mqlDatabricksWorkspace) internetReachable() (bool, error) {
	pas, err := r.workspacePrivateAccessSettings()
	if err != nil {
		return false, err
	}
	public, known := workspacePublicAccess(r.Cloud.Data, r.cachePrivateAccessSettingsId, pas)
	if !known {
		r.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	if !public {
		return false, nil
	}

	acc, err := accountClient(r.MqlRuntime)
	if err != nil {
		return false, err
	}
	ws, err := acc.GetWorkspaceClient(r.cacheWorkspace)
	if err != nil {
		return false, err
	}
	ctx := context.Background()
	conf, err := ws.WorkspaceConf.GetStatus(ctx, settings.GetStatusRequest{Keys: "enableIpAccessLists"})
	if err != nil {
		return false, classifyDatabricksError(err)
	}
	enforced := false
	if conf != nil {
		if v := confBoolFrom(*conf, "enableIpAccessLists"); v != nil {
			enforced = *v
		}
	}
	if !enforced {
		return true, nil
	}
	lists, err := ws.IpAccessLists.ListAll(ctx)
	if err != nil {
		return false, classifyDatabricksError(err)
	}
	return ipAccessListsAdmitInternet(true, lists), nil
}

// addrSpan is an inclusive range of addresses. IPv4 spans hold the 32-bit
// address; IPv6 spans hold the top 64 bits, so one unit is a /64.
type addrSpan struct{ lo, hi uint64 }

// spansAdmitInternet reports whether IPv4 and IPv6 address spans, taken
// together, admit a large part of the internet in either address family.
//
// 0.0.0.0/0 and ::/0 are the common case, but 0.0.0.0/1 plus 128.0.0.0/1,
// 2000::/3, or 256 adjacent /8s admit every internet host just the same, and so
// does a list of many narrow ranges whose union covers most of the address
// space. The verdict therefore depends on the union of the ranges, not on how
// they are written. A family is open when that union, restricted to the space
// internet hosts send from (IPv4 outside 224.0.0.0/3, IPv6 inside 2000::/3),
// either:
//
//   - contains an aligned IPv4 /7 or IPv6 /11, the next size up from the blocks
//     IANA allocates to the regional registries, or
//   - covers at least half of that space, however it is scattered.
//
// Private ranges never qualify on the first test: 10.0.0.0/8 is not a /7, and
// fc00::/7 lies outside 2000::/3. IPv6 ranges longer than /64 are ignored, since
// no realistic number of them adds up to either threshold, and so are IPv4
// ranges written as IPv4-mapped IPv6.
func spansAdmitInternet(spans4, spans6 []addrSpan) bool {
	return ipv4InternetSpace.admittedBy(spans4) || ipv6InternetSpace.admittedBy(spans6)
}

// ipNetSpan converts a network to the span it covers and reports its family.
// It reports false for an IPv6 network longer than /64, an IPv4-mapped IPv6
// network, or a malformed mask.
func ipNetSpan(n net.IPNet) (addrSpan, bool, bool) {
	ones, bits := n.Mask.Size()
	switch bits {
	case 32:
		ip := n.IP.Mask(n.Mask).To4()
		if ip == nil {
			return addrSpan{}, false, false
		}
		lo := uint64(ip[0])<<24 | uint64(ip[1])<<16 | uint64(ip[2])<<8 | uint64(ip[3])
		return addrSpan{lo, lo + (uint64(1) << (32 - ones)) - 1}, true, true
	case 128:
		ip := n.IP.Mask(n.Mask)
		if len(ip) != net.IPv6len || n.IP.To4() != nil || ones > 64 {
			return addrSpan{}, false, false
		}
		if ones == 0 {
			return addrSpan{0, ^uint64(0)}, false, true
		}
		var lo uint64
		for _, x := range ip[:8] {
			lo = lo<<8 | uint64(x)
		}
		return addrSpan{lo, lo + (uint64(1) << (64 - ones)) - 1}, false, true
	}
	return addrSpan{}, false, false
}

// mergeSpans returns the union of spans as sorted, disjoint, non-adjacent spans.
func mergeSpans(spans []addrSpan) []addrSpan {
	sorted := slices.Clone(spans)
	slices.SortFunc(sorted, func(a, b addrSpan) int { return cmp.Compare(a.lo, b.lo) })
	out := []addrSpan{}
	for _, sp := range sorted {
		if n := len(out); n > 0 && (sp.lo <= out[n-1].hi || sp.lo-out[n-1].hi == 1) {
			out[n-1].hi = max(out[n-1].hi, sp.hi)
			continue
		}
		out = append(out, sp)
	}
	return out
}

// internetSpace is the part of an address family internet hosts send from, in
// addrSpan units, with the block size whose presence alone counts as open.
type internetSpace struct {
	lo, hi uint64
	block  uint64
}

var (
	// IPv4 outside 224.0.0.0/3 (multicast plus the reserved 240.0.0.0/4); the
	// block is a /7.
	ipv4InternetSpace = internetSpace{lo: 0, hi: 224<<24 - 1, block: 1 << 25}
	// IPv6 2000::/3, the space routed on the internet, in /64 units; the block
	// is a /11.
	ipv6InternetSpace = internetSpace{lo: 0x2000 << 48, hi: 0x3fff_ffff_ffff_ffff, block: 1 << 53}
)

// admittedBy reports whether the union of spans opens this space to the
// internet: it contains an aligned block, or covers at least half the space.
func (s internetSpace) admittedBy(spans []addrSpan) bool {
	var total uint64
	for _, sp := range mergeSpans(spans) {
		lo, hi := max(sp.lo, s.lo), min(sp.hi, s.hi)
		if lo > hi {
			continue
		}
		total += hi - lo + 1
		// s.lo is block-aligned, so the first aligned block at or after lo
		// starts here.
		start := (lo + s.block - 1) / s.block * s.block
		if start <= hi && hi-start >= s.block-1 {
			return true
		}
	}
	return total >= (s.hi-s.lo+1)/2
}
