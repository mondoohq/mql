// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

// This file reads the BGP routing information base: the EVPN table and the
// routes of one session. Both are unbounded on a real fabric, so both are
// decoded with the streaming pattern that stops building entries at a limit
// and keeps counting the rest.

package frr

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// BGPRoute is one path of one prefix, from the EVPN table or from the
// advertised or received routes of a session.
type BGPRoute struct {
	// Prefix is the NLRI. For EVPN it is the bracketed form FRR prints, for
	// example `[2]:[0]:[48]:[aa:bb:cc:dd:ee:01]`.
	Prefix    string
	PrefixLen int64
	// Nexthop is the first next hop of the path.
	Nexthop string
	// Peer is the router the path was learned from, empty for a local path.
	Peer            string
	ASPath          string
	Origin          string
	Metric          int64
	LocalPreference int64
	Weight          int64
	Valid           bool
	BestPath        bool
	// Communities, LargeCommunities and ExtendedCommunities carry the tags a
	// policy matches on. Route targets are extended communities, so they
	// decide which VRF imports the route.
	Communities         []string
	LargeCommunities    []string
	ExtendedCommunities []string
	// RouteTargets holds the `RT:` extended communities, split out because
	// they are what separates one tenant from another.
	RouteTargets []string

	// Reported flags say whether the command actually printed the community
	// attribute. A non-detail route query omits them, so an absent attribute
	// must read as null rather than as an empty list.
	CommunitiesReported         bool
	LargeCommunitiesReported    bool
	ExtendedCommunitiesReported bool
	RouteTargetsReported        bool
}

// EVPNRoute is one prefix of the EVPN table, with the paths that carry it.
type EVPNRoute struct {
	// RD is the route distinguisher section the prefix was printed under.
	RD     string
	Prefix string
	// RouteType is the EVPN route type of the prefix, for example 2 for a
	// MAC/IP advertisement and 5 for an IP prefix route.
	RouteType     int64
	RouteTypeName string
	// EthernetTag, MACAddress and IP are read out of the bracketed prefix.
	EthernetTag int64
	MACAddress  string
	IP          string
	Paths       []BGPRoute
	// RouteTargets is the union of the route targets of every path.
	RouteTargets []string
	// RouteTargetsReported is true when at least one path reported its
	// extended communities, even when none of them was a route target.
	RouteTargetsReported bool
}

// RouteSet is the bounded result of one RIB query.
type RouteSet struct {
	Routes []BGPRoute
	// Total counts every prefix the command reported, including the ones
	// past the limit.
	Total int64
	// Truncated is true when the result does not hold everything the command
	// reported, either because the limit was reached or because a prefix
	// could not be read.
	Truncated bool
	// FilteredCount is the `filteredPrefixCounter` of the command, which
	// says how many prefixes the policy dropped. It is -1 when the command
	// does not report it.
	FilteredCount int64
	// Available is false when FRR declined the query without an error, for
	// example received routes without inbound soft reconfiguration.
	Available bool
}

// EVPNRouteSet is the bounded result of one EVPN table query.
type EVPNRouteSet struct {
	Routes []EVPNRoute
	// Total counts every prefix the command reported.
	Total int64
	// Truncated is true when the result does not hold everything the command
	// reported, either because the limit was reached or because a prefix
	// could not be read.
	Truncated bool
	// Known is true when FRR printed a table or its counters. An empty `{}`
	// response to a per VNI query means the VNI was not found, while a known
	// VNI without routes still carries `numPrefix`.
	Known bool
}

// DefaultRIBLimit bounds how many prefixes one RIB query turns into
// resources. The EVPN table of a fabric holds one entry per MAC and per
// prefix of every tenant, so it grows with the fleet.
const DefaultRIBLimit = 5000

// evpnSummaryKeys are the scalar keys FRR prints next to the route data.
// They are counters and identifiers, not prefixes.
var evpnSummaryKeys = map[string]bool{
	"numPrefix":             true,
	"numPaths":              true,
	"totalPrefix":           true,
	"totalPaths":            true,
	"bgpTableVersion":       true,
	"bgpLocalRouterId":      true,
	"defaultLocPrf":         true,
	"localAS":               true,
	"vrfName":               true,
	"vrfId":                 true,
	"rd":                    true,
	"vni":                   true,
	"advertiseGatewayMacip": true,
	"advertiseSviMacIp":     true,
	"advertiseAllVnis":      true,
	"warning":               true,
}

// StreamEVPNRoutes decodes `show bgp l2vpn evpn json` and its per VNI form.
//
// FRR prints one section per route distinguisher, and each section holds the
// prefixes of that section. Both shapes are walked, so the per VNI output
// that prints prefixes at the top level is read as well.
//
// The decoder keeps one section in memory at a time and stops building
// entries at limit, while still counting the prefixes it skipped.
func StreamEVPNRoutes(r io.Reader, limit int) (*EVPNRouteSet, error) {
	if limit <= 0 {
		limit = DefaultRIBLimit
	}
	res := &EVPNRouteSet{}

	// FRR stable/10.3 prints an empty EVPN table as
	// `{,"numPrefix":0,"numPaths":0}`. Drop the stray comma after the
	// opening brace so the empty table still decodes.
	dec := json.NewDecoder(sanitizeEVPNInput(r))
	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return res, nil
		}
		return nil, fmt.Errorf("cannot read evpn table: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("unexpected evpn output, expected a JSON object")
	}

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("cannot read evpn key: %w", err)
		}
		key, _ := keyTok.(string)
		res.Known = true

		if evpnSummaryKeys[key] {
			if err := skipValue(dec); err != nil {
				return nil, err
			}
			continue
		}

		// The per VNI form prints prefixes at the top level, where the key
		// is the prefix rather than a route distinguisher.
		if isEVPNPrefix(key) {
			// The value is read as a raw message first, which always
			// consumes exactly one value, so a prefix that cannot be
			// decoded does not leave the decoder mid-table.
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return nil, fmt.Errorf("cannot read the paths of a prefix: %w", err)
			}
			var entry map[string]json.RawMessage
			if err := json.Unmarshal(raw, &entry); err != nil {
				// The prefix was printed, so it counts even though its
				// paths cannot be read, and the result is not complete.
				res.Total++
				res.Truncated = true
				continue
			}
			res.addEVPNPrefix("", key, entry, limit)
			continue
		}

		// Anything else is a route distinguisher section. It is walked key
		// by key, so only one prefix is held at a time. A section of a busy
		// fabric holds tens of thousands of them.
		if err := res.streamEVPNSection(dec, key, limit); err != nil {
			return nil, err
		}
	}

	return res, nil
}

// sanitizeEVPNInput removes a comma that some FRR versions print directly
// after the opening brace of an empty EVPN table. It streams the input, only
// holding the first few bytes so a large table is not buffered.
func sanitizeEVPNInput(r io.Reader) io.Reader {
	br := bufio.NewReader(r)
	var prefix []byte
	sawOpen := false
	for {
		b, err := br.ReadByte()
		if err != nil {
			return io.MultiReader(bytes.NewReader(prefix), br)
		}
		prefix = append(prefix, b)
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		}
		sawOpen = b == '{'
		break
	}
	if !sawOpen {
		return io.MultiReader(bytes.NewReader(prefix), br)
	}
	for {
		b, err := br.ReadByte()
		if err != nil {
			return io.MultiReader(bytes.NewReader(prefix), br)
		}
		switch b {
		case ' ', '\t', '\r', '\n':
			prefix = append(prefix, b)
			continue
		case ',':
			continue
		}
		prefix = append(prefix, b)
		break
	}
	return io.MultiReader(bytes.NewReader(prefix), br)
}

// streamEVPNSection walks one route distinguisher section. The section key
// is the route distinguisher, and an `rd` member overrides it when the
// version prints one.
func (s *EVPNRouteSet) streamEVPNSection(dec *json.Decoder, sectionKey string, limit int) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("cannot read evpn section: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		// A scalar at the top level is a counter this code does not know.
		return skipRemainder(dec, tok)
	}

	rd := sectionKey
	// The prefixes of a section are recorded first and their route
	// distinguisher is corrected afterwards, because `rd` can follow them.
	first := len(s.Routes)

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("cannot read evpn prefix: %w", err)
		}
		key, _ := keyTok.(string)

		if key == "rd" {
			var v string
			if err := dec.Decode(&v); err == nil && v != "" {
				rd = v
			}
			continue
		}
		if evpnSummaryKeys[key] {
			if err := skipValue(dec); err != nil {
				return err
			}
			continue
		}

		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return fmt.Errorf("cannot read the paths of a prefix: %w", err)
		}
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(raw, &entry); err != nil {
			// A single unreadable prefix must not drop the section. It was
			// printed, so it still counts, and the result is not complete.
			s.Total++
			s.Truncated = true
			continue
		}
		s.addEVPNPrefix(rd, key, entry, limit)
	}

	// Close the section object.
	if _, err := dec.Token(); err != nil {
		return err
	}

	for i := first; i < len(s.Routes); i++ {
		s.Routes[i].RD = rd
	}
	return nil
}

// skipRemainder consumes the value that starts with the token already read.
func skipRemainder(dec *json.Decoder, tok json.Token) error {
	if _, ok := tok.(json.Delim); !ok {
		return nil
	}
	depth := 1
	for depth > 0 {
		next, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := next.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}

// addEVPNPrefix records one prefix, or only counts it once the limit is
// reached.
func (s *EVPNRouteSet) addEVPNPrefix(rd, prefix string, entry map[string]json.RawMessage, limit int) {
	s.Total++
	if len(s.Routes) >= limit {
		s.Truncated = true
		return
	}

	route := EVPNRoute{RD: rd, Prefix: prefix}
	if raw, ok := entry["prefix"]; ok {
		var v string
		if json.Unmarshal(raw, &v) == nil && v != "" {
			route.Prefix = v
		}
	}
	fillEVPNPrefixParts(&route)

	if raw, ok := entry["paths"]; ok {
		paths, readable := decodeEVPNPaths(raw)
		if !readable {
			s.Truncated = true
		}
		for i := range paths {
			p := convertPath(paths[i])
			p.Prefix = route.Prefix
			// The EVPN table output reports extended communities but not
			// standard or large communities, so the latter stay null.
			p.CommunitiesReported = false
			p.LargeCommunitiesReported = false
			p.ExtendedCommunitiesReported = true
			p.RouteTargetsReported = true
			route.Paths = append(route.Paths, p)
			route.RouteTargets = appendMissing(route.RouteTargets, p.RouteTargets)
			route.RouteTargetsReported = true
		}
	}
	s.Routes = append(s.Routes, route)
}

// decodeEVPNPaths reads the paths of an EVPN prefix. FRR prints a flat list
// in some commands and wraps each path in its own array in others
// (`"paths":[[{...}],[{...}]]`). Both shapes, and a mix of them, are accepted.
// The bool is false when any element could not be read as a path.
func decodeEVPNPaths(raw json.RawMessage) ([]map[string]any, bool) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		paths := decodePaths(raw)
		if len(paths) == 0 {
			return nil, false
		}
		return paths, true
	}
	out := make([]map[string]any, 0, len(items))
	readable := true
	for _, item := range items {
		var one map[string]any
		if err := json.Unmarshal(item, &one); err == nil {
			out = append(out, one)
			continue
		}
		var nested []map[string]any
		if err := json.Unmarshal(item, &nested); err == nil {
			out = append(out, nested...)
			continue
		}
		readable = false
	}
	return out, readable
}

// reEVPNField matches one bracketed field of an EVPN prefix.
var reEVPNField = regexp.MustCompile(`\[([^\]]*)\]`)

// reMAC matches a MAC address in the prefix.
var reMAC = regexp.MustCompile(`^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$`)

func isEVPNPrefix(key string) bool {
	return strings.HasPrefix(key, "[")
}

// fillEVPNPrefixParts reads the bracketed fields FRR prints for an EVPN
// prefix. A type 2 route carries `[2]:[tag]:[48]:[mac]` and optionally an
// IP, a type 3 route carries the originator IP, and a type 5 route carries
// the IP prefix.
func fillEVPNPrefixParts(route *EVPNRoute) {
	fields := reEVPNField.FindAllStringSubmatch(route.Prefix, -1)
	if len(fields) == 0 {
		return
	}
	values := make([]string, 0, len(fields))
	for _, f := range fields {
		values = append(values, f[1])
	}

	if t, err := strconv.ParseInt(values[0], 10, 64); err == nil {
		route.RouteType = t
		route.RouteTypeName = evpnRouteTypeName(t)
	}
	if len(values) > 1 {
		if tag, err := strconv.ParseInt(values[1], 10, 64); err == nil {
			route.EthernetTag = tag
		}
	}
	ipIndex := -1
	start := 2
	if route.RouteType == 1 {
		// Type 1 prints `[1]:[EthTag]:[ESI]:[IPlen]:[VTEP-IP]:[Frag-id]`.
		// The ESI contains colons, so start after it to avoid reading it as
		// the IP address.
		start = 4
	}
	for i := start; i < len(values); i++ {
		v := values[i]
		if reMAC.MatchString(v) {
			route.MACAddress = v
			continue
		}
		if route.IP == "" {
			if _, err := netip.ParseAddr(v); err == nil {
				route.IP = v
				ipIndex = i
			}
		}
	}
	// A type 5 route prints the prefix length in the field right before the
	// IP, so the length is read from there rather than from the end. A
	// version that appends further fields does not move it.
	if route.RouteType == 5 && route.IP != "" && ipIndex > 0 {
		if plen, err := strconv.ParseInt(values[ipIndex-1], 10, 64); err == nil && plen <= 128 {
			route.IP += "/" + strconv.FormatInt(plen, 10)
		}
	}
}

// evpnRouteTypeName names the EVPN route types of RFC 7432 and RFC 9136.
func evpnRouteTypeName(t int64) string {
	switch t {
	case 1:
		return "ethernet-auto-discovery"
	case 2:
		return "mac-ip"
	case 3:
		return "inclusive-multicast"
	case 4:
		return "ethernet-segment"
	case 5:
		return "ip-prefix"
	}
	return ""
}

// StreamPeerRoutes decodes `show bgp neighbor <peer> advertised-routes json`
// and its received-routes form. FRR prints the routes under `advertisedRoutes`
// or `receivedRoutes` (and older fixtures used `routes`), and each maps a
// prefix to its path or paths. For l2vpn the routes sit one level deeper under
// route distinguisher sections, which are walked as well.
func StreamPeerRoutes(r io.Reader, limit int) (*RouteSet, error) {
	if limit <= 0 {
		limit = DefaultRIBLimit
	}
	res := &RouteSet{FilteredCount: -1, Available: true}

	br := bufio.NewReader(r)
	if warning, ok := peekPeerRoutesWarning(br); ok {
		return peerRoutesWarning(res, warning)
	}

	// The wrapper is small, only the route map is large, so the object is
	// read key by key and only the route map is streamed.
	dec := json.NewDecoder(br)
	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return res, nil
		}
		return nil, fmt.Errorf("cannot read peer routes: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("unexpected peer route output, expected a JSON object")
	}

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("cannot read peer route key: %w", err)
		}
		key, _ := keyTok.(string)

		switch key {
		case "routes", "advertisedRoutes", "receivedRoutes":
			if err := streamRouteMap(dec, res, limit); err != nil {
				return nil, err
			}
		case "warning":
			var warning string
			if err := dec.Decode(&warning); err != nil {
				return nil, fmt.Errorf("cannot read peer route warning: %w", err)
			}
			return peerRoutesWarning(res, warning)
		case "filteredPrefixCounter":
			var v int64
			if err := dec.Decode(&v); err == nil {
				res.FilteredCount = v
			}
		case "totalPrefixCounter":
			var v int64
			if err := dec.Decode(&v); err == nil && v > res.Total {
				// FRR counts the prefixes it walked, which includes the ones
				// this decoder skipped.
				res.Total = v
			}
		default:
			if err := skipValue(dec); err != nil {
				return nil, err
			}
		}
	}

	if int64(len(res.Routes)) < res.Total {
		res.Truncated = true
	}
	return res, nil
}

// rePeerRoutesWarning matches the warning object FRR prints for a query it
// declined. Some versions wrap the warning in a second pair of braces, so the
// optional inner opening brace is accepted as well.
var rePeerRoutesWarning = regexp.MustCompile(`(?s)^\s*\{\s*\{?\s*"warning"\s*:\s*"([^"]*)"`)

func peekPeerRoutesWarning(br *bufio.Reader) (string, bool) {
	head, _ := br.Peek(512)
	if len(head) == 0 {
		return "", false
	}
	m := rePeerRoutesWarning.FindSubmatch(head)
	if len(m) < 2 {
		return "", false
	}
	return string(m[1]), true
}

// peerRoutesWarning maps the warning FRR prints for a declined query. Missing
// inbound soft reconfiguration is a valid answer with available=false; any
// other warning, such as an unknown neighbor, is an error.
func peerRoutesWarning(res *RouteSet, warning string) (*RouteSet, error) {
	lower := strings.ToLower(warning)
	if strings.Contains(lower, "soft reconfiguration") || strings.Contains(lower, "soft-reconfiguration") {
		res.Available = false
		return res, nil
	}
	return nil, fmt.Errorf("cannot read peer routes: vtysh reported %q", warning)
}

// streamRouteMap walks the route map of a peer route query. For l2vpn the
// map is keyed by route distinguisher, and each distinguisher section holds
// the prefixes.
func streamRouteMap(dec *json.Decoder, res *RouteSet, limit int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errors.New("unexpected routes value, expected a JSON object")
	}

	var counted int64
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := keyTok.(string)
		if looksLikeRouteDistinguisher(key) {
			n, err := streamRouteDistinguisherMap(dec, res, limit)
			if err != nil {
				return err
			}
			counted += n
			continue
		}
		counted++
		if err := streamPrefixValue(dec, res, limit, key); err != nil {
			return err
		}
	}

	// Close the route map object.
	if _, err := dec.Token(); err != nil {
		return err
	}
	if counted > res.Total {
		res.Total = counted
	}
	return nil
}

// looksLikeRouteDistinguisher recognizes the extra nesting level l2vpn adds:
// an RD is `AS:NN` or `IP:NN` without a `/` and is not a bracketed EVPN
// prefix.
func looksLikeRouteDistinguisher(key string) bool {
	return !strings.HasPrefix(key, "[") && !strings.Contains(key, "/") && strings.Contains(key, ":")
}

// streamRouteDistinguisherMap walks one route distinguisher section of an
// l2vpn peer route map. The section has an `rd` member and a map of prefixes.
func streamRouteDistinguisherMap(dec *json.Decoder, res *RouteSet, limit int) (int64, error) {
	tok, err := dec.Token()
	if err != nil {
		return 0, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		if err := skipRemainder(dec, tok); err != nil {
			return 0, err
		}
		return 0, nil
	}

	var counted int64
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return 0, err
		}
		key, _ := keyTok.(string)
		switch key {
		case "rd", "numPrefix", "numPaths", "totalPrefix", "totalPaths":
			if err := skipValue(dec); err != nil {
				return 0, err
			}
			continue
		}
		counted++
		if err := streamPrefixValue(dec, res, limit, key); err != nil {
			return 0, err
		}
	}

	// Close the RD section object.
	if _, err := dec.Token(); err != nil {
		return 0, err
	}
	return counted, nil
}

// streamPrefixValue reads one prefix and turns its paths into routes.
func streamPrefixValue(dec *json.Decoder, res *RouteSet, limit int, prefix string) error {
	if len(res.Routes) >= limit {
		res.Truncated = true
		return skipValue(dec)
	}

	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return fmt.Errorf("cannot read the paths of a prefix: %w", err)
	}
	paths, detail, ok := decodeRoutePaths(raw)
	if !ok || len(paths) == 0 {
		// The prefix was printed but nothing could be read from it.
		res.Truncated = true
		return nil
	}
	for _, path := range paths {
		// A prefix with several paths must not push the result past the
		// limit, so the check comes before the append.
		if len(res.Routes) >= limit {
			res.Truncated = true
			break
		}
		route := convertPath(path)
		if detail {
			// The detail form reports the community attributes even when a
			// route has none, so an absent key means an empty list.
			route.CommunitiesReported = true
			route.LargeCommunitiesReported = true
			route.ExtendedCommunitiesReported = true
			route.RouteTargetsReported = true
		}
		if route.Prefix == "" {
			route.Prefix = prefix
		}
		if route.PrefixLen == 0 {
			route.PrefixLen = prefixLenOf(route.Prefix)
		}
		res.Routes = append(res.Routes, route)
	}
	return nil
}

// decodeRoutePaths reads the value of one prefix. It returns the paths, a flag
// for the detail form (which wraps them in a `paths` member), and whether the
// value could be read.
func decodeRoutePaths(raw json.RawMessage) ([]map[string]any, bool, bool) {
	var list []map[string]any
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, false, true
	}
	var one map[string]any
	if err := json.Unmarshal(raw, &one); err == nil {
		// The detail form wraps the paths in a `paths` member.
		if inner, ok := one["paths"]; ok {
			items, ok := inner.([]any)
			if !ok {
				return nil, true, false
			}
			out := make([]map[string]any, 0, len(items))
			readable := true
			for _, item := range items {
				switch v := item.(type) {
				case map[string]any:
					out = append(out, v)
				case []any:
					for _, sub := range v {
						if m, ok := sub.(map[string]any); ok {
							out = append(out, m)
						} else {
							readable = false
						}
					}
				default:
					readable = false
				}
			}
			return out, true, readable
		}
		return []map[string]any{one}, false, true
	}
	return nil, false, false
}

// decodePaths reads the value of one prefix, which is a path object or a
// list of path objects depending on the command and the FRR version.
func decodePaths(raw json.RawMessage) []map[string]any {
	paths, _, ok := decodeRoutePaths(raw)
	if !ok {
		return nil
	}
	return paths
}

func prefixLenOf(prefix string) int64 {
	i := strings.LastIndexByte(prefix, '/')
	if i < 0 {
		return 0
	}
	n, err := strconv.ParseInt(prefix[i+1:], 10, 64)
	if err != nil || n < 0 || n > 128 {
		return 0
	}
	return n
}

// convertPath reads the path object FRR prints for a route. Key names differ
// between versions and between commands, so every field is read from a list
// of candidates and an unknown spelling only leaves that field empty.
func convertPath(path map[string]any) BGPRoute {
	route := BGPRoute{}

	route.Prefix = firstString(path, []string{"prefix", "network"})
	if v, ok := firstInt(path, []string{"prefixLen", "prefixLength", "ipLen"}); ok {
		route.PrefixLen = v
	}
	route.ASPath = pathASPath(path)
	route.Origin = firstString(path, []string{"origin"})
	route.Peer = pathPeer(path)
	if v, ok := firstInt(path, []string{"metric", "med"}); ok {
		route.Metric = v
	}
	if v, ok := firstInt(path, []string{"locPrf", "localpref", "localPreference"}); ok {
		route.LocalPreference = v
	}
	if v, ok := firstInt(path, []string{"weight"}); ok {
		route.Weight = v
	}
	route.Valid = firstBool(path, []string{"valid"})
	route.BestPath = pathIsBest(path)
	route.Nexthop = pathNexthop(path)

	route.Communities, route.CommunitiesReported = communityStrings(path, "community", splitCommunities)
	route.LargeCommunities, route.LargeCommunitiesReported = communityStrings(path, "largeCommunity", splitCommunities)
	route.ExtendedCommunities, route.ExtendedCommunitiesReported = communityStrings(path, "extendedCommunity", splitExtendedCommunities)
	if route.ExtendedCommunitiesReported {
		route.RouteTargetsReported = true
		for _, ec := range route.ExtendedCommunities {
			if rt, ok := routeTargetOf(ec); ok {
				route.RouteTargets = append(route.RouteTargets, rt)
			}
		}
	}
	return route
}

// pathASPath reads the AS path from either the string spelling (`path` in the
// temporary form) or the object spelling (`aspath.string` in the detail form).
func pathASPath(path map[string]any) string {
	for _, key := range []string{"path", "asPath"} {
		if s, ok := path[key].(string); ok {
			return normalizeASPath(s)
		}
	}
	if m, ok := path["aspath"].(map[string]any); ok {
		if s, ok := m["string"].(string); ok {
			return normalizeASPath(s)
		}
	}
	if s, ok := path["aspath"].(string); ok {
		return normalizeASPath(s)
	}
	return ""
}

func normalizeASPath(s string) string {
	// The detail form prints a local path as "Local".
	if strings.EqualFold(s, "Local") {
		return ""
	}
	return s
}

func pathPeer(path map[string]any) string {
	var peer string
	if p, ok := path["peer"].(map[string]any); ok {
		peer = firstString(p, []string{"peerId", "routerId", "hostname"})
	} else {
		peer = firstString(path, []string{"peerId", "peer"})
	}
	// FRR prints an unset peer with %pSU as "(unspec)", and local paths as
	// 0.0.0.0. The documented value for a local path is empty.
	if peer == "(unspec)" {
		return ""
	}
	if peer == "0.0.0.0" && firstBool(path, []string{"local", "sourced"}) {
		return ""
	}
	return peer
}

// pathIsBest reads the best path marker, which is a boolean in some versions
// and an object in others.
func pathIsBest(path map[string]any) bool {
	switch v := path["bestpath"].(type) {
	case bool:
		return v
	case map[string]any:
		return true
	}
	return firstBool(path, []string{"bestPath", "best"})
}

// pathNexthop returns the first next hop of a path.
func pathNexthop(path map[string]any) string {
	if list, ok := path["nexthops"].([]any); ok {
		for _, item := range list {
			hop, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if ip := firstString(hop, []string{"ip", "address"}); ip != "" {
				return ip
			}
		}
	}
	return firstString(path, []string{"nexthop", "nextHop", "nextHopGlobal"})
}

// communityStrings reads a community member, which FRR prints either as an
// object with a `string` member and a `list`, or as a plain string. The bool
// says whether the key was present in the path object at all.
func communityStrings(path map[string]any, key string, split func(string) []string) ([]string, bool) {
	raw, ok := path[key]
	if !ok {
		return nil, false
	}
	switch v := raw.(type) {
	case string:
		return split(v), true
	case map[string]any:
		if list, ok := v["list"].([]any); ok {
			var out []string
			for _, item := range list {
				if s, ok := item.(string); ok && s != "" {
					out = append(out, s)
				}
			}
			if len(out) > 0 {
				return out, true
			}
		}
		if s, ok := v["string"].(string); ok {
			return split(s), true
		}
		return nil, true
	default:
		return nil, true
	}
}

func splitCommunities(in string) []string {
	return strings.Fields(in)
}

// splitExtendedCommunities splits the space-separated extended communities of
// FRR. Some community names contain spaces themselves: Default Gateway,
// `MM:0, sticky MAC`, `ND:Router Flag` and `LB:<as>:<bw> (<rate> <unit>)`,
// so strings.Fields would break them apart.
func splitExtendedCommunities(in string) []string {
	fields := strings.Fields(in)
	if len(fields) == 0 {
		return nil
	}
	out := make([]string, 0, len(fields))
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		switch {
		case f == "Default" && i+1 < len(fields) && fields[i+1] == "Gateway":
			out = append(out, "Default Gateway")
			i++
		case strings.HasPrefix(f, "MM:") && strings.HasSuffix(f, ",") &&
			i+2 < len(fields) && fields[i+1] == "sticky" && fields[i+2] == "MAC":
			out = append(out, f+" "+fields[i+1]+" "+fields[i+2])
			i += 2
		case f == "ND:Router" && i+1 < len(fields) && fields[i+1] == "Flag":
			out = append(out, f+" "+fields[i+1])
			i++
		case strings.HasPrefix(f, "LB:") && i+2 < len(fields) &&
			strings.HasPrefix(fields[i+1], "(") && strings.HasSuffix(fields[i+2], ")"):
			out = append(out, f+" "+fields[i+1]+" "+fields[i+2])
			i += 2
		default:
			out = append(out, f)
		}
	}
	return out
}

// reRouteTarget matches the route target form of an extended community.
var reRouteTarget = regexp.MustCompile(`^(?i)RT:(.+)$`)

func routeTargetOf(ec string) (string, bool) {
	m := reRouteTarget.FindStringSubmatch(ec)
	if m == nil {
		return "", false
	}
	return m[1], true
}

func firstBool(m map[string]any, keys []string) bool {
	for _, k := range keys {
		if v, ok := m[k].(bool); ok {
			return v
		}
	}
	return false
}

// appendMissing adds the values that are not in the list yet.
func appendMissing(list []string, values []string) []string {
	for _, v := range values {
		found := false
		for _, existing := range list {
			if existing == v {
				found = true
				break
			}
		}
		if !found {
			list = append(list, v)
		}
	}
	return list
}
