// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"strings"
)

const maxPort = 65535

// parsePortRanges decodes the port expression of a security group rule or
// network ACL entry: ALL, a single port (22), a range (80-90), or a comma
// list of those (22,3389,8000-8080). Each range is a dict with from and to.
// Parts that do not parse are skipped rather than widened, so an unreadable
// part never reports as open.
func parsePortRanges(port string) []any {
	res := []any{}
	p := strings.TrimSpace(port)
	if p == "" {
		return res
	}
	if strings.EqualFold(p, "ALL") {
		return append(res, map[string]any{"from": int64(0), "to": int64(maxPort)})
	}
	for part := range strings.SplitSeq(p, ",") {
		part = strings.TrimSpace(part)
		from, to, ok := parsePortRange(part)
		if !ok {
			continue
		}
		res = append(res, map[string]any{"from": from, "to": to})
	}
	return res
}

func parsePortRange(s string) (int64, int64, bool) {
	lo, hi, isRange := strings.Cut(s, "-")
	from, err := strconv.ParseInt(strings.TrimSpace(lo), 10, 64)
	if err != nil || from < 0 || from > maxPort {
		return 0, 0, false
	}
	if !isRange {
		return from, from, true
	}
	to, err := strconv.ParseInt(strings.TrimSpace(hi), 10, 64)
	if err != nil || to < from || to > maxPort {
		return 0, 0, false
	}
	return from, to, true
}

// acceptsAnyAddress reports whether a rule or entry accepts traffic from or
// to every IPv4 or every IPv6 address.
func acceptsAnyAddress(action, cidr, ipv6Cidr string) bool {
	if !strings.EqualFold(strings.TrimSpace(action), "ACCEPT") {
		return false
	}
	c := strings.TrimSpace(cidr)
	v6 := strings.TrimSpace(ipv6Cidr)
	return c == "0.0.0.0/0" || v6 == "::/0" || v6 == "0::0/0"
}
