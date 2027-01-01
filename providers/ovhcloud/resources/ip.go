// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/netip"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// IAM actions of the /ip routes read here.
const (
	actionIPGet             = "ip:apiovh:get"
	actionIPFirewallGet     = "ip:apiovh:firewall/get"
	actionIPFirewallRuleGet = "ip:apiovh:firewall/rule/get"
	actionIPMitigationGet   = "ip:apiovh:mitigation/get"
)

// ipBlockRecord is GET /ip/{ip} (ip.IpWithIAM). The properties the schema
// marks as alpha (version, campus, regions, rir, isAdditionalIp,
// bringYourOwnIp) are left out.
type ipBlockRecord struct {
	IP          string       `json:"ip"`
	Type        string       `json:"type"`
	Description *string      `json:"description"`
	Country     *string      `json:"country"`
	RoutedTo    *ipRoutedTo  `json:"routedTo"`
	IAM         *iamMetadata `json:"iam"`
}

type ipRoutedTo struct {
	ServiceName *string `json:"serviceName"`
}

// serviceName is the service the block is routed to, or nil when the route
// sent no routing block.
func (r *ipRoutedTo) serviceName() *string {
	if r == nil {
		return nil
	}
	return r.ServiceName
}

// ipPath is the route of one IP block. The block is one path segment, so the
// slash of its CIDR notation is escaped.
func ipPath(block string) string {
	return "/ip/" + esc(block)
}

// ipBlockVersion reads the IP version from a block in CIDR notation or from a
// bare address. It reports false when the value is neither.
func ipBlockVersion(block string) (int64, bool) {
	block = strings.TrimSpace(block)
	var addr netip.Addr
	if p, err := netip.ParsePrefix(block); err == nil {
		addr = p.Addr()
	} else if a, err := netip.ParseAddr(block); err == nil {
		addr = a
	} else {
		return 0, false
	}
	if addr.Unmap().Is4() {
		return 4, true
	}
	return 6, true
}

func (r *mqlOvhcloud) ips() ([]any, error) {
	var blocks []string
	if err := apiGet(r.MqlRuntime, "/ip", actionIPGet, &blocks); err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, blocks, newIPBlock)
}

func newIPBlock(runtime *plugin.Runtime, block string) (plugin.Resource, error) {
	var rec ipBlockRecord
	if err := apiGet(runtime, ipPath(block), actionIPGet, &rec); err != nil {
		return nil, err
	}
	if rec.IP == "" {
		rec.IP = block
	}
	version := llx.NilData
	if v, ok := ipBlockVersion(rec.IP); ok {
		version = llx.IntData(v)
	}
	return CreateResource(runtime, ResourceOvhcloudIp, map[string]*llx.RawData{
		"__id":                llx.StringData("ip/" + rec.IP),
		"ip":                  llx.StringData(rec.IP),
		"version":             version,
		"type":                llx.StringData(rec.Type),
		"description":         llx.StringDataPtr(rec.Description),
		"country":             llx.StringDataPtr(rec.Country),
		"routedToServiceName": llx.StringDataPtr(rec.RoutedTo.serviceName()),
		"urn":                 rec.IAM.urn(),
		"tags":                rec.IAM.tags(),
	})
}

// isIPv6 reports whether the block is known to be IPv6. The firewall and
// mitigation routes list IPv4 addresses only (ipv4[] in the schema), so an
// IPv6 block has neither and is not asked.
func (r *mqlOvhcloudIp) isIPv6() bool {
	return !r.Version.IsNull() && r.Version.Data == 6
}

// ipFirewallRecord is GET /ip/{ip}/firewall/{ipOnFirewall} (ip.FirewallIp).
type ipFirewallRecord struct {
	IPOnFirewall string `json:"ipOnFirewall"`
	Enabled      *bool  `json:"enabled"`
	State        string `json:"state"`
}

type mqlOvhcloudIpFirewallInternal struct {
	// block is the IP block the address belongs to, which the rule routes
	// need.
	block string
}

func (r *mqlOvhcloudIp) firewalls() ([]any, error) {
	if r.isIPv6() {
		return []any{}, nil
	}
	block := r.Ip.Data
	base := ipPath(block) + "/firewall"
	var addrs []string
	if err := apiGet(r.MqlRuntime, base, actionIPFirewallGet, &addrs); err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, addrs, func(runtime *plugin.Runtime, addr string) (plugin.Resource, error) {
		var rec ipFirewallRecord
		if err := apiGet(runtime, base+"/"+esc(addr), actionIPFirewallGet, &rec); err != nil {
			return nil, err
		}
		if rec.IPOnFirewall == "" {
			rec.IPOnFirewall = addr
		}
		fw, err := newResource[*mqlOvhcloudIpFirewall](runtime, ResourceOvhcloudIpFirewall, map[string]*llx.RawData{
			"__id":    llx.StringData(ipFirewallID(block, rec.IPOnFirewall)),
			"ip":      llx.StringData(rec.IPOnFirewall),
			"enabled": llx.BoolDataPtr(rec.Enabled),
			"state":   llx.StringData(rec.State),
		})
		if err != nil {
			return nil, err
		}
		fw.block = block
		return fw, nil
	})
}

// ipFirewallID carries the block as well as the address: the same address
// can be listed under two blocks when one block contains the other.
func ipFirewallID(block, addr string) string {
	return "ip/" + block + "/firewall/" + addr
}

// ipFirewallRuleRecord is GET /ip/{ip}/firewall/{ipOnFirewall}/rule/{sequence}
// (ip.FirewallNetworkRule).
type ipFirewallRuleRecord struct {
	Sequence        int64   `json:"sequence"`
	Action          string  `json:"action"`
	Protocol        string  `json:"protocol"`
	Source          string  `json:"source"`
	SourcePort      *string `json:"sourcePort"`
	Destination     string  `json:"destination"`
	DestinationPort *string `json:"destinationPort"`
	Fragments       *bool   `json:"fragments"`
	TCPOption       *string `json:"tcpOption"`
	Rule            string  `json:"rule"`
	State           string  `json:"state"`
	CreationDate    ovhTime `json:"creationDate"`
}

func (r *mqlOvhcloudIpFirewall) rules() ([]any, error) {
	base := ipPath(r.block) + "/firewall/" + esc(r.Ip.Data) + "/rule"
	var sequences []int64
	if err := apiGet(r.MqlRuntime, base, actionIPFirewallRuleGet, &sequences); err != nil {
		return nil, err
	}
	parent := r.__id
	return fetchEach(r.MqlRuntime, int64Strings(sequences), func(runtime *plugin.Runtime, seq string) (plugin.Resource, error) {
		var rec ipFirewallRuleRecord
		if err := apiGet(runtime, base+"/"+seq, actionIPFirewallRuleGet, &rec); err != nil {
			return nil, err
		}
		return CreateResource(runtime, ResourceOvhcloudIpFirewallRule, map[string]*llx.RawData{
			// The sequence is unique per firewall; seq is the one asked for.
			"__id":            llx.StringData(parent + "/rule/" + seq),
			"sequence":        llx.IntData(rec.Sequence),
			"action":          llx.StringData(rec.Action),
			"protocol":        llx.StringData(rec.Protocol),
			"source":          llx.StringData(rec.Source),
			"sourcePort":      llx.StringDataPtr(rec.SourcePort),
			"destination":     llx.StringData(rec.Destination),
			"destinationPort": llx.StringDataPtr(rec.DestinationPort),
			"fragments":       llx.BoolDataPtr(rec.Fragments),
			"tcpOption":       llx.StringDataPtr(rec.TCPOption),
			"rule":            llx.StringData(rec.Rule),
			"state":           llx.StringData(rec.State),
			"createdAt":       rec.CreationDate.data(),
		})
	})
}

func (r *mqlOvhcloudIpFirewallRule) permitsAnySource() (bool, error) {
	permits, known := firewallRulePermitsAnySource(r.Action.Data, r.Source.Data)
	if !known {
		setNull(&r.PermitsAnySource)
		return false, nil
	}
	return permits, nil
}

// firewallRulePermitsAnySource reports whether a rule lets traffic in from
// every source address. known is false when the answer cannot be told: an
// action other than permit or deny, or a permit rule whose source is neither
// the word any nor an address or block. An unreadable source is never
// reported as narrow.
func firewallRulePermitsAnySource(action, source string) (permits, known bool) {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "deny":
		return false, true
	case "permit":
	default:
		return false, false
	}
	src := strings.ToLower(strings.TrimSpace(source))
	if src == "any" || isAnyAddress(src) {
		return true, true
	}
	if p, err := netip.ParsePrefix(src); err == nil {
		return p.Bits() == 0, true
	}
	if _, err := netip.ParseAddr(src); err == nil {
		return false, true
	}
	return false, false
}

// ipMitigationRecord is GET /ip/{ip}/mitigation/{ipOnMitigation}
// (ip.MitigationIp).
type ipMitigationRecord struct {
	IPOnMitigation string `json:"ipOnMitigation"`
	Auto           *bool  `json:"auto"`
	Permanent      *bool  `json:"permanent"`
	State          string `json:"state"`
}

func (r *mqlOvhcloudIp) mitigations() ([]any, error) {
	if r.isIPv6() {
		return []any{}, nil
	}
	block := r.Ip.Data
	base := ipPath(block) + "/mitigation"
	var addrs []string
	if err := apiGet(r.MqlRuntime, base, actionIPMitigationGet, &addrs); err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, addrs, func(runtime *plugin.Runtime, addr string) (plugin.Resource, error) {
		var rec ipMitigationRecord
		if err := apiGet(runtime, base+"/"+esc(addr), actionIPMitigationGet, &rec); err != nil {
			return nil, err
		}
		if rec.IPOnMitigation == "" {
			rec.IPOnMitigation = addr
		}
		return CreateResource(runtime, ResourceOvhcloudIpMitigation, map[string]*llx.RawData{
			"__id":      llx.StringData("ip/" + block + "/mitigation/" + rec.IPOnMitigation),
			"ip":        llx.StringData(rec.IPOnMitigation),
			"automatic": llx.BoolDataPtr(rec.Auto),
			"permanent": llx.BoolDataPtr(rec.Permanent),
			"state":     llx.StringData(rec.State),
		})
	})
}
