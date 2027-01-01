// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net"
	"strings"

	"github.com/linode/linodego"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// mqlLinodeFirewallInternal keeps the rules and only the ids of the
// attached instances, interfaces and NodeBalancers, not the whole entity
// list.
type mqlLinodeFirewallInternal struct {
	cacheRules           linodego.FirewallRuleSet
	cacheInstanceIDs     []int
	cacheInterfaceIDs    []int
	cacheNodeBalancerIDs []int
}

func (r *mqlLinode) firewalls() ([]any, error) {
	fws, err := conn(r.MqlRuntime).Client().ListFirewalls(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeFirewall)
	}
	out := make([]any, 0, len(fws))
	for i := range fws {
		fw := fws[i]
		res, err := CreateResource(r.MqlRuntime, "linode.firewall", map[string]*llx.RawData{
			"__id":           llx.StringData(fmt.Sprintf("linode.firewall/%d", fw.ID)),
			"id":             llx.IntData(fw.ID),
			"label":          llx.StringData(fw.Label),
			"status":         llx.StringData(string(fw.Status)),
			"tags":           strArrayData(fw.Tags),
			"createdAt":      llx.TimeDataPtr(fw.Created),
			"updatedAt":      llx.TimeDataPtr(fw.Updated),
			"inboundPolicy":  llx.StringData(fw.Rules.InboundPolicy),
			"outboundPolicy": llx.StringData(fw.Rules.OutboundPolicy),
			"rulesVersion":   llx.IntData(fw.Rules.Version),
		})
		if err != nil {
			return nil, err
		}
		m := res.(*mqlLinodeFirewall)
		m.cacheRules = fw.Rules
		m.cacheInstanceIDs = firewallInstanceIDs(fw.Entities)
		m.cacheInterfaceIDs = firewallInterfaceIDs(fw.Entities)
		m.cacheNodeBalancerIDs = firewallNodeBalancerIDs(fw.Entities)
		out = append(out, m)
	}
	return out, nil
}

func (r *mqlLinodeFirewall) id() (string, error) {
	return fmt.Sprintf("linode.firewall/%d", r.Id.Data), nil
}

func (r *mqlLinodeFirewall) inboundRules() ([]any, error) {
	return r.ruleResources("inbound", r.cacheRules.Inbound)
}

func (r *mqlLinodeFirewall) outboundRules() ([]any, error) {
	return r.ruleResources("outbound", r.cacheRules.Outbound)
}

func derefStrings(p *[]string) []string {
	if p == nil {
		return nil
	}
	return *p
}

func (r *mqlLinodeFirewall) ruleResources(direction string, rules []linodego.FirewallRule) ([]any, error) {
	out := make([]any, 0, len(rules))
	for i, rule := range rules {
		ipv4 := derefStrings(rule.Addresses.IPv4)
		ipv6 := derefStrings(rule.Addresses.IPv6)
		res, err := CreateResource(r.MqlRuntime, "linode.firewall.rule", map[string]*llx.RawData{
			// Rules have no id of their own; their position within the
			// direction is what the API orders and evaluates them by.
			"__id":             llx.StringData(fmt.Sprintf("linode.firewall/%d/%s/%d", r.Id.Data, direction, i)),
			"direction":        llx.StringData(direction),
			"label":            llx.StringData(rule.Label),
			"description":      llx.StringData(rule.Description),
			"action":           llx.StringData(rule.Action),
			"protocol":         llx.StringData(string(rule.Protocol)),
			"ports":            llx.StringData(rule.Ports),
			"ipv4":             strArrayData(ipv4),
			"ipv6":             strArrayData(ipv6),
			"openToAnyAddress": llx.BoolData(anyAddress(ipv4) || anyAddress(ipv6)),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// anyAddress reports whether one of the networks covers every address of
// its family: a prefix length of zero, as in 0.0.0.0/0 or ::/0.
func anyAddress(networks []string) bool {
	for _, n := range networks {
		_, ipnet, err := net.ParseCIDR(n)
		if err != nil {
			continue
		}
		if ones, _ := ipnet.Mask.Size(); ones == 0 {
			return true
		}
	}
	return false
}

// firewallInstanceIDs returns the ids of the instances a firewall is
// attached to: directly, or through one of the instance's interfaces, whose
// parent entity is the instance.
func firewallInstanceIDs(entities []linodego.FirewallDeviceEntity) []int {
	var out []int
	seen := map[int]bool{}
	add := func(id int) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, e := range entities {
		switch {
		case e.Type == linodego.FirewallDeviceLinode:
			add(e.ID)
		case e.ParentEntity != nil && e.ParentEntity.Type == linodego.FirewallDeviceLinode:
			add(e.ParentEntity.ID)
		}
	}
	return out
}

// firewallInterfaceIDs returns the ids of the Linode interfaces a firewall is
// attached to.
func firewallInterfaceIDs(entities []linodego.FirewallDeviceEntity) []int {
	var out []int
	for _, e := range entities {
		if e.Type == linodego.FirewallDeviceLinodeInterface {
			out = append(out, e.ID)
		}
	}
	return out
}

// admitsAnyInbound reports whether a firewall lets inbound traffic from
// every address through: its default inbound policy accepts, or one of its
// inbound rules accepts every address of a family. Ports, protocols and the
// order of the rules are not evaluated.
func admitsAnyInbound(rules linodego.FirewallRuleSet) bool {
	if strings.EqualFold(rules.InboundPolicy, "ACCEPT") {
		return true
	}
	for _, rule := range rules.Inbound {
		if !strings.EqualFold(rule.Action, "ACCEPT") {
			continue
		}
		if anyAddress(derefStrings(rule.Addresses.IPv4)) || anyAddress(derefStrings(rule.Addresses.IPv6)) {
			return true
		}
	}
	return false
}

// firewallNodeBalancerIDs returns the ids of the NodeBalancers a firewall is
// attached to.
func firewallNodeBalancerIDs(entities []linodego.FirewallDeviceEntity) []int {
	var out []int
	for _, e := range entities {
		if e.Type == linodego.FirewallDeviceNodeBalancer {
			out = append(out, e.ID)
		}
	}
	return out
}

func (r *mqlLinodeFirewall) linodes() ([]any, error) {
	return instancesByID(r.MqlRuntime, r.cacheInstanceIDs)
}

func (r *mqlLinodeFirewall) nodeBalancers() ([]any, error) {
	out := []any{}
	if len(r.cacheNodeBalancerIDs) == 0 {
		return out, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := rt.nodeBalancerIndex()
	if err != nil {
		return nil, err
	}
	for _, id := range r.cacheNodeBalancerIDs {
		if nb, ok := idx[int64(id)]; ok {
			out = append(out, nb)
		}
	}
	return out, nil
}

// firewallByID returns the firewall with the given id from the root list, or
// nil when the list does not hold it.
func firewallByID(runtime *plugin.Runtime, id int) (*mqlLinodeFirewall, error) {
	rt, err := root(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := rt.firewallIndex()
	if err != nil {
		return nil, err
	}
	return idx[int64(id)], nil
}
