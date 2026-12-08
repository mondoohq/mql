// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// mqlDigitaloceanFirewallInternal caches the raw rule set and protected
// droplet IDs of a cloud firewall so the typed ingressRules(), egressRules(),
// and droplets() accessors can resolve them without a refetch.
type mqlDigitaloceanFirewallInternal struct {
	cacheInboundRules  []godo.InboundRule
	cacheOutboundRules []godo.OutboundRule
	cacheDropletIDs    []any
}

// mqlDigitaloceanFirewallIngressRuleInternal caches the source target IDs
// of an ingress rule so the typed source* accessors can resolve them
// against the parent's resource indexes.
type mqlDigitaloceanFirewallIngressRuleInternal struct {
	sourceDropletIDs       []any
	sourceLoadBalancerUIDs []any
	sourceKubernetesIDs    []any
}

// mqlDigitaloceanFirewallEgressRuleInternal mirrors the ingress variant
// for an egress rule's destination targets.
type mqlDigitaloceanFirewallEgressRuleInternal struct {
	destinationDropletIDs       []any
	destinationLoadBalancerUIDs []any
	destinationKubernetesIDs    []any
}

// firewallRuleAction returns the action a rule takes. The DigitalOcean API
// spec (firewalls/models/firewall_rule.yml) makes the action optional for
// backward compatibility and defines an unset action as allow, so an absent
// action reads as allow. Any other value is kept as written; openToInternet
// treats it as not allow.
func firewallRuleAction(action godo.FirewallRuleAction) string {
	if action == "" {
		return string(godo.FirewallRuleActionAllow)
	}
	return string(action)
}

// openToInternet reports whether a rule admits traffic from (or to) the
// internet: it allows traffic and its source/destination CIDRs together cover
// most of the internet (see addressesCoverInternet), as a single /0 or as
// ranges such as 0.0.0.0/1 plus 128.0.0.0/1. A deny rule over that range
// blocks traffic rather than admitting it.
func openToInternet(action godo.FirewallRuleAction, addresses []string) bool {
	if !strings.EqualFold(firewallRuleAction(action), string(godo.FirewallRuleActionAllow)) {
		return false
	}
	return addressesCoverInternet(addresses)
}

func (r *mqlDigitaloceanFirewall) ingressRules() ([]any, error) {
	out := make([]any, 0, len(r.cacheInboundRules))
	for i, rule := range r.cacheInboundRules {
		var addresses, tags, loadBalancerUIDs, kubernetesIDs []string
		var dropletIDs []int
		if rule.Sources != nil {
			addresses = rule.Sources.Addresses
			tags = rule.Sources.Tags
			dropletIDs = rule.Sources.DropletIDs
			loadBalancerUIDs = rule.Sources.LoadBalancerUIDs
			kubernetesIDs = rule.Sources.KubernetesIDs
		}

		res, err := CreateResource(r.MqlRuntime, "digitalocean.firewall.ingressRule", map[string]*llx.RawData{
			"__id":            llx.StringData(fmt.Sprintf("%s/inbound/%d", r.Id.Data, i)),
			"protocol":        llx.StringData(rule.Protocol),
			"ports":           llx.StringData(rule.PortRange),
			"action":          llx.StringData(firewallRuleAction(rule.Action)),
			"openToInternet":  llx.BoolData(openToInternet(rule.Action, addresses)),
			"sourceAddresses": llx.ArrayData(toStringSlice(addresses), types.String),
			"sourceTags":      llx.ArrayData(toStringSlice(tags), types.String),
		})
		if err != nil {
			return nil, err
		}
		mqlRule := res.(*mqlDigitaloceanFirewallIngressRule)
		mqlRule.sourceDropletIDs = toIntSlice(dropletIDs)
		mqlRule.sourceLoadBalancerUIDs = toStringSlice(loadBalancerUIDs)
		mqlRule.sourceKubernetesIDs = toStringSlice(kubernetesIDs)
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanFirewall) egressRules() ([]any, error) {
	out := make([]any, 0, len(r.cacheOutboundRules))
	for i, rule := range r.cacheOutboundRules {
		var addresses, tags, loadBalancerUIDs, kubernetesIDs []string
		var dropletIDs []int
		if rule.Destinations != nil {
			addresses = rule.Destinations.Addresses
			tags = rule.Destinations.Tags
			dropletIDs = rule.Destinations.DropletIDs
			loadBalancerUIDs = rule.Destinations.LoadBalancerUIDs
			kubernetesIDs = rule.Destinations.KubernetesIDs
		}

		res, err := CreateResource(r.MqlRuntime, "digitalocean.firewall.egressRule", map[string]*llx.RawData{
			"__id":                 llx.StringData(fmt.Sprintf("%s/outbound/%d", r.Id.Data, i)),
			"protocol":             llx.StringData(rule.Protocol),
			"ports":                llx.StringData(rule.PortRange),
			"action":               llx.StringData(firewallRuleAction(rule.Action)),
			"openToInternet":       llx.BoolData(openToInternet(rule.Action, addresses)),
			"destinationAddresses": llx.ArrayData(toStringSlice(addresses), types.String),
			"destinationTags":      llx.ArrayData(toStringSlice(tags), types.String),
		})
		if err != nil {
			return nil, err
		}
		mqlRule := res.(*mqlDigitaloceanFirewallEgressRule)
		mqlRule.destinationDropletIDs = toIntSlice(dropletIDs)
		mqlRule.destinationLoadBalancerUIDs = toStringSlice(loadBalancerUIDs)
		mqlRule.destinationKubernetesIDs = toStringSlice(kubernetesIDs)
		out = append(out, res)
	}
	return out, nil
}

// --- inbound rule typed source refs ---

func (r *mqlDigitaloceanFirewallIngressRule) sourceDroplets() ([]any, error) {
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return parent.dropletByIDs(r.sourceDropletIDs)
}

func (r *mqlDigitaloceanFirewallIngressRule) sourceLoadBalancers() ([]any, error) {
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return parent.loadBalancerByUIDs(r.sourceLoadBalancerUIDs)
}

func (r *mqlDigitaloceanFirewallIngressRule) sourceKubernetesClusters() ([]any, error) {
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return parent.kubernetesClustersByIDs(r.sourceKubernetesIDs)
}

// --- outbound rule typed destination refs ---

func (r *mqlDigitaloceanFirewallEgressRule) destinationDroplets() ([]any, error) {
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return parent.dropletByIDs(r.destinationDropletIDs)
}

func (r *mqlDigitaloceanFirewallEgressRule) destinationLoadBalancers() ([]any, error) {
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return parent.loadBalancerByUIDs(r.destinationLoadBalancerUIDs)
}

func (r *mqlDigitaloceanFirewallEgressRule) destinationKubernetesClusters() ([]any, error) {
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return parent.kubernetesClustersByIDs(r.destinationKubernetesIDs)
}
