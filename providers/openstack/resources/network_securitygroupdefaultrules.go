// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/pagination"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/netx"
)

// defaultRuleParentGroup is the placeholder Neutron stores as a template's
// remote group. When it copies the template into a new security group it puts
// that group's own id in its place.
const defaultRuleParentGroup = "PARENT"

// defaultSecurityGroupRulesKey is the collection key of the Neutron
// security-groups-default-rules extension. gophercloud has no client for the
// extension, so the list is read with a raw request.
const defaultSecurityGroupRulesKey = "default_security_group_rules"

// defaultSecurityGroupRule is one rule template as Neutron returns it. The
// templates belong to the cloud, not to a project, so Neutron reports no
// project and no timestamps on them.
type defaultSecurityGroupRule struct {
	ID                   string `json:"id"`
	Description          string `json:"description"`
	Direction            string `json:"direction"`
	EtherType            string `json:"ethertype"`
	Protocol             string `json:"protocol"`
	PortRangeMin         *int   `json:"port_range_min"`
	PortRangeMax         *int   `json:"port_range_max"`
	RemoteIPPrefix       string `json:"remote_ip_prefix"`
	RemoteGroupID        string `json:"remote_group_id"`
	RemoteAddressGroupID string `json:"remote_address_group_id"`
	UsedInDefaultSG      *bool  `json:"used_in_default_sg"`
	UsedInNonDefaultSG   *bool  `json:"used_in_non_default_sg"`
}

// defaultSecurityGroupRulePage is one page of the template list. Neutron links
// the next page the same way it does for every other collection.
type defaultSecurityGroupRulePage struct {
	pagination.LinkedPageBase
}

// ResourceKey names the collection, so that joining the pages does not depend
// on the first page holding a rule.
func (r defaultSecurityGroupRulePage) ResourceKey() string {
	return defaultSecurityGroupRulesKey
}

func (r defaultSecurityGroupRulePage) NextPageURL() (string, error) {
	var s struct {
		Links []gophercloud.Link `json:"default_security_group_rules_links"`
	}
	if err := r.ExtractInto(&s); err != nil {
		return "", err
	}
	return gophercloud.ExtractNextURL(s.Links)
}

func (r defaultSecurityGroupRulePage) IsEmpty() (bool, error) {
	if r.StatusCode == 204 {
		return true, nil
	}
	rules, err := extractDefaultSecurityGroupRules(r)
	return len(rules) == 0, err
}

func extractDefaultSecurityGroupRules(page pagination.Page) ([]defaultSecurityGroupRule, error) {
	var s struct {
		Rules []defaultSecurityGroupRule `json:"default_security_group_rules"`
	}
	err := (page.(defaultSecurityGroupRulePage)).ExtractInto(&s)
	return s.Rules, err
}

// listDefaultSecurityGroupRules reads every rule template of the cloud,
// following Neutron's page links.
func listDefaultSecurityGroupRules(client *gophercloud.ServiceClient) ([]defaultSecurityGroupRule, error) {
	url := client.ServiceURL("default-security-group-rules")
	pager := pagination.NewPager(client, url, func(r pagination.PageResult) pagination.Page {
		return defaultSecurityGroupRulePage{pagination.LinkedPageBase{PageResult: r}}
	})
	pages, err := pager.AllPages(ctx())
	if err != nil {
		return nil, err
	}
	return extractDefaultSecurityGroupRules(pages)
}

// ---- openstack.securityGroup.defaultRule ----

type mqlOpenstackSecurityGroupDefaultRuleInternal struct {
	cacheRemoteGroupID        string
	cacheRemoteAddressGroupID string
}

func (r *mqlOpenstackSecurityGroupDefaultRule) id() (string, error) {
	return "openstack.securityGroup.defaultRule/" + r.Id.Data, nil
}

func (o *mqlOpenstack) securityGroupDefaultRules() ([]any, error) {
	client, err := conn(o.MqlRuntime).NetworkClient()
	if err != nil {
		return nil, err
	}
	rules, err := listDefaultSecurityGroupRules(client)
	if err != nil {
		// A cloud without the security-groups-default-rules extension (Neutron
		// before 2023.2) answers 404: it has no templates rather than a failing
		// query.
		if translateOpenstackError(err) == nil {
			return []any{}, nil
		}
		return nil, err
	}

	out := make([]any, 0, len(rules))
	for i := range rules {
		res, err := newMqlOpenstackSecurityGroupDefaultRule(o.MqlRuntime, &rules[i])
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func newMqlOpenstackSecurityGroupDefaultRule(runtime *plugin.Runtime, rule *defaultSecurityGroupRule) (*mqlOpenstackSecurityGroupDefaultRule, error) {
	res, err := CreateResource(runtime, "openstack.securityGroup.defaultRule", map[string]*llx.RawData{
		"__id":                       llx.StringData("openstack.securityGroup.defaultRule/" + rule.ID),
		"id":                         llx.StringData(rule.ID),
		"direction":                  llx.StringData(rule.Direction),
		"ethertype":                  llx.StringData(rule.EtherType),
		"protocol":                   llx.StringData(rule.Protocol),
		"portRangeMin":               llx.IntDataPtr(rule.PortRangeMin),
		"portRangeMax":               llx.IntDataPtr(rule.PortRangeMax),
		"remoteIpPrefix":             llx.StringData(rule.RemoteIPPrefix),
		"description":                llx.StringData(rule.Description),
		"matchesOwnGroup":            llx.BoolData(rule.matchesOwnGroup()),
		"usedInDefaultSecurityGroup": llx.BoolDataPtr(rule.UsedInDefaultSG),
		"usedInCustomSecurityGroups": llx.BoolDataPtr(rule.UsedInNonDefaultSG),
	})
	if err != nil {
		return nil, err
	}
	mqlRule := res.(*mqlOpenstackSecurityGroupDefaultRule)
	mqlRule.cacheRemoteGroupID = rule.namedRemoteGroupID()
	mqlRule.cacheRemoteAddressGroupID = rule.RemoteAddressGroupID
	return mqlRule, nil
}

// matchesOwnGroup reports whether the template's remote group is the
// placeholder for the security group the rule is copied into.
func (r *defaultSecurityGroupRule) matchesOwnGroup() bool {
	return r.RemoteGroupID == defaultRuleParentGroup
}

// namedRemoteGroupID returns the id of the security group the template names
// as its remote group. The placeholder is not an id, so it yields none.
func (r *defaultSecurityGroupRule) namedRemoteGroupID() string {
	if r.matchesOwnGroup() {
		return ""
	}
	return r.RemoteGroupID
}

func (r *mqlOpenstackSecurityGroupDefaultRule) remoteGroup() (*mqlOpenstackSecurityGroup, error) {
	if r.cacheRemoteGroupID == "" {
		r.RemoteGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "openstack.securityGroup", map[string]*llx.RawData{
		"id": llx.StringData(r.cacheRemoteGroupID),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackSecurityGroup), nil
}

func (r *mqlOpenstackSecurityGroupDefaultRule) remoteAddressGroup() (*mqlOpenstackNetworkAddressGroup, error) {
	if r.cacheRemoteAddressGroupID == "" {
		r.RemoteAddressGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "openstack.network.addressGroup", map[string]*llx.RawData{
		"id": llx.StringData(r.cacheRemoteAddressGroupID),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackNetworkAddressGroup), nil
}

// prefixAdmitsInternet reports whether a remote IP prefix admits the internet
// as netx judges it. known is false when the prefix cannot be read as an
// address range, in which case there is nothing to judge.
func prefixAdmitsInternet(prefix string) (public bool, known bool) {
	if _, unparsed := netx.ParseAddressSet([]string{prefix}, netx.ParseOptions{}); len(unparsed) > 0 {
		return false, false
	}
	return netx.CoversInternet(prefix), true
}

// includesPublicSource reports whether the template's source reaches the
// public internet, by the rules of openstack.securityGroup.rule: a remote CIDR
// that admits the internet, a remote address group whose members together do,
// or a template scoped to nothing at all, which Neutron treats as any source.
// A template scoped to a security group, its own or another, is not public.
// The answer is null when the range it would be judged on cannot be read.
func (r *mqlOpenstackSecurityGroupDefaultRule) includesPublicSource() (bool, error) {
	unknown := func() (bool, error) {
		r.IncludesPublicSource.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}

	if prefix := r.RemoteIpPrefix.Data; prefix != "" {
		public, known := prefixAdmitsInternet(prefix)
		if !known {
			return unknown()
		}
		return public, nil
	}

	if r.cacheRemoteAddressGroupID != "" {
		group := r.GetRemoteAddressGroup()
		if group.Error != nil {
			return false, group.Error
		}
		if group.Data == nil {
			return unknown()
		}
		public := group.Data.GetContainsPublicAddress()
		if public.Error != nil {
			return false, public.Error
		}
		return public.Data, nil
	}

	return !r.MatchesOwnGroup.Data && r.cacheRemoteGroupID == "", nil
}
