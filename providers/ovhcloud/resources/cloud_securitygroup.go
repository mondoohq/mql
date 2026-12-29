// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// securityGroupRecord is one element of GET
// /v2/publicCloud/project/{projectId}/securityGroup.
type securityGroupRecord struct {
	ID             string             `json:"id"`
	ResourceStatus string             `json:"resourceStatus"`
	CreatedAt      ovhTime            `json:"createdAt"`
	UpdatedAt      ovhTime            `json:"updatedAt"`
	CurrentState   *securityGroupSpec `json:"currentState"`
	TargetSpec     *securityGroupSpec `json:"targetSpec"`
}

// securityGroupSpec is the shape shared by the current state and the target
// specification of a security group.
type securityGroupSpec struct {
	Name         string              `json:"name"`
	Description  string              `json:"description"`
	Location     *securityGroupPlace `json:"location"`
	Rules        []securityGroupRule `json:"rules"`
	DefaultRules []securityGroupRule `json:"defaultRules"`
}

type securityGroupPlace struct {
	Region           string `json:"region"`
	AvailabilityZone string `json:"availabilityZone"`
}

type securityGroupRule struct {
	ID             string       `json:"id,omitempty"`
	Description    string       `json:"description,omitempty"`
	Direction      string       `json:"direction"`
	EthernetType   string       `json:"ethernetType"`
	Protocol       string       `json:"protocol,omitempty"`
	PortRangeMin   *int64       `json:"portRangeMin,omitempty"`
	PortRangeMax   *int64       `json:"portRangeMax,omitempty"`
	RemoteIPPrefix string       `json:"remoteIpPrefix,omitempty"`
	RemoteGroup    *securityRef `json:"remoteGroup,omitempty"`
}

type securityRef struct {
	ID string `json:"id"`
}

// state returns what the security group is, preferring the state OpenStack
// reports over the requested specification, which may not be applied yet.
func (s securityGroupRecord) state() securityGroupSpec {
	if s.CurrentState != nil {
		return *s.CurrentState
	}
	if s.TargetSpec != nil {
		return *s.TargetSpec
	}
	return securityGroupSpec{}
}

type mqlOvhcloudCloudProjectSecurityGroupInternal struct {
	projectID string
	ruleList  []securityGroupRule
}

type mqlOvhcloudCloudProjectSecurityGroupRuleInternal struct {
	projectID     string
	remoteGroupID string
}

func (r *mqlOvhcloudCloudProject) securityGroups() ([]any, error) {
	recs, err := apiGetV2List[securityGroupRecord](r.MqlRuntime, "/v2/publicCloud/project/"+esc(r.Id.Data)+"/securityGroup", "publicCloudProject:apiovh:securityGroup/get")
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		st := rec.state()
		region, zone := "", ""
		if st.Location != nil {
			region, zone = st.Location.Region, st.Location.AvailabilityZone
		}
		defaults, err := toDictList(st.DefaultRules)
		if err != nil {
			return nil, err
		}
		sg, err := newResource[*mqlOvhcloudCloudProjectSecurityGroup](r.MqlRuntime, ResourceOvhcloudCloudProjectSecurityGroup, map[string]*llx.RawData{
			"__id":             llx.StringData("securityGroup/" + r.Id.Data + "/" + rec.ID),
			"id":               llx.StringData(rec.ID),
			"name":             llx.StringData(st.Name),
			"description":      llx.StringData(st.Description),
			"region":           llx.StringData(region),
			"availabilityZone": llx.StringData(zone),
			"resourceStatus":   llx.StringData(rec.ResourceStatus),
			"defaultRules":     llx.ArrayData(defaults, types.Dict),
			"createdAt":        rec.CreatedAt.data(),
			"updatedAt":        rec.UpdatedAt.data(),
		})
		if err != nil {
			return nil, err
		}
		sg.projectID = r.Id.Data
		sg.ruleList = st.Rules
		res = append(res, sg)
	}
	return res, nil
}

func (r *mqlOvhcloudCloudProjectSecurityGroup) rules() ([]any, error) {
	res := make([]any, 0, len(r.ruleList))
	for i, rule := range r.ruleList {
		// Rules in a target specification not yet applied carry no id; the
		// position keeps their ids distinct.
		ruleID := rule.ID
		key := ruleID
		if key == "" {
			key = "pending-" + itoa(i)
		}
		remoteID := ""
		if rule.RemoteGroup != nil {
			remoteID = rule.RemoteGroup.ID
		}
		x, err := newResource[*mqlOvhcloudCloudProjectSecurityGroupRule](r.MqlRuntime, ResourceOvhcloudCloudProjectSecurityGroupRule, map[string]*llx.RawData{
			"__id":           llx.StringData("securityGroupRule/" + r.projectID + "/" + r.Id.Data + "/" + key),
			"id":             llx.StringData(ruleID),
			"direction":      llx.StringData(rule.Direction),
			"ethernetType":   llx.StringData(rule.EthernetType),
			"protocol":       llx.StringData(rule.Protocol),
			"portRangeMin":   llx.IntDataPtr(rule.PortRangeMin),
			"portRangeMax":   llx.IntDataPtr(rule.PortRangeMax),
			"remoteIpPrefix": llx.StringData(rule.RemoteIPPrefix),
			"description":    llx.StringData(rule.Description),
		})
		if err != nil {
			return nil, err
		}
		x.projectID = r.projectID
		x.remoteGroupID = remoteID
		res = append(res, x)
	}
	return res, nil
}

func (r *mqlOvhcloudCloudProjectSecurityGroupRule) remoteGroup() (*mqlOvhcloudCloudProjectSecurityGroup, error) {
	if r.remoteGroupID == "" {
		setNull(&r.RemoteGroup)
		return nil, nil
	}
	p, err := projectByID(r.MqlRuntime, r.projectID)
	if err != nil {
		return nil, err
	}
	groups := p.GetSecurityGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	for _, x := range groups.Data {
		g := x.(*mqlOvhcloudCloudProjectSecurityGroup)
		if g.Id.Data == r.remoteGroupID {
			return g, nil
		}
	}
	setNull(&r.RemoteGroup)
	return nil, nil
}

func (r *mqlOvhcloudCloudProjectSecurityGroupRule) isOpenToInternet() (bool, error) {
	return isOpenToInternet(r.Direction.Data, r.RemoteIpPrefix.Data, r.remoteGroupID), nil
}

// isOpenToInternet reports whether an ingress rule admits any address. A
// rule with neither a remote prefix nor a remote group admits every address.
func isOpenToInternet(direction, remoteIPPrefix, remoteGroupID string) bool {
	if direction != "INGRESS" && direction != "ingress" {
		return false
	}
	if remoteGroupID != "" {
		return false
	}
	return remoteIPPrefix == "" || isAnyAddress(remoteIPPrefix)
}

// instanceBindingRecord is one element of GET
// /v2/publicCloud/project/{projectId}/compute/instance
// (publicCloud.instance.Instance). Only what binds an instance to its
// security groups and to its public addresses is decoded: the v1 instance
// list names neither the groups nor a floating IP.
type instanceBindingRecord struct {
	ID           string                `json:"id"`
	CurrentState *instanceCurrentState `json:"currentState"`
	TargetSpec   *instanceTargetSpec   `json:"targetSpec"`
}

type instanceCurrentState struct {
	SecurityGroups []securityRef     `json:"securityGroups"`
	Networks       []instanceNetwork `json:"networks"`
}

type instanceTargetSpec struct {
	SecurityGroups []securityRef `json:"securityGroups"`
}

// instanceNetwork is one observed network interface of an instance. The
// public (Ext-Net) interface is the one entry without a network id.
type instanceNetwork struct {
	ID        *string                  `json:"id"`
	Addresses []instanceNetworkAddress `json:"addresses"`
}

type instanceNetworkAddress struct {
	IP   string `json:"ip"`
	Type string `json:"type"`
}

// instanceBinding is what the v2 instance list says about one instance.
type instanceBinding struct {
	securityGroupIDs []string
	hasPublicAddress bool
}

// binding prefers the state OpenStack reports over the requested
// specification, which says what will be attached once the instance exists.
func (r instanceBindingRecord) binding() instanceBinding {
	var refs []securityRef
	var b instanceBinding
	switch {
	case r.CurrentState != nil:
		refs = r.CurrentState.SecurityGroups
		b.hasPublicAddress = hasPublicAddress(r.CurrentState.Networks)
	case r.TargetSpec != nil:
		refs = r.TargetSpec.SecurityGroups
	}
	for _, ref := range refs {
		if ref.ID != "" {
			b.securityGroupIDs = append(b.securityGroupIDs, ref.ID)
		}
	}
	return b
}

// hasPublicAddress reports whether an interface carries an address the
// internet can route to: any address of the public interface, or a floating
// or additional IP on any interface.
func hasPublicAddress(networks []instanceNetwork) bool {
	for _, n := range networks {
		for _, a := range n.Addresses {
			if n.ID == nil || strings.EqualFold(a.Type, "FLOATING") || strings.EqualFold(a.Type, "ADDITIONAL") {
				return true
			}
		}
	}
	return false
}

// bindings reads the v2 instance list once per project and keys it by
// instance id, so N instances cost one list call, not N lookups.
func (r *mqlOvhcloudCloudProject) bindings() (map[string]instanceBinding, error) {
	return r.instanceBindings.get(func() (map[string]instanceBinding, error) {
		recs, err := apiGetV2List[instanceBindingRecord](r.MqlRuntime, "/v2/publicCloud/project/"+esc(r.Id.Data)+"/compute/instance", "publicCloudProject:apiovh:instance/get")
		if err != nil {
			return nil, err
		}
		m := make(map[string]instanceBinding, len(recs))
		for _, rec := range recs {
			if rec.ID != "" {
				m[rec.ID] = rec.binding()
			}
		}
		return m, nil
	})
}

// binding is the instance's entry of the v2 instance list. An instance the
// list does not name has unknown security groups: that is an error, never an
// instance without groups.
func (r *mqlOvhcloudCloudProjectInstance) binding() (*mqlOvhcloudCloudProject, instanceBinding, error) {
	p, err := r.project()
	if err != nil {
		return nil, instanceBinding{}, err
	}
	bindings, err := p.bindings()
	if err != nil {
		return nil, instanceBinding{}, err
	}
	b, ok := bindings[r.Id.Data]
	if !ok {
		return nil, instanceBinding{}, llx.NotFound(fmt.Errorf("ovhcloud.cloud.project.instance %q is missing from the instance list that names security groups", r.Id.Data))
	}
	return p, b, nil
}

func (r *mqlOvhcloudCloudProjectInstance) securityGroups() ([]any, error) {
	p, b, err := r.binding()
	if err != nil {
		return nil, err
	}
	if len(b.securityGroupIDs) == 0 {
		return []any{}, nil
	}
	index, err := p.securityGroupIndex.get(func() (map[string]any, error) {
		list := p.GetSecurityGroups()
		if list.Error != nil {
			return nil, list.Error
		}
		return indexBy(list.Data, func(x any) string { return x.(*mqlOvhcloudCloudProjectSecurityGroup).Id.Data }), nil
	})
	if err != nil {
		return nil, err
	}
	return pick(index, b.securityGroupIDs), nil
}

func (r *mqlOvhcloudCloudProjectInstance) internetIngressRules() ([]any, error) {
	groups := r.GetSecurityGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	res := []any{}
	for _, x := range groups.Data {
		rules := x.(*mqlOvhcloudCloudProjectSecurityGroup).GetRules()
		if rules.Error != nil {
			return nil, rules.Error
		}
		for _, y := range rules.Data {
			open := y.(*mqlOvhcloudCloudProjectSecurityGroupRule).GetIsOpenToInternet()
			if open.Error != nil {
				return nil, open.Error
			}
			if open.Data {
				res = append(res, y)
			}
		}
	}
	return res, nil
}

func (r *mqlOvhcloudCloudProjectInstance) internetReachable() (bool, error) {
	_, b, err := r.binding()
	if err != nil {
		return false, err
	}
	if !hasPublicIP(r.addrs) && !b.hasPublicAddress {
		return false, nil
	}
	rules := r.GetInternetIngressRules()
	if rules.Error != nil {
		return false, rules.Error
	}
	return len(rules.Data) > 0, nil
}

func (r *mqlOvhcloudCloudProjectSecurityGroup) instances() ([]any, error) {
	p, err := projectByID(r.MqlRuntime, r.projectID)
	if err != nil {
		return nil, err
	}
	byGroup, err := p.instancesByGroup.get(func() (map[string][]any, error) {
		bindings, err := p.bindings()
		if err != nil {
			return nil, err
		}
		list := p.GetInstances()
		if list.Error != nil {
			return nil, list.Error
		}
		return instancesBySecurityGroup(list.Data, bindings), nil
	})
	if err != nil {
		return nil, err
	}
	if insts, ok := byGroup[r.Id.Data]; ok {
		return insts, nil
	}
	return []any{}, nil
}

// instancesBySecurityGroup inverts the instances' security group lists:
// group id to the instances it is attached to, in the order of the instance
// list.
func instancesBySecurityGroup(instances []any, bindings map[string]instanceBinding) map[string][]any {
	m := map[string][]any{}
	for _, x := range instances {
		seen := map[string]bool{}
		for _, id := range bindings[x.(*mqlOvhcloudCloudProjectInstance).Id.Data].securityGroupIDs {
			if !seen[id] {
				seen[id] = true
				m[id] = append(m[id], x)
			}
		}
	}
	return m
}
