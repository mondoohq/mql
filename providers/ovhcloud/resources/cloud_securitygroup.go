// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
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
