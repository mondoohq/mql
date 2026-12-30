// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

func (r *mqlOvhcloudIam) id() (string, error) {
	return ResourceOvhcloudIam, nil
}

// iamAction is one entry of an allow, except or deny list.
type iamAction struct {
	Action string `json:"action"`
}

// iamPermissions is the allow/except/deny block shared by policies and
// permissions groups.
type iamPermissions struct {
	Allow  []iamAction `json:"allow"`
	Except []iamAction `json:"except"`
	Deny   []iamAction `json:"deny"`
}

func actionNames(actions []iamAction) []any {
	res := make([]any, 0, len(actions))
	for _, a := range actions {
		res = append(res, a.Action)
	}
	return res
}

// iamPolicyRecord is one element of GET /v2/iam/policy.
type iamPolicyRecord struct {
	ID                string         `json:"id"`
	Name              string         `json:"name"`
	Description       string         `json:"description"`
	Owner             string         `json:"owner"`
	ReadOnly          bool           `json:"readOnly"`
	Identities        []string       `json:"identities"`
	Resources         []iamURNRef    `json:"resources"`
	Permissions       iamPermissions `json:"permissions"`
	PermissionsGroups []iamURNRef    `json:"permissionsGroups"`
	Conditions        any            `json:"conditions"`
	CreatedAt         ovhTime        `json:"createdAt"`
	UpdatedAt         ovhTime        `json:"updatedAt"`
	ExpiredAt         ovhTime        `json:"expiredAt"`
}

// iamURNRef is a reference by URN, as policies list their resources and
// permissions groups.
type iamURNRef struct {
	URN string `json:"urn"`
}

func urns(refs []iamURNRef) []string {
	res := make([]string, 0, len(refs))
	for _, r := range refs {
		res = append(res, r.URN)
	}
	return res
}

type mqlOvhcloudIamPolicyInternal struct {
	permissionsGroupURNs []string
	allowList            []string
	identityURNs         []string
	resourceURNs         []string
}

func (r *mqlOvhcloudIam) policies() ([]any, error) {
	recs, err := apiGetV2List[iamPolicyRecord](r.MqlRuntime, "/v2/iam/policy", "account:apiovh:iam/policy/get")
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		p, err := newIamPolicy(r.MqlRuntime, rec)
		if err != nil {
			return nil, err
		}
		res = append(res, p)
	}
	return res, nil
}

func newIamPolicy(runtime *plugin.Runtime, rec iamPolicyRecord) (*mqlOvhcloudIamPolicy, error) {
	conditions, err := toDict(rec.Conditions)
	if err != nil {
		return nil, err
	}
	allow := actionNames(rec.Permissions.Allow)
	p, err := newResource[*mqlOvhcloudIamPolicy](runtime, ResourceOvhcloudIamPolicy, map[string]*llx.RawData{
		"__id":        llx.StringData("iamPolicy/" + rec.ID),
		"id":          llx.StringData(rec.ID),
		"name":        llx.StringData(rec.Name),
		"description": llx.StringData(rec.Description),
		"owner":       llx.StringData(rec.Owner),
		"readOnly":    llx.BoolData(rec.ReadOnly),
		"identities":  llx.ArrayData(strSlice(rec.Identities), types.String),
		"resources":   llx.ArrayData(strSlice(urns(rec.Resources)), types.String),
		"allow":       llx.ArrayData(allow, types.String),
		"except":      llx.ArrayData(actionNames(rec.Permissions.Except), types.String),
		"deny":        llx.ArrayData(actionNames(rec.Permissions.Deny), types.String),
		"conditions":  llx.DictData(conditions),
		"createdAt":   rec.CreatedAt.data(),
		"updatedAt":   rec.UpdatedAt.data(),
		"expiresAt":   rec.ExpiredAt.data(),
	})
	if err != nil {
		return nil, err
	}
	p.permissionsGroupURNs = urns(rec.PermissionsGroups)
	p.identityURNs = rec.Identities
	p.resourceURNs = urns(rec.Resources)
	p.allowList = make([]string, 0, len(allow))
	for _, a := range rec.Permissions.Allow {
		p.allowList = append(p.allowList, a.Action)
	}
	return p, nil
}

func (r *mqlOvhcloudIamPolicy) allowsAllActions() (bool, error) {
	return allowsAllActions(r.allowList), nil
}

// allowsAllActions reports whether an allow list grants every action.
func allowsAllActions(allow []string) bool {
	for _, a := range allow {
		if strings.TrimSpace(a) == "*" {
			return true
		}
	}
	return false
}

// mqlOvhcloudIamInternal holds the URN indexes policies resolve their
// references through, built once from the cached lists.
type mqlOvhcloudIamInternal struct {
	permissionsGroupsByURN lazyIndex[any]
	resourceGroupsByURN    lazyIndex[any]

	// Subscription ids of the IAM logs, read once (log.go).
	logSubscriptionIDs lazyIDs
}

// accountIam returns the cached IAM resource.
func accountIam(runtime *plugin.Runtime) (*mqlOvhcloudIam, error) {
	iam, err := NewResource(runtime, ResourceOvhcloudIam, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return iam.(*mqlOvhcloudIam), nil
}

func (r *mqlOvhcloudIam) permissionsGroupIndex() (map[string]any, error) {
	return r.permissionsGroupsByURN.get(func() (map[string]any, error) {
		groups := r.GetPermissionsGroups()
		if groups.Error != nil {
			return nil, groups.Error
		}
		return indexBy(groups.Data, func(x any) string {
			return x.(*mqlOvhcloudIamPermissionsGroup).Urn.Data
		}), nil
	})
}

func (r *mqlOvhcloudIam) resourceGroupIndex() (map[string]any, error) {
	return r.resourceGroupsByURN.get(func() (map[string]any, error) {
		groups := r.GetResourceGroups()
		if groups.Error != nil {
			return nil, groups.Error
		}
		return indexBy(groups.Data, func(x any) string {
			return x.(*mqlOvhcloudIamResourceGroup).Urn.Data
		}), nil
	})
}

func (r *mqlOvhcloudIamPolicy) permissionsGroups() ([]any, error) {
	if len(r.permissionsGroupURNs) == 0 {
		return []any{}, nil
	}
	iam, err := accountIam(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	index, err := iam.permissionsGroupIndex()
	if err != nil {
		return nil, err
	}
	return pick(index, r.permissionsGroupURNs), nil
}

// accountMe returns the cached account resource, whose identity lists the
// policy accessors resolve through.
func accountMe(runtime *plugin.Runtime) (*mqlOvhcloudMe, error) {
	me, err := NewResource(runtime, ResourceOvhcloudMe, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return me.(*mqlOvhcloudMe), nil
}

// identitiesOf resolves URNs through one of the account's identity indexes.
func identitiesOf(runtime *plugin.Runtime, urns []string, index func(*mqlOvhcloudMe) (map[string]any, error)) ([]any, error) {
	if len(urns) == 0 {
		return []any{}, nil
	}
	me, err := accountMe(runtime)
	if err != nil {
		return nil, err
	}
	m, err := index(me)
	if err != nil {
		return nil, err
	}
	return pick(m, urns), nil
}

func (r *mqlOvhcloudIamPolicy) identityUsers() ([]any, error) {
	return identitiesOf(r.MqlRuntime, r.identityURNs, (*mqlOvhcloudMe).identityUserIndex)
}

func (r *mqlOvhcloudIamPolicy) identityGroups() ([]any, error) {
	return identitiesOf(r.MqlRuntime, r.identityURNs, (*mqlOvhcloudMe).identityGroupURNIndex)
}

func (r *mqlOvhcloudIamPolicy) oauth2Clients() ([]any, error) {
	return identitiesOf(r.MqlRuntime, r.identityURNs, (*mqlOvhcloudMe).oauth2ClientIndex)
}

func (r *mqlOvhcloudIamPolicy) resourceGroups() ([]any, error) {
	if len(r.resourceURNs) == 0 {
		return []any{}, nil
	}
	iam, err := accountIam(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	index, err := iam.resourceGroupIndex()
	if err != nil {
		return nil, err
	}
	return pick(index, r.resourceURNs), nil
}

// iamResourceGroupRecord is one element of GET /v2/iam/resourceGroup.
type iamResourceGroupRecord struct {
	ID        string      `json:"id"`
	Name      string      `json:"name"`
	Owner     string      `json:"owner"`
	ReadOnly  bool        `json:"readOnly"`
	URN       string      `json:"urn"`
	Resources []iamURNRef `json:"resources"`
	CreatedAt ovhTime     `json:"createdAt"`
	UpdatedAt ovhTime     `json:"updatedAt"`
}

func (r *mqlOvhcloudIam) resourceGroups() ([]any, error) {
	recs, err := apiGetV2List[iamResourceGroupRecord](r.MqlRuntime, "/v2/iam/resourceGroup", "account:apiovh:iam/resourceGroup/get")
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		g, err := CreateResource(r.MqlRuntime, ResourceOvhcloudIamResourceGroup, map[string]*llx.RawData{
			"__id":      llx.StringData("iamResourceGroup/" + rec.ID),
			"id":        llx.StringData(rec.ID),
			"name":      llx.StringData(rec.Name),
			"owner":     llx.StringData(rec.Owner),
			"readOnly":  llx.BoolData(rec.ReadOnly),
			"urn":       llx.StringData(rec.URN),
			"resources": llx.ArrayData(strSlice(urns(rec.Resources)), types.String),
			"createdAt": rec.CreatedAt.data(),
			"updatedAt": rec.UpdatedAt.data(),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, g)
	}
	return res, nil
}

// iamPermissionsGroupRecord is one element of GET /v2/iam/permissionsGroup.
type iamPermissionsGroupRecord struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Owner       string         `json:"owner"`
	URN         string         `json:"urn"`
	Permissions iamPermissions `json:"permissions"`
	CreatedAt   ovhTime        `json:"createdAt"`
	UpdatedAt   ovhTime        `json:"updatedAt"`
}

func (r *mqlOvhcloudIam) permissionsGroups() ([]any, error) {
	recs, err := apiGetV2List[iamPermissionsGroupRecord](r.MqlRuntime, "/v2/iam/permissionsGroup", "account:apiovh:iam/permissionsGroup/get")
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		g, err := CreateResource(r.MqlRuntime, ResourceOvhcloudIamPermissionsGroup, map[string]*llx.RawData{
			"__id":        llx.StringData("iamPermissionsGroup/" + rec.URN),
			"id":          llx.StringData(rec.ID),
			"name":        llx.StringData(rec.Name),
			"description": llx.StringData(rec.Description),
			"owner":       llx.StringData(rec.Owner),
			"urn":         llx.StringData(rec.URN),
			"allow":       llx.ArrayData(actionNames(rec.Permissions.Allow), types.String),
			"except":      llx.ArrayData(actionNames(rec.Permissions.Except), types.String),
			"deny":        llx.ArrayData(actionNames(rec.Permissions.Deny), types.String),
			"createdAt":   rec.CreatedAt.data(),
			"updatedAt":   rec.UpdatedAt.data(),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, g)
	}
	return res, nil
}
