// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	cam "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cam/v20190116"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
)

const (
	// camPageSizeDefault is used where CAM documents a default page size but
	// no maximum.
	camPageSizeDefault = 20
	// camPageSizeMax is used where CAM documents 200 as the maximum.
	camPageSizeMax = 200
)

// The functions below wrap one CAM listing each. They return the SDK records
// unchanged and leave error classification to the caller, so they can be
// exercised against a test server.

func fetchCamUsers(c *cam.Client) ([]*cam.SubAccountInfo, error) {
	resp, err := c.ListUsers(cam.NewListUsersRequest())
	if err != nil {
		return nil, err
	}
	if resp.Response == nil {
		return []*cam.SubAccountInfo{}, nil
	}
	return nonNil(resp.Response.Data), nil
}

func fetchCamUser(c *cam.Client, name string) (*cam.GetUserResponseParams, error) {
	req := cam.NewGetUserRequest()
	req.Name = common.StringPtr(name)
	resp, err := c.GetUser(req)
	if err != nil {
		return nil, err
	}
	return resp.Response, nil
}

func fetchCamGroups(c *cam.Client) ([]*cam.GroupInfo, error) {
	return pageAll(camPageSizeDefault, groupKey, func(page, size uint64) ([]*cam.GroupInfo, uint64, error) {
		req := cam.NewListGroupsRequest()
		req.Page, req.Rp = common.Uint64Ptr(page), common.Uint64Ptr(size)
		resp, err := c.ListGroups(req)
		if err != nil || resp.Response == nil {
			return nil, 0, err
		}
		return nonNil(resp.Response.GroupInfo), u64(resp.Response.TotalNum), nil
	})
}

func fetchCamRoles(c *cam.Client) ([]*cam.RoleInfo, error) {
	return pageAll(camPageSizeMax, func(r *cam.RoleInfo) string { return strVal(r.RoleId) },
		func(page, size uint64) ([]*cam.RoleInfo, uint64, error) {
			req := cam.NewDescribeRoleListRequest()
			req.Page, req.Rp = common.Uint64Ptr(page), common.Uint64Ptr(size)
			resp, err := c.DescribeRoleList(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.List), u64(resp.Response.TotalNum), nil
		})
}

func fetchCamPolicies(c *cam.Client) ([]*cam.StrategyInfo, error) {
	return pageAll(camPageSizeMax, func(p *cam.StrategyInfo) string { return u64Key(p.PolicyId) },
		func(page, size uint64) ([]*cam.StrategyInfo, uint64, error) {
			req := cam.NewListPoliciesRequest()
			req.Page, req.Rp = common.Uint64Ptr(page), common.Uint64Ptr(size)
			req.Scope = common.StringPtr("All")
			resp, err := c.ListPolicies(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.List), u64(resp.Response.TotalNum), nil
		})
}

func fetchCamPolicyDocument(c *cam.Client, policyID uint64) (string, error) {
	req := cam.NewGetPolicyRequest()
	req.PolicyId = common.Uint64Ptr(policyID)
	resp, err := c.GetPolicy(req)
	if err != nil || resp.Response == nil {
		return "", err
	}
	return strVal(resp.Response.PolicyDocument), nil
}

func fetchCamAccessKeys(c *cam.Client, uin uint64) ([]*cam.AccessKey, error) {
	req := cam.NewListAccessKeysRequest()
	req.TargetUin = common.Uint64Ptr(uin)
	resp, err := c.ListAccessKeys(req)
	if err != nil || resp.Response == nil {
		return nil, err
	}
	return nonNil(resp.Response.AccessKeys), nil
}

// camLastUsedBatch is the most SecretIds GetSecurityLastUsed takes per call.
const camLastUsedBatch = 10

// fetchCamAccessKeysLastUsed reads the last use of the given keys, ten per
// call. A key the answer does not carry is absent from the map.
func fetchCamAccessKeysLastUsed(c *cam.Client, accessKeyIDs []string) (map[string]*cam.SecretIdLastUsed, error) {
	res := make(map[string]*cam.SecretIdLastUsed, len(accessKeyIDs))
	for _, batch := range chunks(accessKeyIDs, camLastUsedBatch) {
		req := cam.NewGetSecurityLastUsedRequest()
		req.SecretIdList = common.StringPtrs(batch)
		resp, err := c.GetSecurityLastUsed(req)
		if err != nil {
			return nil, err
		}
		if resp.Response == nil {
			continue
		}
		want := make(map[string]bool, len(batch))
		for _, id := range batch {
			want[id] = true
		}
		for _, row := range resp.Response.SecretIdLastUsedRows {
			if row != nil && want[strVal(row.SecretId)] {
				res[strVal(row.SecretId)] = row
			}
		}
	}
	return res, nil
}

// chunks splits items into consecutive slices of at most size elements.
func chunks[T any](items []T, size int) [][]T {
	var res [][]T
	for len(items) > size {
		res = append(res, items[:size])
		items = items[size:]
	}
	if len(items) > 0 {
		res = append(res, items)
	}
	return res
}

func fetchCamUserMfaFlags(c *cam.Client, uin uint64) (*cam.DescribeSafeAuthFlagCollResponseParams, error) {
	req := cam.NewDescribeSafeAuthFlagCollRequest()
	req.SubUin = common.Uint64Ptr(uin)
	resp, err := c.DescribeSafeAuthFlagColl(req)
	if err != nil {
		return nil, err
	}
	return resp.Response, nil
}

func fetchCamAccountSummary(c *cam.Client) (*cam.GetAccountSummaryResponseParams, error) {
	resp, err := c.GetAccountSummary(cam.NewGetAccountSummaryRequest())
	if err != nil {
		return nil, err
	}
	return resp.Response, nil
}

func fetchCamUsersForGroup(c *cam.Client, groupID uint64) ([]*cam.GroupMemberInfo, error) {
	return pageAll(camPageSizeDefault, func(m *cam.GroupMemberInfo) string { return u64Key(m.Uin) },
		func(page, size uint64) ([]*cam.GroupMemberInfo, uint64, error) {
			req := cam.NewListUsersForGroupRequest()
			req.GroupId = common.Uint64Ptr(groupID)
			req.Page, req.Rp = common.Uint64Ptr(page), common.Uint64Ptr(size)
			resp, err := c.ListUsersForGroup(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.UserInfo), u64(resp.Response.TotalNum), nil
		})
}

// Entity types of an AttachEntityOfPolicy (RelatedType).
const (
	camEntityUser  = 1
	camEntityGroup = 2
	camEntityRole  = 3
)

// policyEntities are the identities a policy is attached to.
type policyEntities struct {
	userUins []uint64
	groupIDs []uint64
	roleIDs  []string
}

// fetchCamPolicyEntities lists the users, groups, and roles a policy is
// attached to.
func fetchCamPolicyEntities(c *cam.Client, policyID uint64) (*policyEntities, error) {
	items, err := pageAll(camPageSizeDefault, func(e *cam.AttachEntityOfPolicy) string {
		return u64Key(e.RelatedType) + "/" + strVal(e.Id) + "/" + u64Key(e.Uin)
	}, func(page, size uint64) ([]*cam.AttachEntityOfPolicy, uint64, error) {
		req := cam.NewListEntitiesForPolicyRequest()
		req.PolicyId = common.Uint64Ptr(policyID)
		req.Page, req.Rp = common.Uint64Ptr(page), common.Uint64Ptr(size)
		req.EntityFilter = common.StringPtr("All")
		resp, err := c.ListEntitiesForPolicy(req)
		if err != nil || resp.Response == nil {
			return nil, 0, err
		}
		return nonNil(resp.Response.List), u64(resp.Response.TotalNum), nil
	})
	if err != nil {
		return nil, err
	}
	return splitPolicyEntities(items), nil
}

// splitPolicyEntities sorts attached entities by type. A user is identified
// by its Uin, falling back to a numeric Id; a group by its numeric Id; a role
// by its Id.
func splitPolicyEntities(items []*cam.AttachEntityOfPolicy) *policyEntities {
	res := &policyEntities{userUins: []uint64{}, groupIDs: []uint64{}, roleIDs: []string{}}
	for _, e := range items {
		switch u64(e.RelatedType) {
		case camEntityUser:
			uin := u64(e.Uin)
			if uin == 0 {
				uin, _ = strconv.ParseUint(strVal(e.Id), 10, 64)
			}
			if uin != 0 {
				res.userUins = append(res.userUins, uin)
			}
		case camEntityGroup:
			if id, err := strconv.ParseUint(strVal(e.Id), 10, 64); err == nil {
				res.groupIDs = append(res.groupIDs, id)
			}
		case camEntityRole:
			if id := strVal(e.Id); id != "" {
				res.roleIDs = append(res.roleIDs, id)
			}
		}
	}
	return res
}

// fetchCamUserPolicyIDs lists the IDs of the policies attached directly to a user.
func fetchCamUserPolicyIDs(c *cam.Client, uin uint64) ([]uint64, error) {
	items, err := pageAll(camPageSizeDefault, attachKey, func(page, size uint64) ([]*cam.AttachPolicyInfo, uint64, error) {
		req := cam.NewListAttachedUserPoliciesRequest()
		req.TargetUin = common.Uint64Ptr(uin)
		req.Page, req.Rp = common.Uint64Ptr(page), common.Uint64Ptr(size)
		resp, err := c.ListAttachedUserPolicies(req)
		if err != nil || resp.Response == nil {
			return nil, 0, err
		}
		return nonNil(resp.Response.List), u64(resp.Response.TotalNum), nil
	})
	return attachedIDs(items), err
}

// fetchCamGroupPolicyIDs lists the IDs of the policies attached to a group.
func fetchCamGroupPolicyIDs(c *cam.Client, groupID uint64) ([]uint64, error) {
	items, err := pageAll(camPageSizeDefault, attachKey, func(page, size uint64) ([]*cam.AttachPolicyInfo, uint64, error) {
		req := cam.NewListAttachedGroupPoliciesRequest()
		req.TargetGroupId = common.Uint64Ptr(groupID)
		req.Page, req.Rp = common.Uint64Ptr(page), common.Uint64Ptr(size)
		resp, err := c.ListAttachedGroupPolicies(req)
		if err != nil || resp.Response == nil {
			return nil, 0, err
		}
		return nonNil(resp.Response.List), u64(resp.Response.TotalNum), nil
	})
	return attachedIDs(items), err
}

// fetchCamRolePolicyIDs lists the IDs of the policies attached to a role.
func fetchCamRolePolicyIDs(c *cam.Client, roleID string) ([]uint64, error) {
	items, err := pageAll(camPageSizeMax, func(p *cam.AttachedPolicyOfRole) string { return u64Key(p.PolicyId) },
		func(page, size uint64) ([]*cam.AttachedPolicyOfRole, uint64, error) {
			req := cam.NewListAttachedRolePoliciesRequest()
			req.RoleId = common.StringPtr(roleID)
			req.Page, req.Rp = common.Uint64Ptr(page), common.Uint64Ptr(size)
			resp, err := c.ListAttachedRolePolicies(req)
			if err != nil || resp.Response == nil {
				return nil, 0, err
			}
			return nonNil(resp.Response.List), u64(resp.Response.TotalNum), nil
		})
	if err != nil {
		return nil, err
	}
	ids := make([]uint64, 0, len(items))
	for _, p := range items {
		if p.PolicyId != nil {
			ids = append(ids, *p.PolicyId)
		}
	}
	return ids, nil
}

// fetchCamUserBoundaryID returns the ID of a user's permission boundary
// policy, or 0 when the user has none.
func fetchCamUserBoundaryID(c *cam.Client, uin uint64) (uint64, error) {
	req := cam.NewGetUserPermissionBoundaryRequest()
	req.TargetUin = common.Int64Ptr(int64(uin))
	resp, err := c.GetUserPermissionBoundary(req)
	if err != nil || resp.Response == nil {
		return 0, err
	}
	return positiveID(resp.Response.PolicyId), nil
}

// fetchCamRoleBoundaryID returns the ID of a role's permission boundary
// policy, or 0 when the role has none.
func fetchCamRoleBoundaryID(c *cam.Client, roleID string) (uint64, error) {
	req := cam.NewGetRolePermissionBoundaryRequest()
	req.RoleId = common.StringPtr(roleID)
	resp, err := c.GetRolePermissionBoundary(req)
	if err != nil || resp.Response == nil {
		return 0, err
	}
	return positiveID(resp.Response.PolicyId), nil
}

func fetchCamPasswordRules(c *cam.Client) (*cam.GetPasswordRulesResponseParams, error) {
	resp, err := c.GetPasswordRules(cam.NewGetPasswordRulesRequest())
	if err != nil {
		return nil, err
	}
	return resp.Response, nil
}

func fetchCamSamlProviders(c *cam.Client) ([]*cam.SAMLProviderInfo, error) {
	resp, err := c.ListSAMLProviders(cam.NewListSAMLProvidersRequest())
	if err != nil || resp.Response == nil {
		return nil, err
	}
	return nonNil(resp.Response.SAMLProviderSet), nil
}

// camIdentityNotExist is the code CAM answers when the identity provider or
// single sign-on configuration asked for does not exist.
const camIdentityNotExist = "ResourceNotFound.IdentityNotExist"

// absentIdentity turns the answer "this identity provider does not exist"
// into a nil result. Every other error is returned unchanged.
func absentIdentity[T any](resp *T, err error) (*T, error) {
	if code, ok := sdkErrorCode(err); ok && code == camIdentityNotExist {
		return nil, nil
	}
	return resp, err
}

// fetchCamSamlProvider reads one SAML identity provider with its metadata
// document. A provider that does not exist yields nil.
func fetchCamSamlProvider(c *cam.Client, name string) (*cam.GetSAMLProviderResponseParams, error) {
	req := cam.NewGetSAMLProviderRequest()
	req.Name = common.StringPtr(name)
	resp, err := c.GetSAMLProvider(req)
	if err != nil {
		return absentIdentity[cam.GetSAMLProviderResponseParams](nil, err)
	}
	return resp.Response, nil
}

// fetchCamOIDCProvider reads one OIDC identity provider for role-based single
// sign-on. A provider that does not exist yields nil.
func fetchCamOIDCProvider(c *cam.Client, name string) (*cam.DescribeOIDCConfigResponseParams, error) {
	req := cam.NewDescribeOIDCConfigRequest()
	req.Name = common.StringPtr(name)
	resp, err := c.DescribeOIDCConfig(req)
	if err != nil {
		return absentIdentity[cam.DescribeOIDCConfigResponseParams](nil, err)
	}
	return resp.Response, nil
}

// fetchCamUserSamlConfig reads the SAML configuration for user-based single
// sign-on. An account without one yields nil.
func fetchCamUserSamlConfig(c *cam.Client) (*cam.DescribeUserSAMLConfigResponseParams, error) {
	resp, err := c.DescribeUserSAMLConfig(cam.NewDescribeUserSAMLConfigRequest())
	if err != nil {
		return absentIdentity[cam.DescribeUserSAMLConfigResponseParams](nil, err)
	}
	return resp.Response, nil
}

// fetchCamUserOIDCConfig reads the OIDC configuration for user-based single
// sign-on. An account without one yields nil.
func fetchCamUserOIDCConfig(c *cam.Client) (*cam.DescribeUserOIDCConfigResponseParams, error) {
	resp, err := c.DescribeUserOIDCConfig(cam.NewDescribeUserOIDCConfigRequest())
	if err != nil {
		return absentIdentity[cam.DescribeUserOIDCConfigResponseParams](nil, err)
	}
	return resp.Response, nil
}

func groupKey(g *cam.GroupInfo) string { return u64Key(g.GroupId) }

func attachKey(p *cam.AttachPolicyInfo) string { return u64Key(p.PolicyId) }

func attachedIDs(items []*cam.AttachPolicyInfo) []uint64 {
	ids := make([]uint64, 0, len(items))
	for _, p := range items {
		if p.PolicyId != nil {
			ids = append(ids, *p.PolicyId)
		}
	}
	return ids
}

func positiveID(v *int64) uint64 {
	if v == nil || *v <= 0 {
		return 0
	}
	return uint64(*v)
}

func u64(v *uint64) uint64 {
	if v == nil {
		return 0
	}
	return *v
}

func u64Key(v *uint64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatUint(*v, 10)
}

// nonNil drops nil entries from an SDK slice, which the JSON decoder produces
// for a null array member.
func nonNil[T any](items []*T) []*T {
	res := make([]*T, 0, len(items))
	for _, it := range items {
		if it != nil {
			res = append(res, it)
		}
	}
	return res
}
