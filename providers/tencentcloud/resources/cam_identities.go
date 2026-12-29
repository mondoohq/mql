// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	cam "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cam/v20190116"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
)

type mqlTencentcloudCamUserInternal struct {
	lock       sync.Mutex
	detail     *cam.GetUserResponseParams
	detailDone bool
	mfa        *cam.DescribeSafeAuthFlagCollResponseParams
	mfaDone    bool
}

func (r *mqlTencentcloudCamUser) uinValue() uint64 {
	return uint64(r.Uin.Data)
}

// fetchDetail reads the GetUser record once; it carries the last sign-in.
func (r *mqlTencentcloudCamUser) fetchDetail() (*cam.GetUserResponseParams, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.detailDone {
		return r.detail, nil
	}
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	detail, err := fetchCamUser(client, r.Name.Data)
	if err != nil {
		return nil, classifyError(err, "cam:GetUser")
	}
	r.detail, r.detailDone = detail, true
	return detail, nil
}

func (r *mqlTencentcloudCamUser) lastLoginAt() (*time.Time, error) {
	d, err := r.fetchDetail()
	if err != nil || d == nil {
		return nil, err
	}
	return parseTencentTime(d.RecentlyLoginTime), nil
}

func (r *mqlTencentcloudCamUser) lastLoginIp() (string, error) {
	d, err := r.fetchDetail()
	if err != nil || d == nil {
		return "", err
	}
	return strVal(d.RecentlyLoginIP), nil
}

// fetchMfa reads the user's login and sensitive-operation protection once.
func (r *mqlTencentcloudCamUser) fetchMfa() (*cam.DescribeSafeAuthFlagCollResponseParams, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.mfaDone {
		return r.mfa, nil
	}
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	mfa, err := fetchCamUserMfaFlags(client, r.uinValue())
	if err != nil {
		return nil, classifyError(err, "cam:DescribeSafeAuthFlagColl")
	}
	r.mfa, r.mfaDone = mfa, true
	return mfa, nil
}

// mfaMethods lists the verification methods a LoginActionFlag turns on. A
// flag is on when its value is 1.
func mfaMethods(f *cam.LoginActionFlag) []any {
	res := []any{}
	if f == nil {
		return res
	}
	flags := []struct {
		name string
		v    *uint64
	}{
		{"phone", f.Phone},
		{"hardToken", f.Token},
		{"softToken", f.Stoken},
		{"wechat", f.Wechat},
		{"email", f.Mail},
		{"u2fToken", f.U2FToken},
		{"passkey", f.Passkey},
		{"custom", f.Custom},
	}
	for _, fl := range flags {
		if u64Val(fl.v) == 1 {
			res = append(res, fl.name)
		}
	}
	return res
}

func (r *mqlTencentcloudCamUser) loginMfaMethods() ([]any, error) {
	m, err := r.fetchMfa()
	if err != nil || m == nil {
		return nil, err
	}
	return mfaMethods(m.LoginFlag), nil
}

func (r *mqlTencentcloudCamUser) loginMfaEnabled() (bool, error) {
	m, err := r.fetchMfa()
	if err != nil || m == nil {
		return false, err
	}
	return len(mfaMethods(m.LoginFlag)) > 0, nil
}

func (r *mqlTencentcloudCamUser) actionMfaMethods() ([]any, error) {
	m, err := r.fetchMfa()
	if err != nil || m == nil {
		return nil, err
	}
	return mfaMethods(m.ActionFlag), nil
}

func (r *mqlTencentcloudCamUser) actionMfaEnabled() (bool, error) {
	m, err := r.fetchMfa()
	if err != nil || m == nil {
		return false, err
	}
	return len(mfaMethods(m.ActionFlag)) > 0, nil
}

func (r *mqlTencentcloudCamUser) accessKeys() ([]any, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	keys, err := fetchCamAccessKeys(client, r.uinValue())
	if err != nil {
		return nil, classifyError(err, "cam:ListAccessKeys")
	}
	return accessKeyResources(r.MqlRuntime, keys, r)
}

// accessKeyResources creates the access key resources of one identity and
// registers them for the batched last-use read. user is nil for the keys of
// the root account, which is not a CAM user.
func accessKeyResources(runtime *plugin.Runtime, keys []*cam.AccessKey, user *mqlTencentcloudCamUser) ([]any, error) {
	root, err := camRoot(runtime)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(keys))
	res := make([]any, 0, len(keys))
	for _, k := range keys {
		ids = append(ids, strVal(k.AccessKeyId))
		args := map[string]*llx.RawData{
			"__id":        llx.StringData("tencentcloud.cam.accessKey/" + strVal(k.AccessKeyId)),
			"accessKeyId": llx.StringDataPtr(k.AccessKeyId),
			"status":      llx.StringDataPtr(k.Status),
			"active":      llx.BoolData(strVal(k.Status) == "Active"),
			"createdAt":   llx.TimeDataPtr(parseTencentTime(k.CreateTime)),
			"description": llx.StringDataPtr(k.Description),
		}
		if user != nil {
			args["user"] = llx.ResourceData(user, "tencentcloud.cam.user")
		}
		mqlKey, err := CreateResource(runtime, "tencentcloud.cam.accessKey", args)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlKey)
	}
	root.registerAccessKeys(ids)
	return res, nil
}

func (r *mqlTencentcloudCamUser) groups() ([]any, error) {
	root, err := camRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	ids, err := root.groupIDsForUser(r.uinValue())
	if err != nil {
		return nil, err
	}
	return groupsByID(r.MqlRuntime, ids)
}

func (r *mqlTencentcloudCamUser) attachedPolicies() ([]any, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	ids, err := fetchCamUserPolicyIDs(client, r.uinValue())
	if err != nil {
		return nil, classifyError(err, "cam:ListAttachedUserPolicies")
	}
	return policiesByID(r.MqlRuntime, ids)
}

func (r *mqlTencentcloudCamUser) permissionBoundary() (*mqlTencentcloudCamPolicy, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	id, err := fetchCamUserBoundaryID(client, r.uinValue())
	if err != nil {
		return nil, classifyError(err, "cam:GetUserPermissionBoundary")
	}
	return boundaryPolicy(r.MqlRuntime, id, &r.PermissionBoundary)
}

// boundaryPolicy resolves a permission boundary policy ID. No boundary (ID 0),
// or an ID that is not in the policy list, reports null.
func boundaryPolicy(runtime *plugin.Runtime, id uint64, field *plugin.TValue[*mqlTencentcloudCamPolicy]) (*mqlTencentcloudCamPolicy, error) {
	if id == 0 {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	p, ok, err := policyByID(runtime, id)
	if err != nil {
		return nil, err
	}
	if !ok {
		log.Debug().Uint64("policyId", id).Msg("tencentcloud> permission boundary not found in the policy list")
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return p, nil
}

func (r *mqlTencentcloudCamAccessKey) user() (*mqlTencentcloudCamUser, error) {
	// Set at creation from the owning user. A key of the root account has
	// none.
	r.User.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlTencentcloudCamAccessKey) lastUsedAt() (*time.Time, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	root, err := camRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	t, err := root.accessKeyLastUsed(client, r.AccessKeyId.Data)
	if err != nil {
		return nil, classifyError(err, "cam:GetSecurityLastUsed")
	}
	return t, nil
}

// accessKeyLastUsed prefers the epoch LastSecretUsedDate and falls back to the
// LastUsedDate string. Neither set means the key was never used.
func accessKeyLastUsed(row *cam.SecretIdLastUsed) *time.Time {
	if row == nil {
		return nil
	}
	if t := epochAuto(row.LastSecretUsedDate); t != nil {
		return t
	}
	return parseTencentTime(row.LastUsedDate)
}

type mqlTencentcloudCamRootAccountInternal struct {
	lock    sync.Mutex
	mfa     *cam.DescribeSafeAuthFlagResponseParams
	mfaDone bool
}

func (r *mqlTencentcloudCamRootAccount) id() (string, error) {
	return "tencentcloud.cam.rootAccount", nil
}

// parseOwnerUin converts the owner UIN the identity call reports as a string.
func parseOwnerUin(s string) (uint64, error) {
	uin, err := strconv.ParseUint(s, 10, 64)
	if err != nil || uin == 0 {
		return 0, fmt.Errorf("cannot read the root account UIN from %q", s)
	}
	return uin, nil
}

func (r *mqlTencentcloudCamRootAccount) ownerUin() (uint64, error) {
	conn := r.MqlRuntime.Connection.(*connection.TencentcloudConnection)
	id, err := conn.Identify()
	if err != nil {
		return 0, classifyError(err, "cam:GetUserAppId")
	}
	return parseOwnerUin(id.OwnerUin)
}

func (r *mqlTencentcloudCamRootAccount) uin() (int64, error) {
	uin, err := r.ownerUin()
	return int64(uin), err
}

// fetchMfa reads the root account's login and sensitive-operation protection
// once.
func (r *mqlTencentcloudCamRootAccount) fetchMfa() (*cam.DescribeSafeAuthFlagResponseParams, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.mfaDone {
		return r.mfa, nil
	}
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	mfa, err := fetchCamRootMfaFlags(client)
	if err != nil {
		return nil, classifyError(err, "cam:DescribeSafeAuthFlag")
	}
	r.mfa, r.mfaDone = mfa, true
	return mfa, nil
}

func (r *mqlTencentcloudCamRootAccount) loginMfaMethods() ([]any, error) {
	m, err := r.fetchMfa()
	if err != nil || m == nil {
		return nil, err
	}
	return mfaMethods(m.LoginFlag), nil
}

func (r *mqlTencentcloudCamRootAccount) loginMfaEnabled() (bool, error) {
	m, err := r.fetchMfa()
	if err != nil || m == nil {
		return false, err
	}
	return len(mfaMethods(m.LoginFlag)) > 0, nil
}

func (r *mqlTencentcloudCamRootAccount) actionMfaMethods() ([]any, error) {
	m, err := r.fetchMfa()
	if err != nil || m == nil {
		return nil, err
	}
	return mfaMethods(m.ActionFlag), nil
}

func (r *mqlTencentcloudCamRootAccount) actionMfaEnabled() (bool, error) {
	m, err := r.fetchMfa()
	if err != nil || m == nil {
		return false, err
	}
	return len(mfaMethods(m.ActionFlag)) > 0, nil
}

func (r *mqlTencentcloudCamRootAccount) accessKeys() ([]any, error) {
	uin, err := r.ownerUin()
	if err != nil {
		return nil, err
	}
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	keys, err := fetchCamAccessKeys(client, uin)
	if err != nil {
		return nil, classifyError(err, "cam:ListAccessKeys")
	}
	return accessKeyResources(r.MqlRuntime, keys, nil)
}

func (r *mqlTencentcloudCamGroup) members() ([]any, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	members, err := fetchCamUsersForGroup(client, uint64(r.GroupId.Data))
	if err != nil {
		return nil, classifyError(err, "cam:ListUsersForGroup")
	}
	uins := make([]uint64, 0, len(members))
	for _, m := range members {
		if m.Uin != nil {
			uins = append(uins, *m.Uin)
		}
	}
	return usersByUin(r.MqlRuntime, uins)
}

func (r *mqlTencentcloudCamGroup) attachedPolicies() ([]any, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	ids, err := fetchCamGroupPolicyIDs(client, uint64(r.GroupId.Data))
	if err != nil {
		return nil, classifyError(err, "cam:ListAttachedGroupPolicies")
	}
	return policiesByID(r.MqlRuntime, ids)
}

func (r *mqlTencentcloudCamRole) attachedPolicies() ([]any, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	ids, err := fetchCamRolePolicyIDs(client, r.RoleId.Data)
	if err != nil {
		return nil, classifyError(err, "cam:ListAttachedRolePolicies")
	}
	return policiesByID(r.MqlRuntime, ids)
}

func (r *mqlTencentcloudCamRole) permissionBoundary() (*mqlTencentcloudCamPolicy, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	id, err := fetchCamRoleBoundaryID(client, r.RoleId.Data)
	if err != nil {
		return nil, classifyError(err, "cam:GetRolePermissionBoundary")
	}
	return boundaryPolicy(r.MqlRuntime, id, &r.PermissionBoundary)
}

func (r *mqlTencentcloudCamPolicy) document() (any, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	doc, err := fetchCamPolicyDocument(client, uint64(r.PolicyId.Data))
	if err != nil {
		return nil, classifyError(err, "cam:GetPolicy")
	}
	return parsePolicyDocument(&doc)
}

type mqlTencentcloudCamPolicyInternal struct {
	entitiesLock sync.Mutex
	entities     *policyEntities
}

// fetchEntities reads the identities the policy is attached to once; users,
// groups, and roles share the answer.
func (r *mqlTencentcloudCamPolicy) fetchEntities() (*policyEntities, error) {
	r.entitiesLock.Lock()
	defer r.entitiesLock.Unlock()
	if r.entities != nil {
		return r.entities, nil
	}
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	e, err := fetchCamPolicyEntities(client, uint64(r.PolicyId.Data))
	if err != nil {
		return nil, classifyError(err, "cam:ListEntitiesForPolicy")
	}
	r.entities = e
	return e, nil
}

func (r *mqlTencentcloudCamPolicy) users() ([]any, error) {
	e, err := r.fetchEntities()
	if err != nil {
		return nil, err
	}
	return usersByUin(r.MqlRuntime, e.userUins)
}

func (r *mqlTencentcloudCamPolicy) groups() ([]any, error) {
	e, err := r.fetchEntities()
	if err != nil {
		return nil, err
	}
	return groupsByID(r.MqlRuntime, e.groupIDs)
}

func (r *mqlTencentcloudCamPolicy) roles() ([]any, error) {
	e, err := r.fetchEntities()
	if err != nil {
		return nil, err
	}
	return rolesByID(r.MqlRuntime, e.roleIDs)
}
