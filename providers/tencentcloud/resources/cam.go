// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	cam "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cam/v20190116"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/types"
)

func camClient(runtime *plugin.Runtime) (*cam.Client, error) {
	conn := runtime.Connection.(*connection.TencentcloudConnection)
	return conn.CAM()
}

// camRoot returns the account's tencentcloud.cam resource, which holds the
// cached user, group, and policy lists every cross-reference resolves
// through.
func camRoot(runtime *plugin.Runtime) (*mqlTencentcloudCam, error) {
	res, err := CreateResource(runtime, "tencentcloud.cam", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlTencentcloudCam), nil
}

type mqlTencentcloudCamInternal struct {
	indexLock sync.Mutex
	userIdx   map[uint64]*mqlTencentcloudCamUser
	groupIdx  map[uint64]*mqlTencentcloudCamGroup
	roleIdx   map[string]*mqlTencentcloudCamRole
	policyIdx map[uint64]*mqlTencentcloudCamPolicy

	// userGroups maps a user's UIN to the IDs of its groups. It is built from
	// the members of every group, one call per group instead of one per user.
	// A separate lock, because building it resolves members through userIdx.
	userGroupsLock sync.Mutex
	userGroups     map[uint64][]uint64

	// lastUsed holds the last use of every access key read so far (nil for a
	// key that was never used). lastUsedPending are the keys listed but not
	// read yet; the first read fetches all of them, ten per call.
	lastUsedLock    sync.Mutex
	lastUsed        map[string]*time.Time
	lastUsedPending []string

	summaryLock sync.Mutex
	summary     *cam.GetAccountSummaryResponseParams

	// oidcProviders holds every OIDC identity provider looked up so far by
	// name, with nil for a name no provider has, so a provider that several
	// roles trust is read once.
	oidcLock      sync.Mutex
	oidcProviders map[string]*mqlTencentcloudCamOidcProvider
}

func (r *mqlTencentcloudCam) id() (string, error) {
	return "tencentcloud.cam", nil
}

func (r *mqlTencentcloudCam) users() ([]any, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	users, err := fetchCamUsers(client)
	if err != nil {
		return nil, classifyError(err, "cam:ListUsers")
	}
	res := make([]any, 0, len(users))
	for _, u := range users {
		mqlUser, err := CreateResource(r.MqlRuntime, "tencentcloud.cam.user", camUserArgs(u))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlUser)
	}
	return res, nil
}

func camUserArgs(u *cam.SubAccountInfo) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                llx.StringData("tencentcloud.cam.user/" + u64Key(u.Uin)),
		"uin":                 llx.IntData(u64Val(u.Uin)),
		"uid":                 llx.IntData(u64Val(u.Uid)),
		"name":                llx.StringDataPtr(u.Name),
		"remark":              llx.StringDataPtr(u.Remark),
		"consoleLoginEnabled": llx.BoolData(u64Val(u.ConsoleLogin) == 1),
		"phoneNumber":         llx.StringDataPtr(u.PhoneNum),
		"countryCode":         llx.StringDataPtr(u.CountryCode),
		"email":               llx.StringDataPtr(u.Email),
		"createdAt":           llx.TimeDataPtr(parseTencentTime(u.CreateTime)),
	}
}

func (r *mqlTencentcloudCam) groups() ([]any, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	groups, err := fetchCamGroups(client)
	if err != nil {
		return nil, classifyError(err, "cam:ListGroups")
	}
	res := make([]any, 0, len(groups))
	for _, g := range groups {
		mqlGroup, err := CreateResource(r.MqlRuntime, "tencentcloud.cam.group", camGroupArgs(g))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlGroup)
	}
	return res, nil
}

func camGroupArgs(g *cam.GroupInfo) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":      llx.StringData("tencentcloud.cam.group/" + u64Key(g.GroupId)),
		"groupId":   llx.IntData(u64Val(g.GroupId)),
		"name":      llx.StringDataPtr(g.GroupName),
		"remark":    llx.StringDataPtr(g.Remark),
		"createdAt": llx.TimeDataPtr(parseTencentTime(g.CreateTime)),
	}
}

func (r *mqlTencentcloudCam) roles() ([]any, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	roles, err := fetchCamRoles(client)
	if err != nil {
		return nil, classifyError(err, "cam:DescribeRoleList")
	}
	res := make([]any, 0, len(roles))
	for _, role := range roles {
		mqlRole, err := CreateResource(r.MqlRuntime, "tencentcloud.cam.role", camRoleArgs(role))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlRole)
	}
	return res, nil
}

func camRoleArgs(role *cam.RoleInfo) map[string]*llx.RawData {
	// One undecodable document fails its own field, not the role list.
	document := llx.NilData
	if doc, err := parsePolicyDocument(role.PolicyDocument); err != nil {
		document = &llx.RawData{Type: types.Dict, Error: err}
	} else if doc != nil {
		document = llx.DictData(doc)
	}
	tags := map[string]any{}
	for _, t := range role.Tags {
		if t != nil && t.Key != nil {
			tags[*t.Key] = strVal(t.Value)
		}
	}
	return map[string]*llx.RawData{
		"__id":                   llx.StringData("tencentcloud.cam.role/" + strVal(role.RoleId)),
		"roleId":                 llx.StringDataPtr(role.RoleId),
		"name":                   llx.StringDataPtr(role.RoleName),
		"arn":                    llx.StringDataPtr(role.RoleArn),
		"document":               document,
		"description":            llx.StringDataPtr(role.Description),
		"consoleLoginEnabled":    llx.BoolData(u64Val(role.ConsoleLogin) == 1),
		"type":                   llx.StringDataPtr(role.RoleType),
		"sessionDurationSeconds": llx.IntData(u64Val(role.SessionDuration)),
		"createdAt":              llx.TimeDataPtr(parseTencentTime(role.AddTime)),
		"updatedAt":              llx.TimeDataPtr(parseTencentTime(role.UpdateTime)),
		"tags":                   llx.MapData(tags, types.String),
	}
}

// parsePolicyDocument decodes a JSON policy document, plain or URL-encoded. A
// missing document decodes to nil, which the field reports as null. A
// malformed one is an error.
func parsePolicyDocument(doc *string) (any, error) {
	if doc == nil {
		return nil, nil
	}
	raw := strings.TrimSpace(*doc)
	if raw == "" {
		return nil, nil
	}
	// Some CAM answers carry the document URL-encoded.
	if strings.HasPrefix(strings.ToLower(raw), "%7b") {
		if decoded, err := url.QueryUnescape(raw); err == nil {
			raw = decoded
		}
	}
	var res any
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("cannot decode the policy document: %w", err))
	}
	return res, nil
}

func (r *mqlTencentcloudCam) policies() ([]any, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	policies, err := fetchCamPolicies(client)
	if err != nil {
		return nil, classifyError(err, "cam:ListPolicies")
	}
	res := make([]any, 0, len(policies))
	for _, p := range policies {
		mqlPolicy, err := CreateResource(r.MqlRuntime, "tencentcloud.cam.policy", camPolicyArgs(p))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlPolicy)
	}
	return res, nil
}

// camPolicyType names the policy Type values: 1 is a custom policy, 2 a
// preset policy maintained by Tencent Cloud.
func camPolicyType(t *uint64) string {
	switch u64Val(t) {
	case 1:
		return "custom"
	case 2:
		return "preset"
	}
	return ""
}

func camPolicyArgs(p *cam.StrategyInfo) map[string]*llx.RawData {
	tags := map[string]any{}
	for _, t := range p.Tags {
		if t != nil && t.Key != nil {
			tags[*t.Key] = strVal(t.Value)
		}
	}
	attachments := u64Val(p.Attachments)
	if p.AttachEntityCount != nil {
		attachments = *p.AttachEntityCount
	}
	return map[string]*llx.RawData{
		"__id":            llx.StringData("tencentcloud.cam.policy/" + u64Key(p.PolicyId)),
		"policyId":        llx.IntData(u64Val(p.PolicyId)),
		"name":            llx.StringDataPtr(p.PolicyName),
		"description":     llx.StringDataPtr(p.Description),
		"type":            llx.StringData(camPolicyType(p.Type)),
		"attachmentCount": llx.IntData(attachments),
		"serviceType":     llx.StringDataPtr(p.ServiceType),
		"serviceLinked":   llx.BoolData(u64Val(p.IsServiceLinkedPolicy) == 1),
		"deactivated":     llx.BoolData(u64Val(p.Deactived) == 1),
		"createdAt":       llx.TimeDataPtr(parseTencentTime(p.AddTime)),
		"updatedAt":       llx.TimeDataPtr(parseTencentTime(p.UpdateTime)),
		"tags":            llx.MapData(tags, types.String),
	}
}

func (r *mqlTencentcloudCam) passwordPolicy() (*mqlTencentcloudCamConsolePasswordPolicy, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	rules, err := fetchCamPasswordRules(client)
	if err != nil {
		return nil, classifyError(err, "cam:GetPasswordRules")
	}
	if rules == nil || rules.Rules == nil {
		r.PasswordPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	pr := rules.Rules
	res, err := CreateResource(r.MqlRuntime, "tencentcloud.cam.consolePasswordPolicy", map[string]*llx.RawData{
		"__id":                       llx.StringData("tencentcloud.cam.consolePasswordPolicy"),
		"minimumLength":              llx.IntDataPtr(pr.MinimumLength),
		"mustContain":                llx.ArrayData(passwordCharClasses(pr.MustContain), types.String),
		"maxPasswordAgeDays":         llx.IntDataPtr(pr.ForcePasswordChange),
		"reusePasswordLimit":         llx.IntDataPtr(pr.ReusePasswordLimit),
		"retryPasswordLimit":         llx.IntDataPtr(pr.RetryPasswordLimit),
		"expiredPasswordBlocksLogin": expiredPasswordBlocksLogin(pr.PasswordExpirationInvalidation),
		"updatedAt":                  llx.TimeDataPtr(parseTencentTime(rules.UpdateTime)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlTencentcloudCamConsolePasswordPolicy), nil
}

// passwordCharClasses decodes MustContain, which lists the required character
// classes as codes: A uppercase, a lowercase, 1 number, ! symbol. Separators
// and unknown characters are ignored.
func passwordCharClasses(s *string) []any {
	res := []any{}
	if s == nil {
		return res
	}
	seen := map[string]bool{}
	for _, c := range *s {
		var class string
		switch c {
		case 'A':
			class = "uppercase"
		case 'a':
			class = "lowercase"
		case '1':
			class = "number"
		case '!':
			class = "symbol"
		default:
			continue
		}
		if !seen[class] {
			seen[class] = true
			res = append(res, class)
		}
	}
	return res
}

// expiredPasswordBlocksLogin decodes PasswordExpirationInvalidation: 1 means an
// expired password blocks sign-in, 2 means the user signs in and must change
// it. Anything else is unknown and reported as null.
func expiredPasswordBlocksLogin(v *int64) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	switch *v {
	case 1:
		return llx.BoolData(true)
	case 2:
		return llx.BoolData(false)
	}
	return llx.NilData
}

func (r *mqlTencentcloudCam) samlProviders() ([]any, error) {
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	providers, err := fetchCamSamlProviders(client)
	if err != nil {
		return nil, classifyError(err, "cam:ListSAMLProviders")
	}
	res := make([]any, 0, len(providers))
	for _, p := range providers {
		mqlProvider, err := CreateResource(r.MqlRuntime, "tencentcloud.cam.samlProvider", map[string]*llx.RawData{
			"__id":        llx.StringData("tencentcloud.cam.samlProvider/" + strVal(p.Name)),
			"name":        llx.StringDataPtr(p.Name),
			"description": llx.StringDataPtr(p.Description),
			"createdAt":   llx.TimeDataPtr(parseTencentTime(p.CreateTime)),
			"updatedAt":   llx.TimeDataPtr(parseTencentTime(p.ModifyTime)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlProvider)
	}
	return res, nil
}

// fetchSummary reads the account summary once; every count shares the answer.
func (r *mqlTencentcloudCam) fetchSummary() (*cam.GetAccountSummaryResponseParams, error) {
	r.summaryLock.Lock()
	defer r.summaryLock.Unlock()
	if r.summary != nil {
		return r.summary, nil
	}
	client, err := camClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	summary, err := fetchCamAccountSummary(client)
	if err != nil {
		return nil, classifyError(err, "cam:GetAccountSummary")
	}
	if summary == nil {
		summary = &cam.GetAccountSummaryResponseParams{}
	}
	r.summary = summary
	return summary, nil
}

// summaryCount reports one count of the account summary. A count the answer
// does not carry is null, not zero.
func (r *mqlTencentcloudCam) summaryCount(field *plugin.TValue[int64], pick func(*cam.GetAccountSummaryResponseParams) *uint64) (int64, error) {
	summary, err := r.fetchSummary()
	if err != nil {
		return 0, err
	}
	v := pick(summary)
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*v), nil
}

func (r *mqlTencentcloudCam) userCount() (int64, error) {
	return r.summaryCount(&r.UserCount, func(s *cam.GetAccountSummaryResponseParams) *uint64 { return s.User })
}

func (r *mqlTencentcloudCam) groupCount() (int64, error) {
	return r.summaryCount(&r.GroupCount, func(s *cam.GetAccountSummaryResponseParams) *uint64 { return s.Group })
}

func (r *mqlTencentcloudCam) roleCount() (int64, error) {
	return r.summaryCount(&r.RoleCount, func(s *cam.GetAccountSummaryResponseParams) *uint64 { return s.Roles })
}

func (r *mqlTencentcloudCam) policyCount() (int64, error) {
	return r.summaryCount(&r.PolicyCount, func(s *cam.GetAccountSummaryResponseParams) *uint64 { return s.Policies })
}

func (r *mqlTencentcloudCam) identityProviderCount() (int64, error) {
	return r.summaryCount(&r.IdentityProviderCount, func(s *cam.GetAccountSummaryResponseParams) *uint64 { return s.IdentityProviders })
}

// policyIndex indexes the cached policy list by policy ID. Each index is
// built once and only after its list was read; a refused list returns its
// error to every lookup through that index without affecting the others.
func (r *mqlTencentcloudCam) policyIndex() (map[uint64]*mqlTencentcloudCamPolicy, error) {
	r.indexLock.Lock()
	defer r.indexLock.Unlock()
	if r.policyIdx != nil {
		return r.policyIdx, nil
	}
	policies := r.GetPolicies()
	if policies.Error != nil {
		return nil, policies.Error
	}
	idx := map[uint64]*mqlTencentcloudCamPolicy{}
	for _, p := range policies.Data {
		mp := p.(*mqlTencentcloudCamPolicy)
		idx[uint64(mp.PolicyId.Data)] = mp
	}
	r.policyIdx = idx
	return idx, nil
}

// userIndex indexes the cached user list by UIN.
func (r *mqlTencentcloudCam) userIndex() (map[uint64]*mqlTencentcloudCamUser, error) {
	r.indexLock.Lock()
	defer r.indexLock.Unlock()
	if r.userIdx != nil {
		return r.userIdx, nil
	}
	users := r.GetUsers()
	if users.Error != nil {
		return nil, users.Error
	}
	idx := map[uint64]*mqlTencentcloudCamUser{}
	for _, u := range users.Data {
		mu := u.(*mqlTencentcloudCamUser)
		idx[uint64(mu.Uin.Data)] = mu
	}
	r.userIdx = idx
	return idx, nil
}

// roleIndex indexes the cached role list by role ID.
func (r *mqlTencentcloudCam) roleIndex() (map[string]*mqlTencentcloudCamRole, error) {
	r.indexLock.Lock()
	defer r.indexLock.Unlock()
	if r.roleIdx != nil {
		return r.roleIdx, nil
	}
	roles := r.GetRoles()
	if roles.Error != nil {
		return nil, roles.Error
	}
	idx := map[string]*mqlTencentcloudCamRole{}
	for _, role := range roles.Data {
		mr := role.(*mqlTencentcloudCamRole)
		idx[mr.RoleId.Data] = mr
	}
	r.roleIdx = idx
	return idx, nil
}

// groupIDsForUser returns the IDs of the groups a user is a member of. The
// first call reads the members of every group; a failure is returned and not
// kept, so a later call tries again.
func (r *mqlTencentcloudCam) groupIDsForUser(uin uint64) ([]uint64, error) {
	r.userGroupsLock.Lock()
	defer r.userGroupsLock.Unlock()
	if r.userGroups == nil {
		groups := r.GetGroups()
		if groups.Error != nil {
			return nil, groups.Error
		}
		members := make(map[uint64][]uint64, len(groups.Data))
		for _, g := range groups.Data {
			mg := g.(*mqlTencentcloudCamGroup)
			m := mg.GetMembers()
			if m.Error != nil {
				return nil, m.Error
			}
			uins := make([]uint64, 0, len(m.Data))
			for _, u := range m.Data {
				uins = append(uins, uint64(u.(*mqlTencentcloudCamUser).Uin.Data))
			}
			members[uint64(mg.GroupId.Data)] = uins
		}
		r.userGroups = invertMembership(members)
	}
	return r.userGroups[uin], nil
}

// invertMembership turns group ID -> member UINs into UIN -> group IDs. The
// group IDs of each user are sorted, so the result does not depend on map
// order.
func invertMembership(members map[uint64][]uint64) map[uint64][]uint64 {
	res := map[uint64][]uint64{}
	for gid, uins := range members {
		for _, uin := range uins {
			res[uin] = append(res[uin], gid)
		}
	}
	for _, gids := range res {
		slices.Sort(gids)
	}
	return res
}

// registerAccessKeys records listed access keys whose last use is not read
// yet, so the first read fetches them together.
func (r *mqlTencentcloudCam) registerAccessKeys(ids []string) {
	r.lastUsedLock.Lock()
	defer r.lastUsedLock.Unlock()
	for _, id := range ids {
		if _, done := r.lastUsed[id]; !done {
			r.lastUsedPending = append(r.lastUsedPending, id)
		}
	}
}

// accessKeyLastUsed returns the last use of an access key. The first call
// reads every pending key in batches of ten.
func (r *mqlTencentcloudCam) accessKeyLastUsed(client *cam.Client, id string) (*time.Time, error) {
	r.lastUsedLock.Lock()
	defer r.lastUsedLock.Unlock()
	if t, ok := r.lastUsed[id]; ok {
		return t, nil
	}
	ids := pendingKeys(r.lastUsedPending, r.lastUsed, id)
	rows, err := fetchCamAccessKeysLastUsed(client, ids)
	if err != nil {
		return nil, err
	}
	if r.lastUsed == nil {
		r.lastUsed = make(map[string]*time.Time, len(ids))
	}
	for _, k := range ids {
		r.lastUsed[k] = accessKeyLastUsed(rows[k])
	}
	r.lastUsedPending = nil
	return r.lastUsed[id], nil
}

// pendingKeys returns the distinct keys still to read: the pending ones not
// read yet, and want.
func pendingKeys(pending []string, done map[string]*time.Time, want string) []string {
	seen := map[string]bool{}
	res := []string{}
	for _, k := range append(pending, want) {
		if _, ok := done[k]; ok || seen[k] {
			continue
		}
		seen[k] = true
		res = append(res, k)
	}
	return res
}

// groupIndex indexes the cached group list by group ID.
func (r *mqlTencentcloudCam) groupIndex() (map[uint64]*mqlTencentcloudCamGroup, error) {
	r.indexLock.Lock()
	defer r.indexLock.Unlock()
	if r.groupIdx != nil {
		return r.groupIdx, nil
	}
	groups := r.GetGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	idx := map[uint64]*mqlTencentcloudCamGroup{}
	for _, g := range groups.Data {
		mg := g.(*mqlTencentcloudCamGroup)
		idx[uint64(mg.GroupId.Data)] = mg
	}
	r.groupIdx = idx
	return idx, nil
}

// policiesByID resolves policy IDs through the cached policy list. An ID that
// is not in the list (a policy deleted mid-scan) is skipped and logged.
func policiesByID(runtime *plugin.Runtime, ids []uint64) ([]any, error) {
	root, err := camRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := root.policyIndex()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(ids))
	for _, id := range ids {
		if p, ok := idx[id]; ok {
			res = append(res, p)
			continue
		}
		log.Debug().Uint64("policyId", id).Msg("tencentcloud> attached policy not found in the policy list")
	}
	return res, nil
}

// policyByID resolves one policy ID through the cached policy list. ok is
// false when the ID is not in it.
func policyByID(runtime *plugin.Runtime, id uint64) (*mqlTencentcloudCamPolicy, bool, error) {
	root, err := camRoot(runtime)
	if err != nil {
		return nil, false, err
	}
	idx, err := root.policyIndex()
	if err != nil {
		return nil, false, err
	}
	p, ok := idx[id]
	return p, ok, nil
}

// usersByUin resolves UINs through the cached user list.
func usersByUin(runtime *plugin.Runtime, uins []uint64) ([]any, error) {
	root, err := camRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := root.userIndex()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(uins))
	for _, uin := range uins {
		if u, ok := idx[uin]; ok {
			res = append(res, u)
		}
	}
	return res, nil
}

// groupsByID resolves group IDs through the cached group list.
func groupsByID(runtime *plugin.Runtime, ids []uint64) ([]any, error) {
	root, err := camRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := root.groupIndex()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(ids))
	for _, id := range ids {
		if g, ok := idx[id]; ok {
			res = append(res, g)
		}
	}
	return res, nil
}

// rolesByID resolves role IDs through the cached role list.
func rolesByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	root, err := camRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := root.roleIndex()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(ids))
	for _, id := range ids {
		if role, ok := idx[id]; ok {
			res = append(res, role)
		}
	}
	return res, nil
}

// camList adapts one of the cached CAM lists to selectFromList.
func camList(runtime *plugin.Runtime, get func(*mqlTencentcloudCam) *plugin.TValue[[]any]) func() ([]any, error) {
	return func() ([]any, error) {
		root, err := camRoot(runtime)
		if err != nil {
			return nil, err
		}
		return listOf(get(root))
	}
}

// initTencentcloudCamUser resolves a user by name or uin through the cached
// user list, so `tencentcloud.cam.user(name: "alice")` works.
func initTencentcloudCamUser(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.cam.user", args,
		camList(runtime, (*mqlTencentcloudCam).GetUsers),
		selector[*mqlTencentcloudCamUser]{"name", func(u *mqlTencentcloudCamUser) any { return u.Name.Data }},
		selector[*mqlTencentcloudCamUser]{"uin", func(u *mqlTencentcloudCamUser) any { return u.Uin.Data }},
	)
}

// initTencentcloudCamGroup resolves a group by name or groupId through the
// cached group list.
func initTencentcloudCamGroup(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.cam.group", args,
		camList(runtime, (*mqlTencentcloudCam).GetGroups),
		selector[*mqlTencentcloudCamGroup]{"name", func(g *mqlTencentcloudCamGroup) any { return g.Name.Data }},
		selector[*mqlTencentcloudCamGroup]{"groupId", func(g *mqlTencentcloudCamGroup) any { return g.GroupId.Data }},
	)
}

// initTencentcloudCamRole resolves a role by name, roleId, or arn through the
// cached role list.
func initTencentcloudCamRole(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.cam.role", args,
		camList(runtime, (*mqlTencentcloudCam).GetRoles),
		selector[*mqlTencentcloudCamRole]{"name", func(r *mqlTencentcloudCamRole) any { return r.Name.Data }},
		selector[*mqlTencentcloudCamRole]{"roleId", func(r *mqlTencentcloudCamRole) any { return r.RoleId.Data }},
		selector[*mqlTencentcloudCamRole]{"arn", func(r *mqlTencentcloudCamRole) any { return r.Arn.Data }},
	)
}

// initTencentcloudCamPolicy resolves a policy by policyId or name through the
// cached policy list.
func initTencentcloudCamPolicy(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.cam.policy", args,
		camList(runtime, (*mqlTencentcloudCam).GetPolicies),
		selector[*mqlTencentcloudCamPolicy]{"policyId", func(p *mqlTencentcloudCamPolicy) any { return p.PolicyId.Data }},
		selector[*mqlTencentcloudCamPolicy]{"name", func(p *mqlTencentcloudCamPolicy) any { return p.Name.Data }},
	)
}

// initTencentcloudCamSamlProvider resolves a SAML provider by name through
// the cached provider list.
func initTencentcloudCamSamlProvider(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return selectFromList("tencentcloud.cam.samlProvider", args,
		camList(runtime, (*mqlTencentcloudCam).GetSamlProviders),
		selector[*mqlTencentcloudCamSamlProvider]{"name", func(p *mqlTencentcloudCamSamlProvider) any { return p.Name.Data }},
	)
}
