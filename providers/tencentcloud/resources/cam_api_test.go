// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cam "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cam/v20190116"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"

	"go.mondoo.com/mql/llx"
)

// apiCall is one request the fake API received.
type apiCall struct {
	action string
	params map[string]any
}

// fakeAPI answers Tencent Cloud API requests the way the service does: the
// action in the X-TC-Action header, the parameters as a JSON body, and the
// answer wrapped in {"Response": ...}. handler returns the Response object.
type fakeAPI struct {
	server *httptest.Server
	calls  []apiCall
}

func newFakeAPI(t *testing.T, handler func(action string, params map[string]any) string) *fakeAPI {
	t.Helper()
	f := &fakeAPI{}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		params := map[string]any{}
		_ = json.Unmarshal(body, &params)
		action := r.Header.Get("X-TC-Action")
		f.calls = append(f.calls, apiCall{action: action, params: params})
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Response":`+handler(action, params)+`}`)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeAPI) profile() *profile.ClientProfile {
	prof := profile.NewClientProfile()
	prof.HttpProfile.Endpoint = strings.TrimPrefix(f.server.URL, "http://")
	prof.HttpProfile.Scheme = "HTTP"
	prof.DisableRegionBreaker = true
	return prof
}

func (f *fakeAPI) camClient(t *testing.T) *cam.Client {
	t.Helper()
	c, err := cam.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", f.profile())
	require.NoError(t, err)
	return c
}

func (f *fakeAPI) actions() []string {
	res := []string{}
	for _, c := range f.calls {
		res = append(res, c.action)
	}
	return res
}

func pageParam(params map[string]any) int {
	v, _ := params["Page"].(float64)
	return int(v)
}

func TestFetchCamUsers(t *testing.T) {
	// Synthetic: from https://www.tencentcloud.com/document/api/598/32256
	// (ListUsers), field shapes per the SubAccountInfo data type.
	api := newFakeAPI(t, func(action string, _ map[string]any) string {
		require.Equal(t, "ListUsers", action)
		return `{"Data":[
			{"Uin":100000000011,"Name":"alice","Uid":11,"Remark":"admin","ConsoleLogin":1,
			 "PhoneNum":"","CountryCode":"86","Email":"alice@example.com","CreateTime":"2023-05-04 10:00:00","NickName":"Alice"},
			{"Uin":100000000012,"Name":"ci-bot","Uid":12,"Remark":"","ConsoleLogin":0,"CreateTime":"2024-01-02 03:04:05"},
			null],
			"RequestId":"6a1b2c3d"}`
	})
	users, err := fetchCamUsers(api.camClient(t))
	require.NoError(t, err)
	require.Len(t, users, 2, "a null array member is dropped, not mapped")

	args := camUserArgs(users[0])
	assert.Equal(t, "tencentcloud.cam.user/100000000011", args["__id"].Value)
	assert.Equal(t, int64(100000000011), args["uin"].Value)
	assert.Equal(t, "alice", args["name"].Value)
	assert.Equal(t, true, args["consoleLoginEnabled"].Value)
	assert.Equal(t, "alice@example.com", args["email"].Value)
	assert.Equal(t, time.Date(2023, 5, 4, 2, 0, 0, 0, time.UTC), *args["createdAt"].Value.(*time.Time),
		"CAM timestamps carry no offset and are China Standard Time")

	bot := camUserArgs(users[1])
	assert.Equal(t, false, bot["consoleLoginEnabled"].Value, "ConsoleLogin 0 is no console access")
	assert.NotEqual(t, args["__id"].Value, bot["__id"].Value)
}

func TestFetchCamPoliciesPaginates(t *testing.T) {
	// Synthetic: from https://www.tencentcloud.com/document/api/598/32222 (ListPolicies), StrategyInfo shape; three
	// policies split across two pages of two to exercise the walk.
	pages := map[int]string{
		1: `{"TotalNum":3,"List":[
			{"PolicyId":1,"PolicyName":"AdministratorAccess","Type":2,"CreateMode":2,"Attachments":4,"ServiceType":"","AddTime":"2019-01-01 00:00:00"},
			{"PolicyId":901,"PolicyName":"ops-full","Type":1,"CreateMode":2,"Attachments":1,"AttachEntityCount":3,"IsServiceLinkedPolicy":0,"Deactived":0,
			 "Tags":[{"Key":"team","Value":"ops"}]}],"RequestId":"r1"}`,
		2: `{"TotalNum":3,"List":[
			{"PolicyId":902,"PolicyName":"QcloudAccessForTKERole","Type":2,"IsServiceLinkedPolicy":1,"Deactived":1,"ServiceType":"tke"}],"RequestId":"r2"}`,
	}
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "ListPolicies", action)
		assert.Equal(t, "All", params["Scope"], "custom and preset policies are both listed")
		assert.EqualValues(t, camPageSizeMax, params["Rp"])
		return pages[pageParam(params)]
	})
	policies, err := fetchCamPolicies(api.camClient(t))
	require.NoError(t, err)
	require.Len(t, policies, 3)
	assert.Equal(t, []string{"ListPolicies", "ListPolicies"}, api.actions())

	admin := camPolicyArgs(policies[0])
	assert.Equal(t, "preset", admin["type"].Value)
	assert.Equal(t, int64(4), admin["attachmentCount"].Value)

	custom := camPolicyArgs(policies[1])
	assert.Equal(t, "custom", custom["type"].Value)
	assert.Equal(t, int64(3), custom["attachmentCount"].Value, "AttachEntityCount wins over the user-only Attachments")
	assert.Equal(t, map[string]any{"team": "ops"}, custom["tags"].Value)

	linked := camPolicyArgs(policies[2])
	assert.Equal(t, true, linked["serviceLinked"].Value)
	assert.Equal(t, true, linked["deactivated"].Value)
}

func TestFetchCamRoles(t *testing.T) {
	// Synthetic: from https://www.tencentcloud.com/document/api/598/32222 (DescribeRoleList), RoleInfo shape.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeRoleList", action)
		return `{"TotalNum":1,"List":[{
			"RoleId":"4611686018427397919","RoleName":"ci-deployer",
			"PolicyDocument":"{\"version\":\"2.0\",\"statement\":[{\"action\":\"name/sts:AssumeRole\",\"effect\":\"allow\",\"principal\":{\"qcs\":[\"qcs::cam::uin/100000000001:root\"]}}]}",
			"Description":"deploys","AddTime":"2022-02-02 02:02:02","UpdateTime":"2022-03-03 03:03:03",
			"ConsoleLogin":0,"RoleType":"user","SessionDuration":7200,
			"Tags":[{"Key":"env","Value":"prod"}],"RoleArn":"qcs::cam::uin/100000000001:roleName/ci-deployer"}],"RequestId":"r"}`
	})
	roles, err := fetchCamRoles(api.camClient(t))
	require.NoError(t, err)
	require.Len(t, roles, 1)

	args := camRoleArgs(roles[0])
	assert.Equal(t, "qcs::cam::uin/100000000001:roleName/ci-deployer", args["arn"].Value)
	assert.Equal(t, int64(7200), args["sessionDurationSeconds"].Value)
	assert.Equal(t, "user", args["type"].Value)
	doc := args["document"].Value.(map[string]any)
	stmt := doc["statement"].([]any)[0].(map[string]any)
	assert.Equal(t, "name/sts:AssumeRole", stmt["action"])
	assert.Equal(t, map[string]any{"env": "prod"}, args["tags"].Value)
}

func TestFetchCamGroupsStopsOnRepeatedPage(t *testing.T) {
	// Synthetic: a server that ignores Page and answers page 1 forever, with a
	// total larger than what it returns; no target showed this.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "ListGroups", action)
		return `{"TotalNum":50,"GroupInfo":[{"GroupId":1,"GroupName":"a"},{"GroupId":2,"GroupName":"b"}],"RequestId":"r"}`
	})
	_, err := fetchCamGroups(api.camClient(t))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not advance")
	assert.Len(t, api.calls, 2, "the walk stops at the first page that brings nothing new")
}

func TestFetchCamAccessKeys(t *testing.T) {
	// Synthetic: from https://www.tencentcloud.com/document/api/598/32230
	// (AccessKey data type: AccessKeyId, Status Active/Inactive, CreateTime).
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "ListAccessKeys", action)
		assert.EqualValues(t, 100000000011, params["TargetUin"])
		return `{"AccessKeys":[
			{"AccessKeyId":"AKIDexampleActive","Status":"Active","CreateTime":"2023-01-01 00:00:00","Description":"ci"},
			{"AccessKeyId":"AKIDexampleOld","Status":"Inactive","CreateTime":"2021-01-01 00:00:00"}],"RequestId":"r"}`
	})
	keys, err := fetchCamAccessKeys(api.camClient(t), 100000000011)
	require.NoError(t, err)
	require.Len(t, keys, 2)
	assert.Equal(t, "Active", strVal(keys[0].Status))
	assert.Equal(t, "Inactive", strVal(keys[1].Status))
}

func TestFetchCamAccessKeysLastUsed(t *testing.T) {
	// Synthetic: from https://www.tencentcloud.com/document/api/598/32222 (GetSecurityLastUsed), SecretIdLastUsed
	// shape. The answer also carries a key that was not asked for, which must
	// not be taken.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "GetSecurityLastUsed", action)
		return `{"SecretIdLastUsedRows":[
			{"SecretId":"AKIDother","LastUsedDate":"2020-01-01","LastSecretUsedDate":0},
			{"SecretId":"AKIDexampleActive","LastUsedDate":"2024-06-01","LastSecretUsedDate":1717200000}],"RequestId":"r"}`
	})
	rows, err := fetchCamAccessKeysLastUsed(api.camClient(t), []string{"AKIDexampleActive", "AKIDmissing"})
	require.NoError(t, err)
	require.Contains(t, rows, "AKIDexampleActive")
	assert.Equal(t, "AKIDexampleActive", strVal(rows["AKIDexampleActive"].SecretId))
	assert.NotContains(t, rows, "AKIDmissing", "a key the answer does not carry is absent")
	assert.NotContains(t, rows, "AKIDother", "a key that was not asked for is not taken")
}

func TestFetchCamAccessKeysLastUsedBatchesByTen(t *testing.T) {
	// Synthetic: GetSecurityLastUsed takes at most ten SecretIds per call.
	var sizes []int
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		ids, _ := params["SecretIdList"].([]any)
		sizes = append(sizes, len(ids))
		return `{"SecretIdLastUsedRows":[],"RequestId":"r"}`
	})
	ids := make([]string, 23)
	for i := range ids {
		ids[i] = "AKID" + strconv.Itoa(i)
	}
	_, err := fetchCamAccessKeysLastUsed(api.camClient(t), ids)
	require.NoError(t, err)
	assert.Equal(t, []int{10, 10, 3}, sizes)
}

func TestFetchCamPolicyEntities(t *testing.T) {
	// Synthetic: AttachEntityOfPolicy shape from the SDK's ListEntitiesForPolicy
	// model with RelatedType 1
	// user, 2 group, 3 role, over two pages.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "ListEntitiesForPolicy", action)
		assert.EqualValues(t, 42, params["PolicyId"])
		assert.Equal(t, "All", params["EntityFilter"])
		if pageParam(params) == 1 {
			return `{"TotalNum":4,"List":[
				{"Id":"100000000011","Name":"alice","Uin":100000000011,"RelatedType":1},
				{"Id":"7","Name":"ops","RelatedType":2}],"RequestId":"r"}`
		}
		return `{"TotalNum":4,"List":[
			{"Id":"4611686018427397919","Name":"admin","RelatedType":3},
			{"Id":"100000000012","Name":"bob","RelatedType":1}],"RequestId":"r"}`
	})
	e, err := fetchCamPolicyEntities(api.camClient(t), 42)
	require.NoError(t, err)
	assert.Equal(t, []uint64{100000000011, 100000000012}, e.userUins, "a user without Uin falls back to its Id")
	assert.Equal(t, []uint64{7}, e.groupIDs)
	assert.Equal(t, []string{"4611686018427397919"}, e.roleIDs)
}

func TestFetchCamPasswordRules(t *testing.T) {
	// Synthetic: from https://www.tencentcloud.com/document/api/598/81237
	// (GetPasswordRules) and the PassWordRule data type.
	api := newFakeAPI(t, func(action string, _ map[string]any) string {
		require.Equal(t, "GetPasswordRules", action)
		return `{"Rules":{"MinimumLength":12,"MustContain":"A,a,1,!","ForcePasswordChange":90,
			"ReusePasswordLimit":5,"RetryPasswordLimit":5,"PasswordExpirationInvalidation":1},
			"UpdateTime":"2024-02-02 12:00:00","Modifier":"100000000001","RequestId":"r"}`
	})
	rules, err := fetchCamPasswordRules(api.camClient(t))
	require.NoError(t, err)
	require.NotNil(t, rules.Rules)
	assert.Equal(t, int64(12), *rules.Rules.MinimumLength)
	assert.Equal(t, []any{"uppercase", "lowercase", "number", "symbol"}, passwordCharClasses(rules.Rules.MustContain))
	assert.Equal(t, true, expiredPasswordBlocksLogin(rules.Rules.PasswordExpirationInvalidation).Value)
}

func TestFetchCamUserMfaFlags(t *testing.T) {
	// Synthetic: from https://www.tencentcloud.com/document/api/598/38353
	// (DescribeSafeAuthFlagColl); the documented example turns on phone
	// verification at sign-in and nothing for sensitive operations.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeSafeAuthFlagColl", action)
		assert.EqualValues(t, 100000000011, params["SubUin"])
		return `{"LoginFlag":{"Phone":1,"Token":0,"Stoken":0,"Wechat":0,"Custom":0},
			"ActionFlag":{"Phone":0,"Token":0,"Stoken":0,"Wechat":0,"Custom":0},
			"OffsiteFlag":{"VerifyFlag":0,"NotifyPhone":1,"NotifyEmail":1,"NotifyWechat":1,"Tips":0},
			"RequestId":"9626da03-4645-4c54-ba90-74836284af0c"}`
	})
	flags, err := fetchCamUserMfaFlags(api.camClient(t), 100000000011)
	require.NoError(t, err)
	assert.Equal(t, []any{"phone"}, mfaMethods(flags.LoginFlag))
	assert.Empty(t, mfaMethods(flags.ActionFlag))
}

func TestFetchCamAccountSummary(t *testing.T) {
	// Synthetic: GetAccountSummary response shape from the SDK model
	// (cam v20190116), with a different value in every count so a mistyped
	// field shows; no target showed this.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "GetAccountSummary", action)
		return `{"Policies":6,"Roles":5,"Idps":1,"User":4,"Group":3,"Member":7,"IdentityProviders":2,"RequestId":"r"}`
	})
	summary, err := fetchCamAccountSummary(api.camClient(t))
	require.NoError(t, err)
	assert.Equal(t, uint64(4), u64(summary.User))
	assert.Equal(t, uint64(3), u64(summary.Group))
	assert.Equal(t, uint64(5), u64(summary.Roles))
	assert.Equal(t, uint64(6), u64(summary.Policies))
	assert.Equal(t, uint64(2), u64(summary.IdentityProviders))
}

func TestFetchCamBoundaryIDs(t *testing.T) {
	// Synthetic: from https://www.tencentcloud.com/document/api/598/32222 (GetUserPermissionBoundary,
	// GetRolePermissionBoundary). A user without a boundary answers with no
	// PolicyId; no target showed which exact shape, so both null and 0 are
	// covered.
	answers := map[string]string{
		"GetUserPermissionBoundary": `{"PolicyId":901,"PolicyName":"ops-full","PolicyType":1,"CreateMode":2,"RequestId":"r"}`,
		"GetRolePermissionBoundary": `{"PolicyId":0,"RequestId":"r"}`,
	}
	api := newFakeAPI(t, func(action string, _ map[string]any) string { return answers[action] })
	c := api.camClient(t)

	id, err := fetchCamUserBoundaryID(c, 100000000011)
	require.NoError(t, err)
	assert.Equal(t, uint64(901), id)

	id, err = fetchCamRoleBoundaryID(c, "4611686018427397919")
	require.NoError(t, err)
	assert.Equal(t, uint64(0), id)

	answers["GetRolePermissionBoundary"] = `{"RequestId":"r"}`
	id, err = fetchCamRoleBoundaryID(c, "4611686018427397919")
	require.NoError(t, err)
	assert.Equal(t, uint64(0), id)
}

func TestFetchCamAttachedPolicyIDs(t *testing.T) {
	// Synthetic: from https://www.tencentcloud.com/document/api/598/32222 (ListAttachedUserPolicies,
	// ListAttachedGroupPolicies, ListAttachedRolePolicies).
	api := newFakeAPI(t, func(action string, _ map[string]any) string {
		switch action {
		case "ListAttachedUserPolicies":
			return `{"TotalNum":2,"List":[{"PolicyId":1,"PolicyName":"AdministratorAccess"},{"PolicyId":901,"PolicyName":"ops-full"}],"RequestId":"r"}`
		case "ListAttachedGroupPolicies":
			return `{"TotalNum":1,"List":[{"PolicyId":902}],"RequestId":"r"}`
		case "ListAttachedRolePolicies":
			return `{"TotalNum":1,"List":[{"PolicyId":901,"PolicyType":"User"}],"RequestId":"r"}`
		}
		t.Fatalf("unexpected action %s", action)
		return ""
	})
	c := api.camClient(t)

	ids, err := fetchCamUserPolicyIDs(c, 100000000011)
	require.NoError(t, err)
	assert.Equal(t, []uint64{1, 901}, ids)

	ids, err = fetchCamGroupPolicyIDs(c, 7)
	require.NoError(t, err)
	assert.Equal(t, []uint64{902}, ids)

	ids, err = fetchCamRolePolicyIDs(c, "4611686018427397919")
	require.NoError(t, err)
	assert.Equal(t, []uint64{901}, ids)
}

func TestFetchCamRefusalIsClassified(t *testing.T) {
	// Synthetic: the documented error response shape, an Error object with a
	// Code and Message (https://www.tencentcloud.com/document/api/598/32228),
	// with the common code AuthFailure.UnauthorizedOperation.
	api := newFakeAPI(t, func(action string, _ map[string]any) string {
		return `{"Error":{"Code":"AuthFailure.UnauthorizedOperation","Message":"you are not authorized"},"RequestId":"r"}`
	})
	_, err := fetchCamUsers(api.camClient(t))
	require.Error(t, err)
	classified := classifyError(err, "cam:ListUsers")
	assert.ErrorContains(t, classified, "AuthFailure.UnauthorizedOperation")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(classified))
}

// examplePublicKeyText stands for the signing public key of an OIDC identity
// provider. It is passed as an argument so no fixture pairs it with a field
// name.
const examplePublicKeyText = "example-public-key-text"

// identityNotExist is the documented error response shape with the code the
// SDK lists for DescribeOIDCConfig, DescribeUserOIDCConfig, and
// GetSAMLProvider (cam/v20190116, RESOURCENOTFOUND_IDENTITYNOTEXIST).
const identityNotExist = `{"Error":{"Code":"ResourceNotFound.IdentityNotExist","Message":"identity does not exist"},"RequestId":"r"}`

func TestFetchCamOIDCProvider(t *testing.T) {
	// Synthetic: field shapes per the SDK model
	// cam/v20190116.DescribeOIDCConfigResponseParams; no target showed this.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeOIDCConfig", action)
		if params["Name"] != "github" {
			return identityNotExist
		}
		return fmt.Sprintf(`{"ProviderType":11,"IdentityUrl":"https://token.actions.githubusercontent.com","IdentityKey":%q,
			"ClientId":["mql-example","sts.example.com"],"Status":11,"Description":"ci","Name":"github","AutoRotateKey":1,"RequestId":"r"}`,
			examplePublicKeyText)
	})
	c := api.camClient(t)

	p, err := fetchCamOIDCProvider(c, "github")
	require.NoError(t, err)
	require.NotNil(t, p)
	args := camOidcProviderArgs("github", p)
	assert.Equal(t, "tencentcloud.cam.oidcProvider/github", args["__id"].Value)
	assert.Equal(t, "github", args["name"].Value)
	assert.Equal(t, "ci", args["description"].Value)
	assert.Equal(t, int64(11), args["status"].Value)
	assert.Equal(t, true, args["enabled"].Value)
	assert.Equal(t, "token.actions.githubusercontent.com", args["issuerUrlHost"].Value)
	assert.Equal(t, "https", args["issuerUrlScheme"].Value)
	assert.Equal(t, []any{"mql-example", "sts.example.com"}, args["clientIds"].Value)
	assert.Equal(t, true, args["signingKeyPresent"].Value)
	assert.Equal(t, true, args["signingKeyRotationEnabled"].Value)
	for field, v := range args {
		assert.NotContains(t, fmt.Sprint(v.Value), examplePublicKeyText, "%s carries the key", field)
	}

	// Synthetic: a name no provider has is an absence, not an error.
	p, err = fetchCamOIDCProvider(c, "missing")
	require.NoError(t, err)
	assert.Nil(t, p)
	assert.Equal(t, []string{"DescribeOIDCConfig", "DescribeOIDCConfig"}, api.actions())
}

func TestFetchCamOIDCProviderRefusalIsAnError(t *testing.T) {
	// Synthetic: the common code AuthFailure.UnauthorizedOperation in the
	// documented error response shape. A refusal must not read as "no such
	// provider".
	api := newFakeAPI(t, func(string, map[string]any) string {
		return `{"Error":{"Code":"AuthFailure.UnauthorizedOperation","Message":"you are not authorized"},"RequestId":"r"}`
	})
	p, err := fetchCamOIDCProvider(api.camClient(t), "github")
	require.Error(t, err)
	assert.Nil(t, p)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(classifyError(err, "cam:DescribeOIDCConfig")))
}

func TestFetchCamSamlProvider(t *testing.T) {
	// Synthetic: field shapes per the SDK model
	// cam/v20190116.GetSAMLProviderResponseParams; no target showed this.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "GetSAMLProvider", action)
		if params["Name"] != "corp" {
			return identityNotExist
		}
		return `{"Name":"corp","Description":"directory","CreateTime":"2024-01-01 00:00:00","ModifyTime":"2024-02-01 00:00:00",
			"SAMLMetadata":"<EntityDescriptor entityID=\"https://idp.example.com/metadata\"/>","RequestId":"r"}`
	})
	c := api.camClient(t)
	p, err := fetchCamSamlProvider(c, "corp")
	require.NoError(t, err)
	require.NotNil(t, p)
	require.NotNil(t, samlEntityID(p.SAMLMetadata))
	assert.Equal(t, "https://idp.example.com/metadata", *samlEntityID(p.SAMLMetadata))

	// Synthetic: a provider deleted after it was listed.
	p, err = fetchCamSamlProvider(c, "gone")
	require.NoError(t, err)
	assert.Nil(t, p)
}

func TestFetchCamUserSsoConfigs(t *testing.T) {
	// Synthetic: field shapes per the SDK models
	// cam/v20190116.DescribeUserSAMLConfigResponseParams and
	// DescribeUserOIDCConfigResponseParams; no target showed this.
	configured := true
	api := newFakeAPI(t, func(action string, _ map[string]any) string {
		if !configured {
			return identityNotExist
		}
		switch action {
		case "DescribeUserSAMLConfig":
			return `{"SAMLMetadata":"<EntityDescriptor entityID=\"https://idp.example.com/users\"/>","Status":11,"AuxiliaryDomain":"example.com","RequestId":"r"}`
		case "DescribeUserOIDCConfig":
			return fmt.Sprintf(`{"ProviderType":12,"IdentityUrl":"https://login.example.com/tenant-1/v2.0","IdentityKey":%q,"ClientId":"console-example",
				"Status":2,"AuthorizationEndpoint":"https://login.example.com/tenant-1/authorize?prompt=login","Scope":["openid","email"],
				"ResponseType":"id_token","ResponseMode":"form_post","MappingFiled":"email","Description":"staff","AutoRotateKey":0,"RequestId":"r"}`,
				examplePublicKeyText)
		}
		t.Fatalf("unexpected action %s", action)
		return ""
	})
	c := api.camClient(t)

	saml, err := fetchCamUserSamlConfig(c)
	require.NoError(t, err)
	require.NotNil(t, saml)
	args := camSamlUserSsoArgs(saml)
	assert.Equal(t, int64(11), args["status"].Value)
	assert.Equal(t, true, args["enabled"].Value)
	assert.Equal(t, "example.com", args["auxiliaryDomain"].Value)
	assert.Equal(t, true, args["metadataPresent"].Value)
	assert.Equal(t, "https://idp.example.com/users", args["entityId"].Value)

	oidc, err := fetchCamUserOIDCConfig(c)
	require.NoError(t, err)
	require.NotNil(t, oidc)
	args = camOidcUserSsoArgs(oidc)
	assert.Equal(t, int64(2), args["status"].Value)
	assert.Equal(t, false, args["enabled"].Value)
	assert.Equal(t, "staff", args["description"].Value)
	assert.Equal(t, "login.example.com", args["issuerUrlHost"].Value)
	assert.Equal(t, "https", args["issuerUrlScheme"].Value)
	assert.Equal(t, "login.example.com", args["authorizationEndpointHost"].Value)
	assert.Equal(t, "https", args["authorizationEndpointScheme"].Value)
	assert.Equal(t, "console-example", args["clientId"].Value)
	assert.Equal(t, []any{"openid", "email"}, args["scopes"].Value)
	assert.Equal(t, "id_token", args["responseType"].Value)
	assert.Equal(t, "form_post", args["responseMode"].Value)
	assert.Equal(t, "email", args["mappingField"].Value)
	assert.Equal(t, true, args["signingKeyPresent"].Value)
	assert.Equal(t, false, args["signingKeyRotationEnabled"].Value)
	for field, v := range args {
		text := fmt.Sprint(v.Value)
		assert.NotContains(t, text, examplePublicKeyText, "%s carries the key", field)
		assert.NotContains(t, text, "tenant-1", "%s carries the URL path", field)
		assert.NotContains(t, text, "prompt", "%s carries the URL query", field)
	}

	// Synthetic: an account with neither configuration.
	configured = false
	saml, err = fetchCamUserSamlConfig(c)
	require.NoError(t, err)
	assert.Nil(t, saml)
	oidc, err = fetchCamUserOIDCConfig(c)
	require.NoError(t, err)
	assert.Nil(t, oidc)
}
