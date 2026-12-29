// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/IBM/go-sdk-core/v5/core"
	"github.com/IBM/platform-services-go-sdk/iamidentityv1"
	"github.com/IBM/platform-services-go-sdk/iampolicymanagementv1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestPolicyArgs(t *testing.T) {
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "p-1", "type": "access", "state": "active",
		"subjects": [{"attributes": [{"name": "access_group_id", "value": "AccessGroupId-1"}]}],
		"roles": [{"role_id": "crn:v1:bluemix:public:iam::::role:Administrator", "display_name": "Administrator"}],
		"resources": [{"attributes": [{"name": "accountId", "value": "acc"}, {"name": "serviceName", "value": "is", "operator": "stringEquals"}]}]
	}`), &raw))
	var p *iampolicymanagementv1.PolicyTemplateMetaData
	require.NoError(t, iampolicymanagementv1.UnmarshalPolicyTemplateMetaData(raw, &p))

	args := policyArgs(*p)
	assert.Equal(t, []any{"Administrator"}, args["roles"].Value)
	assert.Equal(t, []any{"crn:v1:bluemix:public:iam::::role:Administrator"}, args["roleIds"].Value)
	assert.Equal(t, map[string]any{"access_group_id": "AccessGroupId-1"}, args["subjectAttributes"].Value)
	assert.Equal(t, map[string]any{"accountId": "acc", "serviceName": "is"}, args["resourceAttributes"].Value)
}

// iamIdentityServer is a real IAM Identity client in front of a fake
// endpoint that answers each path with its JSON body under status, and records
// every request URL.
func iamIdentityServer(t *testing.T, status int, bodies map[string]string, urls *[]string) *iamidentityv1.IamIdentityV1 {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if urls != nil {
			*urls = append(*urls, r.URL.String())
		}
		body, ok := bodies[r.URL.Path]
		if !ok {
			t.Errorf("unexpected request %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	svc, err := iamidentityv1.NewIamIdentityV1(&iamidentityv1.IamIdentityV1Options{URL: srv.URL, Authenticator: &core.NoAuthAuthenticator{}})
	require.NoError(t, err)
	return svc
}

// The list calls answer without activity, as IBM Cloud's do; the identities
// are mapped without lastAuthentication and authenticationCount, which are
// computed per identity.
func TestListIdentitiesCarryNoActivity(t *testing.T) {
	var urls []string
	svc := iamIdentityServer(t, http.StatusOK, map[string]string{
		"/v1/apikeys": `{"apikeys": [{"id": "ApiKey-1", "name": "ci", "iam_id": "iam-ServiceId-1", "locked": false, "disabled": true,
			"created_at": "2026-10-07T08:44:00Z", "expires_at": "2027-01-01T00:00:00Z", "action_when_leaked": "disable", "apikey": ""}]}`,
		"/v1/serviceids/": `{"serviceids": [{"id": "ServiceId-1", "iam_id": "iam-ServiceId-1", "name": "ci", "locked": false,
			"created_at": "2026-10-07T08:44:00Z", "modified_at": "2026-10-07T08:44:00Z"}]}`,
		"/v1/profiles": `{"profiles": [{"id": "Profile-1", "iam_id": "iam-Profile-1", "name": "compute", "created_at": "2026-10-07T08:44:00Z"}]}`,
	}, &urls)

	keys, err := listAPIKeys(svc, "acc")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	args := apiKeyArgs(keys[0])
	assert.Equal(t, "ibm.iam.apiKey/ApiKey-1", args["__id"].Value)
	assert.Equal(t, true, args["disabled"].Value)
	assert.NotNil(t, args["expiresAt"].Value)
	assert.NotContains(t, args, "lastAuthentication", "computed from the get call")
	assert.NotContains(t, args, "authenticationCount", "computed from the get call")
	assert.NotContains(t, args, "apikey", "the key value must never be mapped")

	ids, err := listServiceIDs(svc, "acc")
	require.NoError(t, err)
	require.Len(t, ids, 1)
	args = serviceIDArgs(ids[0])
	assert.Equal(t, "iam-ServiceId-1", args["iamId"].Value)
	assert.NotContains(t, args, "lastAuthentication")

	profiles, err := listTrustedProfiles(svc, "acc")
	require.NoError(t, err)
	require.Len(t, profiles, 1)
	args = trustedProfileArgs(profiles[0])
	assert.Equal(t, "compute", args["name"].Value)
	assert.NotContains(t, args, "authenticationCount")

	require.Len(t, urls, 3)
	for _, u := range urls {
		assert.NotContains(t, u, "include_activity", "the list calls do not take include_activity")
	}
}

func TestIdentityActivityFromGet(t *testing.T) {
	activity := `"activity": {"last_authn": "2026-10-15T09:00:00Z", "authn_count": 4}`
	var urls []string
	svc := iamIdentityServer(t, http.StatusOK, map[string]string{
		"/v1/apikeys/ApiKey-1":       `{"id": "ApiKey-1", "name": "ci", "iam_id": "iam-ServiceId-1", "apikey": "", ` + activity + `}`,
		"/v1/serviceids/ServiceId-1": `{"id": "ServiceId-1", "iam_id": "iam-ServiceId-1", "name": "ci", ` + activity + `}`,
		"/v1/profiles/Profile-1":     `{"id": "Profile-1", "iam_id": "iam-Profile-1", "name": "compute", ` + activity + `}`,
	}, &urls)

	want := time.Date(2026, 10, 15, 9, 0, 0, 0, time.UTC)
	for name, get := range map[string]func() (*iamidentityv1.Activity, error){
		"api key":         func() (*iamidentityv1.Activity, error) { return apiKeyActivity(svc, "ApiKey-1") },
		"service ID":      func() (*iamidentityv1.Activity, error) { return serviceIDActivity(svc, "ServiceId-1") },
		"trusted profile": func() (*iamidentityv1.Activity, error) { return trustedProfileActivity(svc, "Profile-1") },
	} {
		t.Run(name, func(t *testing.T) {
			a, err := get()
			require.NoError(t, err)
			var last plugin.TValue[*time.Time]
			got := lastAuthn(a, &last)
			require.NotNil(t, got)
			assert.True(t, want.Equal(*got))
			assert.Zero(t, last.State, "a known time is not null")
			var count plugin.TValue[int64]
			assert.Equal(t, int64(4), authnCount(a, &count))
		})
	}
	require.Len(t, urls, 3)
	for _, u := range urls {
		assert.Contains(t, u, "include_activity=true", "activity is only returned when asked for")
	}
}

// A key that never authenticated has a count of 0 and no last authentication,
// and IBM Cloud may return no activity at all: neither reads as the zero
// time.
func TestIdentityActivityNeverUsed(t *testing.T) {
	svc := iamIdentityServer(t, http.StatusOK, map[string]string{
		"/v1/apikeys/ApiKey-1": `{"id": "ApiKey-1", "name": "unused", "iam_id": "IBMid-1", "apikey": "", "activity": {"authn_count": 0}}`,
		"/v1/apikeys/ApiKey-2": `{"id": "ApiKey-2", "name": "untracked", "iam_id": "IBMid-1", "apikey": ""}`,
	}, nil)

	a, err := apiKeyActivity(svc, "ApiKey-1")
	require.NoError(t, err)
	var last plugin.TValue[*time.Time]
	assert.Nil(t, lastAuthn(a, &last))
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, last.State)
	var count plugin.TValue[int64]
	assert.Equal(t, int64(0), authnCount(a, &count))
	assert.Zero(t, count.State, "a count of 0 is a value, not null")

	a, err = apiKeyActivity(svc, "ApiKey-2")
	require.NoError(t, err)
	assert.Nil(t, a)
	last, count = plugin.TValue[*time.Time]{}, plugin.TValue[int64]{}
	assert.Nil(t, lastAuthn(a, &last))
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, last.State)
	authnCount(a, &count)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, count.State)

	garbage := "yesterday"
	last = plugin.TValue[*time.Time]{}
	assert.Nil(t, lastAuthn(&iamidentityv1.Activity{LastAuthn: &garbage}, &last))
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, last.State)
}

// A refused get is an error on the field, not a missing authentication.
func TestIdentityActivityRefused(t *testing.T) {
	refused := `{"errorCode": "BXNIM0513E", "errorMessage": "You are not authorized"}`
	svc := iamIdentityServer(t, http.StatusForbidden, map[string]string{
		"/v1/apikeys/ApiKey-1":       refused,
		"/v1/serviceids/ServiceId-1": refused,
		"/v1/profiles/Profile-1":     refused,
	}, nil)

	_, err := apiKeyActivity(svc, "ApiKey-1")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	_, err = serviceIDActivity(svc, "ServiceId-1")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	_, err = trustedProfileActivity(svc, "Profile-1")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
}

func TestParseIAMTime(t *testing.T) {
	want := time.Date(2026, 10, 16, 6, 40, 0, 0, time.UTC)
	for _, in := range []string{
		"2026-10-16T06:40:00Z",
		"2026-10-16T06:40:00.000Z",
		"2026-10-16T06:40+0000",
		"2026-10-16T08:40+0200",
		"2026-10-16T06:40Z",
		"2026-10-16T06:40:00+0000",
		"2026-10-16T06:40:00:000+0000",
	} {
		got, ok := parseIAMTime(in)
		assert.True(t, ok, in)
		assert.True(t, want.Equal(got), in)
	}
	got, ok := parseIAMTime("2026-10-16T08:40:12:345+0200")
	assert.True(t, ok)
	assert.True(t, time.Date(2026, 10, 16, 6, 40, 12, 345e6, time.UTC).Equal(got))
	_, ok = parseIAMTime("yesterday")
	assert.False(t, ok)
}

// Synthetic: the claim rule list of the IAM Identity API reference, one rule
// per type; no target showed this. A mistyped JSON tag or argument key reads
// as an empty value here.
func TestClaimRules(t *testing.T) {
	svc := iamIdentityServer(t, http.StatusOK, map[string]string{
		"/v1/profiles/Profile-1/rules": `{"rules": [
			{"id": "ClaimRule-1", "entity_tag": "1-a", "name": "admins", "type": "Profile-SAML", "realm_name": "https://idp.example.org/SAML2",
			 "expiration": 43200, "created_at": "2026-10-07T08:44:00Z", "modified_at": "2026-10-08T08:44:00Z",
			 "conditions": [{"claim": "groups", "operator": "CONTAINS", "value": "\"admin\""}, {"claim": "country", "operator": "EQUALS", "value": "\"DE\""}]},
			{"id": "ClaimRule-2", "entity_tag": "1-b", "type": "Profile-CR", "cr_type": "IKS_SA", "created_at": "2026-10-07T08:44:00Z",
			 "conditions": [{"claim": "namespace", "operator": "EQUALS", "value": "\"default\""}]}
		]}`,
	}, nil)

	rules, err := listClaimRules(svc, "Profile-1")
	require.NoError(t, err)
	require.Len(t, rules, 2)

	saml := claimRuleArgs("Profile-1", rules[0])
	assert.Equal(t, "ibm.iam.trustedProfile.claimRule/Profile-1/ClaimRule-1", saml["__id"].Value)
	assert.Equal(t, "ClaimRule-1", saml["id"].Value)
	assert.Equal(t, "admins", saml["name"].Value)
	assert.Equal(t, "Profile-SAML", saml["type"].Value)
	assert.Equal(t, "https://idp.example.org/SAML2", saml["realmName"].Value)
	assert.Equal(t, "", saml["crType"].Value)
	assert.Equal(t, int64(43200), saml["sessionExpirationSeconds"].Value)
	assert.Equal(t, []any{
		map[string]any{"claim": "groups", "operator": "CONTAINS", "value": `"admin"`},
		map[string]any{"claim": "country", "operator": "EQUALS", "value": `"DE"`},
	}, saml["conditions"].Value)
	assert.Equal(t, time.Date(2026, 10, 7, 8, 44, 0, 0, time.UTC), saml["createdAt"].Value.(*time.Time).UTC())
	assert.Equal(t, time.Date(2026, 10, 8, 8, 44, 0, 0, time.UTC), saml["modifiedAt"].Value.(*time.Time).UTC())

	// The second rule leaves out the expiration and the modification time: both
	// read as null, not as zero seconds or year 1.
	cr := claimRuleArgs("Profile-1", rules[1])
	assert.Equal(t, "Profile-CR", cr["type"].Value)
	assert.Equal(t, "IKS_SA", cr["crType"].Value)
	assert.Equal(t, "", cr["realmName"].Value)
	assert.Nil(t, cr["sessionExpirationSeconds"].Value)
	assert.Nil(t, cr["modifiedAt"].Value)
}

// Synthetic: the link list of the IAM Identity API reference, a VSI link and
// a cross-account service account link; no target showed this.
func TestProfileLinks(t *testing.T) {
	svc := iamIdentityServer(t, http.StatusOK, map[string]string{
		"/v1/profiles/Profile-1/links": `{"links": [
			{"id": "Link-1", "entity_tag": "1-a", "name": "vsi", "cr_type": "VSI", "created_at": "2026-10-07T08:44:00Z", "modified_at": "2026-10-08T08:44:00Z",
			 "link": {"crn": "crn:v1:bluemix:public:is:us-south-1:a/acc::instance:0717_abc"}},
			{"id": "Link-2", "entity_tag": "1-b", "cr_type": "ROKS_SA", "is_cross_account": true, "created_at": "2026-10-07T08:44:00Z", "modified_at": "2026-10-07T08:44:00Z",
			 "link": {"crn": "crn:v1:bluemix:public:containers-kubernetes:us-south:a/other:c1vpc::", "namespace": "default", "name": "builder"}},
			{"id": "Link-3", "entity_tag": "1-c", "cr_type": "CE", "is_cross_account": false, "created_at": "2026-10-07T08:44:00Z", "modified_at": "2026-10-07T08:44:00Z",
			 "link": {"crn": "crn:v1:bluemix:public:codeengine:us-south:a/acc:p1::", "component_type": "job", "component_name": "nightly"}}
		]}`,
	}, nil)

	links, err := listProfileLinks(svc, "Profile-1")
	require.NoError(t, err)
	require.Len(t, links, 3)

	vsi := profileLinkArgs("Profile-1", links[0])
	assert.Equal(t, "ibm.iam.trustedProfile.link/Profile-1/Link-1", vsi["__id"].Value)
	assert.Equal(t, "Link-1", vsi["id"].Value)
	assert.Equal(t, "vsi", vsi["name"].Value)
	assert.Equal(t, "VSI", vsi["crType"].Value)
	assert.Equal(t, "crn:v1:bluemix:public:is:us-south-1:a/acc::instance:0717_abc", vsi["resourceCrn"].Value)
	assert.Nil(t, vsi["crossAccount"].Value, "an answer without is_cross_account is unknown, not same-account")
	assert.Equal(t, time.Date(2026, 10, 8, 8, 44, 0, 0, time.UTC), vsi["modifiedAt"].Value.(*time.Time).UTC())

	sa := profileLinkArgs("Profile-1", links[1])
	assert.Equal(t, true, sa["crossAccount"].Value)
	assert.Equal(t, "default", sa["namespace"].Value)
	assert.Equal(t, "builder", sa["resourceName"].Value)
	assert.Equal(t, "", sa["componentType"].Value)

	ce := profileLinkArgs("Profile-1", links[2])
	assert.Equal(t, false, ce["crossAccount"].Value)
	assert.Equal(t, "job", ce["componentType"].Value)
	assert.Equal(t, "nightly", ce["componentName"].Value)
}

// Synthetic: a link the API returns without its link object; no target showed
// this. It must map to empty values instead of panicking.
func TestProfileLinkWithoutTarget(t *testing.T) {
	id, crType := "Link-9", "VSI"
	args := profileLinkArgs("Profile-1", iamidentityv1.ProfileLink{ID: &id, CrType: &crType})
	assert.Equal(t, "", args["resourceCrn"].Value)
	assert.Equal(t, "VSI", args["crType"].Value)
}

// Synthetic: which links name a resource the provider lists; no target showed
// this. The cluster CRN is the one in kubernetes_test.go.
func TestLinkTargets(t *testing.T) {
	const vsi = "crn:v1:bluemix:public:is:us-south-1:a/acc::instance:0717_abc"
	const cluster = "crn:v1:bluemix:public:containers-kubernetes:us-south:a/acc:c1vpc::"

	assert.Equal(t, vsi, linkInstanceCRN("VSI", vsi))
	assert.Equal(t, "", linkInstanceCRN("IKS_SA", cluster), "a service account link names no instance")
	assert.Equal(t, "", linkInstanceCRN("BMS", vsi), "bare metal servers are not listed in vpcInstances")

	assert.Equal(t, "c1vpc", linkClusterID("IKS_SA", cluster))
	assert.Equal(t, "c1vpc", linkClusterID("ROKS_SA", cluster))
	assert.Equal(t, "", linkClusterID("VSI", vsi), "an instance link names no cluster")
	assert.Equal(t, "", linkClusterID("IKS_SA", ""), "a link without a CRN names no cluster")
}

// Synthetic: the identities list of the IAM Identity API reference, one
// identity per type; no target showed this.
func TestProfileIdentities(t *testing.T) {
	svc := iamIdentityServer(t, http.StatusOK, map[string]string{
		"/v1/profiles/Profile-1/identities": `{"entity_tag": "1-a", "identities": [
			{"iam_id": "IBMid-1", "identifier": "IBMid-1", "type": "user", "accounts": ["acc", "other"], "description": "on call"},
			{"iam_id": "iam-ServiceId-1", "identifier": "ServiceId-1", "type": "serviceid"},
			{"iam_id": "crn-crn:v1:bluemix:public:project:us-south:a/other:p1::", "identifier": "crn:v1:bluemix:public:project:us-south:a/other:p1::", "type": "crn"}
		]}`,
	}, nil)

	identities, err := listProfileIdentities(svc, "Profile-1")
	require.NoError(t, err)
	require.Len(t, identities, 3)

	user := profileIdentityArgs("Profile-1", identities[0])
	assert.Equal(t, "ibm.iam.trustedProfile.identity/Profile-1/user/IBMid-1", user["__id"].Value)
	assert.Equal(t, "IBMid-1", user["iamId"].Value)
	assert.Equal(t, "IBMid-1", user["identifier"].Value)
	assert.Equal(t, "user", user["type"].Value)
	assert.Equal(t, []any{"acc", "other"}, user["accounts"].Value)
	assert.Equal(t, "on call", user["description"].Value)

	svcID := profileIdentityArgs("Profile-1", identities[1])
	assert.Equal(t, "iam-ServiceId-1", svcID["iamId"].Value)
	assert.Equal(t, "ServiceId-1", svcID["identifier"].Value)
	assert.Empty(t, svcID["accounts"].Value)

	// The same identifier under two profiles, or under two types, must not
	// share a cache entry.
	assert.NotEqual(t, user["__id"].Value, profileIdentityArgs("Profile-2", identities[0])["__id"].Value)
	assert.NotEqual(t, svcID["__id"].Value, profileIdentityArgs("Profile-1", identities[2])["__id"].Value)
}

// Synthetic: an identity is only looked up among the resources of its own
// type; no target showed this.
func TestIdentityIamID(t *testing.T) {
	assert.Equal(t, "IBMid-1", identityIamID("user", profileIdentityUser, "IBMid-1"))
	assert.Equal(t, "", identityIamID("serviceid", profileIdentityUser, "iam-ServiceId-1"))
	assert.Equal(t, "iam-ServiceId-1", identityIamID("serviceid", profileIdentityServiceID, "iam-ServiceId-1"))
	assert.Equal(t, "", identityIamID("crn", profileIdentityServiceID, "crn-x"))
}

// Synthetic: IAM Identity refuses the three trust lists; no target showed
// this. A refusal is an error on the field, not a profile nobody may assume.
func TestProfileTrustRefused(t *testing.T) {
	refused := `{"errorCode": "BXNIM0513E", "errorMessage": "You are not authorized"}`
	svc := iamIdentityServer(t, http.StatusForbidden, map[string]string{
		"/v1/profiles/Profile-1/rules":      refused,
		"/v1/profiles/Profile-1/links":      refused,
		"/v1/profiles/Profile-1/identities": refused,
	}, nil)

	rules, err := listClaimRules(svc, "Profile-1")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	assert.Nil(t, rules)
	links, err := listProfileLinks(svc, "Profile-1")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	assert.Nil(t, links)
	identities, err := listProfileIdentities(svc, "Profile-1")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	assert.Nil(t, identities)
}
