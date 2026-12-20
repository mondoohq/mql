// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/newrelic/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// -----------------------------------------------------------------------------
// cursor walking
// -----------------------------------------------------------------------------

// Synthetic: a three-page cursor walk; no live account showed this.
func TestWalkPagesHappyPath(t *testing.T) {
	cursors := []string{}
	pages := []string{"c1", "c2", ""}

	err := walkPages("things", func(cursor string) (string, error) {
		cursors = append(cursors, cursor)
		return pages[len(cursors)-1], nil
	})

	require.NoError(t, err)
	assert.Equal(t, []string{"", "c1", "c2"}, cursors, "the first page asks for no cursor")
}

// Synthetic: a walk whose first page carries no cursor; no live account showed
// this.
func TestWalkPagesSinglePage(t *testing.T) {
	calls := 0
	err := walkPages("things", func(cursor string) (string, error) {
		calls++
		return "", nil
	})
	require.NoError(t, err)
	assert.Equal(t, 1, calls)
}

// A server that ignores the cursor answers with the same page forever. Stopping
// early would under-report the collection and continuing would multiply every
// record, and neither is distinguishable from a correct answer by looking at
// the result, so the walk refuses to produce one.
//
// Synthetic: a server repeating the cursor it was sent; no live account showed
// this.
func TestWalkPagesStuckCursor(t *testing.T) {
	calls := 0
	err := walkPages("things", func(cursor string) (string, error) {
		calls++
		return "same-cursor", nil
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "same page cursor")
	assert.Contains(t, err.Error(), "things")
	assert.Equal(t, 2, calls, "the repeat is caught on the second request, not after a thousand")
}

// Synthetic: a server cycling between two cursors; no live account showed this.
func TestWalkPagesCycle(t *testing.T) {
	sequence := []string{"c1", "c2", "c3", "c1"}
	calls := 0

	err := walkPages("things", func(cursor string) (string, error) {
		next := sequence[calls]
		calls++
		return next, nil
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "same page cursor")
}

// Synthetic: a page request that fails; no live account showed this.
func TestWalkPagesPropagatesError(t *testing.T) {
	sentinel := errors.New("boom")
	err := walkPages("things", func(cursor string) (string, error) {
		return "", sentinel
	})
	assert.ErrorIs(t, err, sentinel)
}

// Synthetic: a server that never stops returning cursors; no live account
// showed this.
func TestWalkPagesRespectsPageCap(t *testing.T) {
	calls := 0
	err := walkPages("things", func(cursor string) (string, error) {
		calls++
		return fmt.Sprintf("cursor-%d", calls), nil
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not finish within")
	assert.Equal(t, maxPages, calls)
}

// Synthetic: variable maps with and without a cursor; no live account showed
// this.
func TestCursorVars(t *testing.T) {
	assert.Equal(t, map[string]any{}, cursorVars("", nil))
	assert.Equal(t, map[string]any{"cursor": "c1"}, cursorVars("c1", nil))
	assert.Equal(t, map[string]any{"accountId": 42}, cursorVars("", map[string]any{"accountId": 42}))
	assert.Equal(t, map[string]any{"accountId": 42, "cursor": "c1"}, cursorVars("c1", map[string]any{"accountId": 42}))

	// The caller's map must not be modified, or the second page of a walk would
	// carry the first page's cursor.
	extra := map[string]any{"accountId": 42}
	cursorVars("c1", extra)
	assert.Equal(t, map[string]any{"accountId": 42}, extra)
}

// -----------------------------------------------------------------------------
// test server
// -----------------------------------------------------------------------------

// scriptedServer answers each request with the next canned response and records
// the variables it was called with, so a pagination walk can be asserted from
// both ends.
type scriptedServer struct {
	responses []string
	requests  []map[string]any
}

func newScriptedClient(t *testing.T, responses ...string) (*connection.Client, *scriptedServer) {
	t.Helper()

	script := &scriptedServer{responses: responses}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Variables map[string]any `json:"variables"`
		}
		_ = json.Unmarshal(raw, &body)
		script.requests = append(script.requests, body.Variables)

		idx := len(script.requests) - 1
		if idx >= len(script.responses) {
			http.Error(w, `{"errors":[{"message":"unexpected extra request"}]}`, http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, script.responses[idx])
	}))
	t.Cleanup(srv.Close)

	return connection.NewClient(srv.Client(), srv.URL, "NRAK-TEST"), script
}

// -----------------------------------------------------------------------------
// API keys
// -----------------------------------------------------------------------------

func keySearchPage(nextCursor string, ids ...string) string {
	keys := ""
	for i, id := range ids {
		if i > 0 {
			keys += ","
		}
		keys += fmt.Sprintf(`{"id":%q,"name":%q,"type":"INGEST","ingestType":"LICENSE","createdAt":1709288430,"accountId":1234567}`, id, "key-"+id)
	}
	return fmt.Sprintf(`{"data":{"actor":{"apiAccess":{"keySearch":{"nextCursor":%q,"count":9,"keys":[%s]}}}}}`, nextCursor, keys)
}

// Synthetic: keySearch pages shaped after the apiAccess query; no live account
// showed this.
func TestFetchAPIKeysWalksPages(t *testing.T) {
	client, script := newScriptedClient(t,
		keySearchPage("c1", "k1", "k2"),
		keySearchPage("c2", "k3"),
		keySearchPage("", "k4"),
	)

	keys, err := fetchAPIKeys(context.Background(), client, 1234567)
	require.NoError(t, err)
	require.Len(t, keys, 4)
	assert.Equal(t, []string{"k1", "k2", "k3", "k4"}, []string{keys[0].ID, keys[1].ID, keys[2].ID, keys[3].ID})

	require.Len(t, script.requests, 3)
	assert.Nil(t, script.requests[0]["cursor"], "the first page asks for no cursor")
	assert.Equal(t, float64(1234567), script.requests[0]["accountId"])
	assert.Equal(t, "c1", script.requests[1]["cursor"])
	assert.Equal(t, "c2", script.requests[2]["cursor"])
	assert.Equal(t, float64(1234567), script.requests[2]["accountId"], "the account scope is carried on every page")
}

// Synthetic: a keySearch page repeating its cursor; no live account showed
// this.
func TestFetchAPIKeysStuckCursorFails(t *testing.T) {
	client, _ := newScriptedClient(t,
		keySearchPage("stuck", "k1"),
		keySearchPage("stuck", "k1"),
	)

	_, err := fetchAPIKeys(context.Background(), client, 1234567)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "same page cursor")
}

// Synthetic: a GraphQL FORBIDDEN error for keySearch; no live account showed
// this.
func TestFetchAPIKeysForbiddenSurfacesAsError(t *testing.T) {
	client, _ := newScriptedClient(t,
		`{"data":{"actor":{"apiAccess":null}},"errors":[{"message":"no","extensions":{"errorClass":"FORBIDDEN"}}]}`,
	)

	keys, err := fetchAPIKeys(context.Background(), client, 1234567)
	require.Error(t, err)
	assert.Nil(t, keys, "a refusal must not read as an account with no keys")
	assert.True(t, connection.IsForbidden(err))
}

// -----------------------------------------------------------------------------
// authentication domains and users
// -----------------------------------------------------------------------------

// Synthetic: a domain whose users spill over one page; no live account showed
// this.
func TestFetchAuthDomainsWithNestedUserPagination(t *testing.T) {
	client, script := newScriptedClient(t,
		`{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{
			"nextCursor":"",
			"totalCount":1,
			"authenticationDomains":[{
				"id":"d1","name":"Corp","provisioningType":"SCIM",
				"users":{"nextCursor":"u1","totalCount":3,"users":[{"id":"1001","email":"a@example.com"}]}
			}]
		}}}}}}`,
		`{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{
			"authenticationDomains":[{
				"id":"d1",
				"users":{"nextCursor":"u2","users":[{"id":"1002","email":"b@example.com"}]}
			}]
		}}}}}}`,
		`{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{
			"authenticationDomains":[{
				"id":"d1",
				"users":{"nextCursor":"","users":[{"id":"1003","email":"c@example.com"}]}
			}]
		}}}}}}`,
	)

	domains, err := fetchAuthDomainsWithUsers(context.Background(), client)
	require.NoError(t, err)
	require.Len(t, domains, 1)
	require.Len(t, domains[0].Users.Users, 3, "every user page has to be collected")

	for _, user := range domains[0].Users.Users {
		assert.Equal(t, "d1", user.domainID, "each user carries the domain it was listed under")
	}

	require.Len(t, script.requests, 3)
	assert.Equal(t, "u1", script.requests[1]["cursor"])
	assert.Equal(t, []any{"d1"}, script.requests[1]["domainIds"])
}

// A follow-up page that no longer returns the domain is a filter that stopped
// matching, not the end of the list. Reading it as the end would drop every
// remaining user in the domain.
// Synthetic: a follow-up user page that no longer returns the domain; no live
// account showed this.
func TestFetchAuthDomainsFailsWhenDomainDisappears(t *testing.T) {
	client, _ := newScriptedClient(t,
		`{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{
			"nextCursor":"",
			"authenticationDomains":[{"id":"d1","users":{"nextCursor":"u1","users":[{"id":"1001"}]}}]
		}}}}}}`,
		`{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{
			"authenticationDomains":[]
		}}}}}}`,
	)

	_, err := fetchAuthDomainsWithUsers(context.Background(), client)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "stopped returning authentication domain")
}

// Synthetic: a nested user page repeating its cursor; no live account showed
// this.
func TestFetchAuthDomainsStuckUserCursorFails(t *testing.T) {
	page := `{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{
		"authenticationDomains":[{"id":"d1","users":{"nextCursor":"u1","users":[{"id":"1002"}]}}]
	}}}}}}`

	client, _ := newScriptedClient(t,
		`{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{
			"nextCursor":"",
			"authenticationDomains":[{"id":"d1","users":{"nextCursor":"u1","users":[{"id":"1001"}]}}]
		}}}}}}`,
		page,
	)

	_, err := fetchAuthDomainsWithUsers(context.Background(), client)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "same page cursor")
}

// A user's group list that spills over one page is completed by re-selecting
// that user. A truncated membership list makes an over-privileged account look
// narrower than it is.
//
// Synthetic: a user whose groups spill over one page; no live account showed
// this.
func TestFetchAuthDomainsPagesUserGroups(t *testing.T) {
	client, script := newScriptedClient(t,
		`{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{
			"nextCursor":"",
			"authenticationDomains":[{
				"id":"d1",
				"users":{"nextCursor":"","users":[
					{"id":"1001","groups":{"nextCursor":"more-groups","groups":[{"id":"g1"}]}}
				]}
			}]
		}}}}}}`,
		`{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{
			"authenticationDomains":[{"id":"d1","users":{"users":[
				{"id":"1001","groups":{"nextCursor":"","groups":[{"id":"g2"},{"id":"g3"}]}}
			]}}]
		}}}}}}`,
	)

	domains, err := fetchAuthDomainsWithUsers(context.Background(), client)
	require.NoError(t, err)
	user := domains[0].Users.Users[0]
	ids := []string{}
	for _, g := range user.Groups.Groups {
		ids = append(ids, g.ID)
	}
	assert.Equal(t, []string{"g1", "g2", "g3"}, ids)
	assert.Empty(t, user.Groups.NextCursor)

	require.Len(t, script.requests, 2)
	assert.Equal(t, "more-groups", script.requests[1]["cursor"])
	assert.Equal(t, []any{"d1"}, script.requests[1]["domainIds"])
	assert.Equal(t, []any{"1001"}, script.requests[1]["userIds"])
}

// Synthetic: a follow-up group page that repeats its cursor; no live account
// showed this.
func TestFetchAuthDomainsStuckUserGroupCursorFails(t *testing.T) {
	client, _ := newScriptedClient(t,
		`{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{
			"nextCursor":"",
			"authenticationDomains":[{"id":"d1","users":{"nextCursor":"","users":[
				{"id":"1001","groups":{"nextCursor":"g-c","groups":[{"id":"g1"}]}}
			]}}]
		}}}}}}`,
		`{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{
			"authenticationDomains":[{"id":"d1","users":{"users":[
				{"id":"1001","groups":{"nextCursor":"g-c","groups":[{"id":"g1"}]}}
			]}}]
		}}}}}}`,
	)

	_, err := fetchAuthDomainsWithUsers(context.Background(), client)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "same page cursor")
}

// Synthetic: a follow-up group page that no longer returns the user; no live
// account showed this.
func TestFetchAuthDomainsFailsWhenUserDisappearsWhilePagingGroups(t *testing.T) {
	client, _ := newScriptedClient(t,
		`{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{
			"nextCursor":"",
			"authenticationDomains":[{"id":"d1","users":{"nextCursor":"","users":[
				{"id":"1001","groups":{"nextCursor":"g-c","groups":[{"id":"g1"}]}}
			]}}]
		}}}}}}`,
		`{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{
			"authenticationDomains":[{"id":"d1","users":{"users":[]}}]
		}}}}}}`,
	)

	_, err := fetchAuthDomainsWithUsers(context.Background(), client)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "stopped returning user")
}

// Synthetic: customerAdministration domains shaped after the SDK type; no live
// account showed this.
func TestFetchAdminAuthDomains(t *testing.T) {
	client, _ := newScriptedClient(t,
		`{"data":{"customerAdministration":{"authenticationDomains":{
			"nextCursor":"a1",
			"items":[{"id":"d1","name":"Corp","authenticationType":"SAML_SSO","provisioningType":"SCIM","organizationId":"org-1"}]
		}}}}`,
		`{"data":{"customerAdministration":{"authenticationDomains":{
			"nextCursor":"",
			"items":[{"id":"d2","name":"Contractors","authenticationType":"PASSWORD","provisioningType":"MANUAL","organizationId":"org-1"}]
		}}}}`,
	)

	items, err := fetchAdminAuthDomains(context.Background(), client)
	require.NoError(t, err)
	require.Len(t, items, 2)
	assert.Equal(t, "SAML_SSO", string(items[0].AuthenticationType))
	assert.Equal(t, "PASSWORD", string(items[1].AuthenticationType))
}

// -----------------------------------------------------------------------------
// groups and access grants
// -----------------------------------------------------------------------------

// Synthetic: groups and grants shaped after the authorizationManagement query;
// no live account showed this.
func TestFetchGroupsWithGrants(t *testing.T) {
	client, script := newScriptedClient(t,
		`{"data":{"actor":{"organization":{"authorizationManagement":{"authenticationDomains":{
			"nextCursor":"",
			"authenticationDomains":[{
				"id":"d1","name":"Corp",
				"groups":{"nextCursor":"g-next","totalCount":2,"groups":[
					{"id":"gA","displayName":"Admins","roles":{"nextCursor":"","roles":[
						{"id":"1","name":"admin","displayName":"Administrator","type":"STANDARD","roleId":99999,"accountId":1234567}
					]}}
				]}
			}]
		}}}}}}`,
		`{"data":{"actor":{"organization":{"authorizationManagement":{"authenticationDomains":{
			"authenticationDomains":[{
				"id":"d1",
				"groups":{"nextCursor":"","groups":[
					{"id":"gB","displayName":"Readers","roles":{"nextCursor":"","roles":[]}}
				]}
			}]
		}}}}}}`,
	)

	groups, err := fetchGroupsWithGrants(context.Background(), client)
	require.NoError(t, err)
	require.Len(t, groups, 2)

	assert.Equal(t, "gA", groups[0].ID)
	assert.Equal(t, "d1", groups[0].domainID, "each group carries the domain it was listed under")
	require.Len(t, groups[0].Roles.Roles, 1)
	assert.Equal(t, 99999, groups[0].Roles.Roles[0].RoleId)

	assert.Equal(t, "gB", groups[1].ID)
	assert.Equal(t, "d1", groups[1].domainID)

	require.Len(t, script.requests, 2)
	assert.Equal(t, "g-next", script.requests[1]["cursor"])
}

// An access grant list that spills over one page is completed by re-selecting
// that group. Truncating it would drop grants and make an over-privileged group
// look narrower than it is.
//
// Synthetic: a group whose grants spill over one page; no live account showed
// this.
func TestFetchGroupsPagesGrants(t *testing.T) {
	client, script := newScriptedClient(t,
		`{"data":{"actor":{"organization":{"authorizationManagement":{"authenticationDomains":{
			"nextCursor":"",
			"authenticationDomains":[{
				"id":"d1",
				"groups":{"nextCursor":"","groups":[
					{"id":"gA","displayName":"Admins","roles":{"nextCursor":"more-roles","roles":[{"id":"1","roleId":1}]}}
				]}
			}]
		}}}}}}`,
		`{"data":{"actor":{"organization":{"authorizationManagement":{"authenticationDomains":{
			"authenticationDomains":[{"id":"d1","groups":{"groups":[
				{"id":"gA","roles":{"nextCursor":"","roles":[{"id":"2","roleId":2}]}}
			]}}]
		}}}}}}`,
	)

	groups, err := fetchGroupsWithGrants(context.Background(), client)
	require.NoError(t, err)
	require.Len(t, groups, 1)
	require.Len(t, groups[0].Roles.Roles, 2)
	assert.Equal(t, 2, groups[0].Roles.Roles[1].RoleId)
	assert.Equal(t, "Admins", groups[0].DisplayName, "the follow-up page must not overwrite the group")

	require.Len(t, script.requests, 2)
	assert.Equal(t, "more-roles", script.requests[1]["cursor"])
	assert.Equal(t, []any{"gA"}, script.requests[1]["groupIds"])
}

// Synthetic: a follow-up grant page that no longer returns the group; no live
// account showed this.
func TestFetchGroupsFailsWhenGroupDisappearsWhilePagingGrants(t *testing.T) {
	client, _ := newScriptedClient(t,
		`{"data":{"actor":{"organization":{"authorizationManagement":{"authenticationDomains":{
			"nextCursor":"",
			"authenticationDomains":[{"id":"d1","groups":{"nextCursor":"","groups":[
				{"id":"gA","roles":{"nextCursor":"more-roles","roles":[]}}
			]}}]
		}}}}}}`,
		`{"data":{"actor":{"organization":{"authorizationManagement":{"authenticationDomains":{
			"authenticationDomains":[{"id":"d1","groups":{"groups":[]}}]
		}}}}}}`,
	)

	_, err := fetchGroupsWithGrants(context.Background(), client)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "stopped returning group")
}

// -----------------------------------------------------------------------------
// in-band errors
// -----------------------------------------------------------------------------

// The drop rule list answers with an error object rather than a GraphQL error.
// A page carrying one holds no rules, and reporting that as "nothing is being
// discarded" is the opposite of "unknown".
// Synthetic: an in-band FEATURE_FLAG_DISABLED drop rule error; no live account
// showed this.
func TestFetchDropRulesInBandErrorIsNotAnEmptyList(t *testing.T) {
	client, _ := newScriptedClient(t,
		`{"data":{"actor":{"account":{"nrqlDropRules":{"list":{
			"error":{"description":"account not enabled","reason":"FEATURE_FLAG_DISABLED"},
			"rules":[]
		}}}}}}`,
	)

	rules, err := fetchDropRules(context.Background(), client, 1234567)
	require.Error(t, err)
	assert.Nil(t, rules)
	assert.Contains(t, err.Error(), "FEATURE_FLAG_DISABLED")
	assert.Contains(t, err.Error(), "account not enabled")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(err))
}

// Synthetic: each in-band drop rule reason from the NRQLDropRulesErrorReason
// enum in newrelic-client-go v2.93.1; no live account showed this.
func TestClassifyDropRulesError(t *testing.T) {
	base := errors.New("refused")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(classifyDropRulesError("USER_NOT_AUTHORIZED", base)))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(classifyDropRulesError("FEATURE_FLAG_DISABLED", base)))
	assert.Same(t, base, classifyDropRulesError("GENERAL", base), "an unrecognized reason stays unclassified")
	assert.Same(t, base, classifyDropRulesError("", base))
}

// Synthetic: each in-band notifications error type from the
// AiNotificationsErrorType enum in newrelic-client-go v2.93.1; no live account
// showed this.
func TestClassifyNotificationsError(t *testing.T) {
	base := errors.New("refused")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(classifyNotificationsError("UNAUTHORIZED_ACCOUNT", base)))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(classifyNotificationsError("MISSING_CAPABILITIES", base)))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(classifyNotificationsError("FEATURE_FLAG_DISABLED", base)))
	assert.Same(t, base, classifyNotificationsError("EXTERNAL_SERVER_ERROR", base), "a delivery failure is not a refusal")
	assert.Same(t, base, classifyNotificationsError("", base))
}

// Synthetic: a drop rule list without an error object; no live account showed
// this.
func TestFetchDropRulesSuccess(t *testing.T) {
	client, _ := newScriptedClient(t,
		`{"data":{"actor":{"account":{"nrqlDropRules":{"list":{
			"error":null,
			"rules":[{"id":"r1","action":"DROP_DATA","nrql":"SELECT * FROM Log","accountId":1234567,"createdBy":1001}]
		}}}}}}`,
	)

	rules, err := fetchDropRules(context.Background(), client, 1234567)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	assert.Equal(t, "DROP_DATA", string(rules[0].Action))
}

// Synthetic: an in-band destinations error object; no live account showed this.
func TestFetchNotificationDestinationsInBandErrorIsNotAnEmptyList(t *testing.T) {
	client, _ := newScriptedClient(t,
		`{"data":{"actor":{"account":{"aiNotifications":{"destinations":{
			"nextCursor":"",
			"error":{"description":"no access","details":"missing capability","type":"EXTERNAL_SERVER_ERROR"},
			"entities":[]
		}}}}}}`,
	)

	destinations, err := fetchNotificationDestinations(context.Background(), client, 1234567)
	require.Error(t, err)
	assert.Nil(t, destinations)
	assert.Contains(t, err.Error(), "EXTERNAL_SERVER_ERROR")
}

// Synthetic: an in-band channels error object; no live account showed this.
func TestFetchNotificationChannelsInBandErrorIsNotAnEmptyList(t *testing.T) {
	client, _ := newScriptedClient(t,
		`{"data":{"actor":{"account":{"aiNotifications":{"channels":{
			"nextCursor":"",
			"error":{"description":"no access","type":"EXTERNAL_SERVER_ERROR"},
			"entities":[]
		}}}}}}`,
	)

	_, err := fetchNotificationChannels(context.Background(), client, 1234567)
	require.Error(t, err)
}

// A null error object is the normal case and must not be mistaken for a
// failure, or every healthy account would report an error.
// Synthetic: null, empty and populated notifications error objects; no live
// account showed this.
func TestNotificationsErrorIsSet(t *testing.T) {
	var absent *apiNotificationsError
	assert.False(t, absent.isSet())
	assert.NoError(t, absent.asError("things"))

	assert.False(t, (&apiNotificationsError{}).isSet())
	assert.True(t, (&apiNotificationsError{Description: "x"}).isSet())
	assert.True(t, (&apiNotificationsError{Details: "x"}).isSet())
	assert.True(t, (&apiNotificationsError{Type: "x"}).isSet())
}

// Synthetic: null, empty and populated drop rule error objects; no live account
// showed this.
func TestDropRulesErrorIsSet(t *testing.T) {
	var absent *apiDropRulesError
	assert.False(t, dropRulesErrorIsSet(absent))
	assert.False(t, dropRulesErrorIsSet(&apiDropRulesError{}))
	assert.True(t, dropRulesErrorIsSet(&apiDropRulesError{Reason: "FEATURE_FLAG_DISABLED"}))
	assert.True(t, dropRulesErrorIsSet(&apiDropRulesError{Description: "nope"}))
}

// -----------------------------------------------------------------------------
// other collections
// -----------------------------------------------------------------------------

// Synthetic: policy and NRQL condition pages shaped after the SDK types; no
// live account showed this.
func TestFetchAlertPoliciesAndConditions(t *testing.T) {
	client, _ := newScriptedClient(t,
		`{"data":{"actor":{"account":{"alerts":{"policiesSearch":{
			"nextCursor":"","totalCount":1,
			"policies":[{"id":"p1","name":"Prod","incidentPreference":"PER_CONDITION","accountId":1234567}]
		}}}}}}`,
	)
	policies, err := fetchAlertPolicies(context.Background(), client, 1234567)
	require.NoError(t, err)
	require.Len(t, policies, 1)
	assert.Equal(t, "PER_CONDITION", string(policies[0].IncidentPreference))

	client2, _ := newScriptedClient(t,
		`{"data":{"actor":{"account":{"alerts":{"nrqlConditionsSearch":{
			"nextCursor":"","totalCount":1,
			"nrqlConditions":[{"id":"c1","name":"Errors","enabled":true,"type":"STATIC","policyId":"p1","nrql":{"query":"SELECT 1"}}]
		}}}}}}`,
	)
	conditions, err := fetchAlertConditions(context.Background(), client2, 1234567)
	require.NoError(t, err)
	require.Len(t, conditions, 1)
	assert.Equal(t, "p1", conditions[0].PolicyID)
}

// Synthetic: one standard account role and one organization role; no live
// account showed this.
func TestFetchRoles(t *testing.T) {
	client, _ := newScriptedClient(t,
		`{"data":{"actor":{"organization":{"authorizationManagement":{"roles":{
			"nextCursor":"","totalCount":2,
			"roles":[
				{"id":"1","name":"admin","displayName":"Administrator","type":"STANDARD","scope":"ACCOUNT"},
				{"id":"2","name":"org_owner","displayName":"Organization owner","type":"STANDARD","scope":"ORGANIZATION"}
			]
		}}}}}}`,
	)

	roles, err := fetchRoles(context.Background(), client)
	require.NoError(t, err)
	require.Len(t, roles, 2)
	assert.Equal(t, "ORGANIZATION", roles[1].Scope)
}

// Synthetic: accounts and organization shaped after their queries; no live
// account showed this.
func TestFetchAccountsAndOrganization(t *testing.T) {
	client, _ := newScriptedClient(t, `{"data":{"actor":{"accounts":[{"id":1234567,"name":"Prod"}]}}}`)
	accounts, err := fetchAccounts(context.Background(), client)
	require.NoError(t, err)
	require.Len(t, accounts, 1)
	assert.Equal(t, 1234567, accounts[0].ID)

	client2, _ := newScriptedClient(t, `{"data":{"actor":{"organization":{"id":"org-1","name":"Example"}}}}`)
	org, err := fetchOrganization(context.Background(), client2)
	require.NoError(t, err)
	assert.Equal(t, "org-1", org.ID)
}

// A key that cannot see an organization gets a null back rather than an error.
// Reporting an organization with an empty ID would let every organization-wide
// check run against nothing.
//
// Synthetic: an organization answer without an id; no live account showed this.
func TestFetchOrganizationEmptyIsAnError(t *testing.T) {
	client, _ := newScriptedClient(t, `{"data":{"actor":{"organization":null}}}`)
	_, err := fetchOrganization(context.Background(), client)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no organization")
}

// Synthetic: one live event retention rule; no live account showed this.
func TestFetchRetentionRules(t *testing.T) {
	client, _ := newScriptedClient(t,
		`{"data":{"actor":{"account":{"dataManagement":{"eventRetentionRules":[
			{"id":"1","namespace":"Log","retentionInDays":30,"createdAt":"2024-01-02T03:04:05Z","createdById":"1001","deletedAt":null}
		]}}}}}`,
	)

	rules, err := fetchRetentionRules(context.Background(), client, 1234567)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	assert.True(t, isRetentionRuleActive(rules[0]))
}

// -----------------------------------------------------------------------------
// runtime with a routed fake
// -----------------------------------------------------------------------------

// newRoutedRuntime builds a plugin runtime whose connection talks to a fake
// NerdGraph server. Each request is answered by the first route whose key
// appears in the query text, so accessors can resolve in any order. A query no
// route matches fails the test's request with a GraphQL error.
func newRoutedRuntime(t *testing.T, accountID int, routes map[string]string) *plugin.Runtime {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Query string `json:"query"`
		}
		_ = json.Unmarshal(raw, &body)
		for key, resp := range routes {
			if strings.Contains(body.Query, key) {
				_, _ = io.WriteString(w, resp)
				return
			}
		}
		_, _ = io.WriteString(w, `{"errors":[{"message":"no route for query"}]}`)
	}))
	t.Cleanup(srv.Close)

	client := connection.NewClient(srv.Client(), srv.URL, "NRAK-TEST")
	conn := connection.NewConnectionWithClient(1, &inventory.Asset{}, client, accountID, "us")
	return &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}
}

// accountsRoute answers the account list every account() accessor resolves
// against.
func accountsRoute(accountID int) string {
	return fmt.Sprintf(`{"data":{"actor":{"accounts":[{"id":%d,"name":"Example"}]}}}`, accountID)
}
