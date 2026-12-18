// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// -----------------------------------------------------------------------------
// record decoding
// -----------------------------------------------------------------------------

// userPayload mirrors a NerdGraph user record as the documented query returns
// it. Every security-relevant tag on the struct is pinned against it, because a
// mistyped tag decodes to a zero value rather than to an error.
const userPayload = `{
  "id": "1001",
  "name": "Ada Lovelace",
  "email": "ada@example.com",
  "timeZone": "Europe/London",
  "lastActive": "2024-03-01T10:20:30Z",
  "emailVerificationState": "Verified",
  "type": {"id": "0", "displayName": "Full platform"},
  "pendingUpgradeRequest": {
    "id": "77",
    "message": "need admin",
    "requestedUserType": {"id": "1", "displayName": "Full platform"}
  },
  "groups": {
    "nextCursor": "",
    "totalCount": 2,
    "groups": [
      {"id": "g1", "displayName": "Admins"},
      {"id": "g2", "displayName": "Engineers"}
    ]
  }
}`

// Synthetic: a user record shaped after the userManagement query; no live
// account showed this.
func TestUserDecode(t *testing.T) {
	var user apiUser
	require.NoError(t, json.Unmarshal([]byte(userPayload), &user))

	assert.Equal(t, "1001", user.ID)
	assert.Equal(t, "Ada Lovelace", user.Name)
	assert.Equal(t, "ada@example.com", user.Email)
	assert.Equal(t, "Europe/London", user.TimeZone)
	assert.Equal(t, "Verified", user.EmailVerificationState)
	assert.Equal(t, "Full platform", user.Type.DisplayName)
	require.NotNil(t, user.LastActive.Time())
	assert.Equal(t, 2024, user.LastActive.Time().Year())
	assert.Equal(t, 2, user.Groups.TotalCount)
	require.Len(t, user.Groups.Groups, 2)
	assert.Equal(t, "g1", user.Groups.Groups[0].ID)
	assert.Equal(t, "Admins", user.Groups.Groups[0].DisplayName)

	assert.True(t, hasPendingUpgrade(user))
	assert.Equal(t, "Full platform", requestedUserType(user))
}

// Synthetic: a user with null lastActive and no upgrade request; no live
// account showed this.
func TestUserWithoutOptionalValues(t *testing.T) {
	var user apiUser
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "1002",
		"email": "never@example.com",
		"lastActive": null,
		"pendingUpgradeRequest": null,
		"groups": {"groups": []}
	}`), &user))

	// A user that has never signed in must report no last-active time at all,
	// not the epoch, or a dormancy check would treat them as active in 1970.
	assert.Nil(t, user.LastActive.Time())
	assert.False(t, hasPendingUpgrade(user))
	assert.Equal(t, "", requestedUserType(user))
	assert.Empty(t, user.Groups.Groups)
}

// Synthetic: a domain record shaped after the userManagement query; no live
// account showed this.
func TestAuthDomainDecode(t *testing.T) {
	var page apiAuthDomainsPage
	require.NoError(t, json.Unmarshal([]byte(`{
		"nextCursor": "cursor-2",
		"totalCount": 3,
		"authenticationDomains": [
			{"id": "d1", "name": "SSO domain", "provisioningType": "SCIM", "users": {"nextCursor": "", "totalCount": 1, "users": [`+userPayload+`]}},
			{"id": "d2", "name": "Manual domain", "provisioningType": "MANUAL", "users": {"users": []}}
		]
	}`), &page))

	assert.Equal(t, "cursor-2", page.NextCursor)
	require.Len(t, page.AuthenticationDomains, 2)

	assert.Equal(t, "SCIM", page.AuthenticationDomains[0].ProvisioningType)
	assert.True(t, isScimProvisioning(page.AuthenticationDomains[0].ProvisioningType))
	require.Len(t, page.AuthenticationDomains[0].Users.Users, 1)

	assert.Equal(t, "MANUAL", page.AuthenticationDomains[1].ProvisioningType)
	assert.False(t, isScimProvisioning(page.AuthenticationDomains[1].ProvisioningType))
}

// Synthetic: a domain record shaped after the customerAdministration query; no
// live account showed this.
func TestAdminAuthDomainDecode(t *testing.T) {
	var page apiAdminAuthDomainsPage
	require.NoError(t, json.Unmarshal([]byte(`{
		"nextCursor": "",
		"items": [
			{"id": "d1", "name": "SSO domain", "authenticationType": "SAML_SSO", "provisioningType": "SCIM", "organizationId": "org-1"},
			{"id": "d2", "name": "Password domain", "authenticationType": "PASSWORD", "provisioningType": "MANUAL", "organizationId": "org-1"}
		]
	}`), &page))

	require.Len(t, page.Items, 2)
	// A mistyped tag here makes ssoEnabled read false on a domain that enforces
	// single sign-on, which is the exact reading an audit is meant to catch.
	assert.Equal(t, "SAML_SSO", string(page.Items[0].AuthenticationType))
	assert.True(t, isSSOAuthentication(string(page.Items[0].AuthenticationType)))
	assert.Equal(t, "PASSWORD", string(page.Items[1].AuthenticationType))
	assert.False(t, isSSOAuthentication(string(page.Items[1].AuthenticationType)))
	assert.True(t, isPasswordAuthentication(string(page.Items[1].AuthenticationType)))
}

// Synthetic: one ingest key and one user key shaped after the keySearch query;
// no live account showed this.
func TestAPIKeyDecode(t *testing.T) {
	var page apiKeySearchPage
	require.NoError(t, json.Unmarshal([]byte(`{
		"nextCursor": "",
		"count": 2,
		"keys": [
			{"id": "k1", "name": "prod license", "notes": "infra", "type": "INGEST", "ingestType": "LICENSE", "createdAt": 1709288430, "accountId": 1234567},
			{"id": "k2", "name": "ada's key", "type": "USER", "createdAt": 0, "accountId": 1234567, "userId": 1001}
		]
	}`), &page))

	require.Len(t, page.Keys, 2)

	ingest := page.Keys[0]
	assert.Equal(t, "INGEST", ingest.Type)
	assert.Equal(t, "LICENSE", ingest.IngestType)
	assert.Equal(t, 1234567, ingest.AccountID)
	assert.Equal(t, 0, ingest.UserID, "an ingest key has no owner")
	require.NotNil(t, ingest.CreatedAt.Time())
	assert.Equal(t, int64(1709288430), ingest.CreatedAt.Time().Unix())

	user := page.Keys[1]
	assert.Equal(t, "USER", user.Type)
	assert.Equal(t, "", user.IngestType, "a user key has no ingest subtype")
	assert.Equal(t, 1001, user.UserID)
	// The original account keys predate key management and carry no creation
	// time. Reporting 1970 would make them the oldest credentials in the estate
	// and drown a rotation report in false findings.
	assert.Nil(t, user.CreatedAt.Time())
}

// Synthetic: a NRQL condition shaped after the SDK type; no live account showed
// this.
func TestAlertConditionDecode(t *testing.T) {
	var page apiAlertConditionsPage
	require.NoError(t, json.Unmarshal([]byte(`{
		"nextCursor": "",
		"totalCount": 1,
		"nrqlConditions": [{
			"id": "c1",
			"name": "High error rate",
			"description": "watches errors",
			"enabled": false,
			"type": "STATIC",
			"policyId": "p1",
			"runbookUrl": "https://runbook.example.com",
			"violationTimeLimitSeconds": 86400,
			"nrql": {"query": "SELECT count(*) FROM TransactionError"},
			"terms": [{"operator":"ABOVE","priority":"CRITICAL","threshold":5.5,"thresholdDuration":600,"thresholdOccurrences":"ALL"}]
		}]
	}`), &page))

	require.Len(t, page.NrqlConditions, 1)
	condition := page.NrqlConditions[0]
	// A disabled condition still appears under its policy while watching
	// nothing, so this tag decides whether alerting coverage is real.
	assert.False(t, condition.Enabled)
	assert.Equal(t, "p1", condition.PolicyID)
	assert.Equal(t, "SELECT count(*) FROM TransactionError", condition.Nrql.Query)
	assert.Equal(t, 86400, condition.ViolationTimeLimitSeconds)
	require.Len(t, condition.Terms, 1)
	require.NotNil(t, condition.Terms[0].Threshold)
	assert.Equal(t, 5.5, *condition.Terms[0].Threshold)
	assert.Equal(t, "CRITICAL", string(condition.Terms[0].Priority))
}

// Synthetic: destinations shaped after the aiNotifications query; no live
// account showed this.
func TestNotificationDestinationDecode(t *testing.T) {
	var page apiNotificationDestinationsPage
	require.NoError(t, json.Unmarshal([]byte(`{
		"nextCursor": "",
		"totalCount": 2,
		"entities": [
			{"id":"d1","name":"ops webhook","type":"WEBHOOK","active":true,"status":"DEFAULT","isUserAuthenticated":true,"createdAt":"2024-01-02T03:04:05Z","updatedAt":"2024-02-02T03:04:05Z","lastSent":"2024-03-02T03:04:05Z","accountId":1234567},
			{"id":"d2","name":"never used","type":"EMAIL","active":false,"status":"DRAFT","isUserAuthenticated":false,"createdAt":"2020-01-02T03:04:05Z","updatedAt":"2020-01-02T03:04:05Z","lastSent":null,"accountId":1234567}
		]
	}`), &page))

	require.Len(t, page.Entities, 2)
	assert.True(t, page.Entities[0].Active)
	assert.True(t, page.Entities[0].IsUserAuthenticated)
	require.NotNil(t, page.Entities[0].LastSent.Time())

	assert.False(t, page.Entities[1].Active)
	// A destination that has never delivered anything must report no last-sent
	// time, not the epoch, or "configured but never proven" is unfindable.
	assert.Nil(t, page.Entities[1].LastSent.Time())
	assert.Equal(t, "DRAFT", page.Entities[1].Status)
}

// Synthetic: a channel shaped after the aiNotifications query; no live account
// showed this.
func TestNotificationChannelDecode(t *testing.T) {
	var page apiNotificationChannelsPage
	require.NoError(t, json.Unmarshal([]byte(`{
		"entities": [{"id":"c1","name":"pager","type":"PAGERDUTY_ACCOUNT_INTEGRATION","product":"IINT","active":true,"status":"DEFAULT","createdAt":"2024-01-02T03:04:05Z","updatedAt":"2024-01-03T03:04:05Z","destinationId":"d1","accountId":1234567}]
	}`), &page))

	require.Len(t, page.Entities, 1)
	assert.Equal(t, "d1", page.Entities[0].DestinationID)
	assert.Equal(t, "IINT", page.Entities[0].Product)
	assert.True(t, page.Entities[0].Active)
}

// Synthetic: drop rules shaped after the nrqlDropRules query; no live account
// showed this.
func TestDropRuleDecode(t *testing.T) {
	var list apiDropRulesList
	require.NoError(t, json.Unmarshal([]byte(`{
		"error": null,
		"rules": [{
			"id": "r1",
			"action": "DROP_DATA",
			"nrql": "SELECT * FROM Log WHERE service = 'auth'",
			"description": "noise",
			"source": "NerdGraph",
			"createdAt": "2024-01-02T03:04:05Z",
			"accountId": 1234567,
			"createdBy": 1001,
			"creator": {"id": 1001, "name": "Ada Lovelace", "email": "ada@example.com"}
		}]
	}`), &list))

	require.Len(t, list.Rules, 1)
	rule := list.Rules[0]
	assert.Equal(t, "DROP_DATA", string(rule.Action))
	assert.Equal(t, "SELECT * FROM Log WHERE service = 'auth'", rule.NRQL)
	assert.Equal(t, "1001", dropRuleCreatorID(rule))
	assert.False(t, dropRulesErrorIsSet(list.Error))

	// The embedded SDK record types CreatedAt as an unparsed nrtime.DateTime
	// string. This asserts the shadowing nrTime field is the one that decoded,
	// because only it yields a real time.
	require.NotNil(t, rule.CreatedAt.Time())
	assert.Equal(t, 2024, rule.CreatedAt.Time().Year())
}

// The shadowed timestamp has to keep null null. If the embedded SDK field ever
// won instead, an absent creation time would stop being expressible and a rule
// with none would read as a real date.
//
// Synthetic: a drop rule with a null createdAt; no live account showed this.
func TestDropRuleAbsentCreatedAtStaysNull(t *testing.T) {
	var list apiDropRulesList
	require.NoError(t, json.Unmarshal([]byte(`{
		"rules": [{"id": "r1", "action": "DROP_DATA", "nrql": "SELECT *", "createdAt": null}]
	}`), &list))

	require.Len(t, list.Rules, 1)
	assert.Nil(t, list.Rules[0].CreatedAt.Time())
	assert.True(t, list.Rules[0].CreatedAt.IsZero())
}

// Synthetic: live and deleted retention rules; no live account showed this.
func TestRetentionRuleDecode(t *testing.T) {
	var resp struct {
		Rules []apiRetentionRule `json:"eventRetentionRules"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{
		"eventRetentionRules": [
			{"id":"1","namespace":"Log","retentionInDays":30,"createdAt":"2024-01-02T03:04:05Z","createdById":"1001","deletedAt":null,"deletedById":null},
			{"id":"2","namespace":"Log","retentionInDays":8,"createdAt":"2023-01-02T03:04:05Z","createdById":"1001","deletedAt":"2024-01-01T00:00:00Z","deletedById":"1002"}
		]
	}`), &resp))

	require.Len(t, resp.Rules, 2)

	// New Relic returns deleted rules alongside live ones. A deleted rule's
	// window is no longer applied, so counting it as in force would report an
	// account as retaining data it has already aged out.
	assert.True(t, isRetentionRuleActive(resp.Rules[0]))
	assert.Nil(t, resp.Rules[0].DeletedAt.Time())
	assert.Equal(t, 30, resp.Rules[0].RetentionInDays)

	assert.False(t, isRetentionRuleActive(resp.Rules[1]))
	require.NotNil(t, resp.Rules[1].DeletedAt.Time())
	assert.Equal(t, "1002", resp.Rules[1].DeletedByID)
}

// Synthetic: an account grant and an organization grant shaped after the SDK
// type; no live account showed this.
func TestGrantedRoleDecode(t *testing.T) {
	var page apiGrantedRolesPage
	require.NoError(t, json.Unmarshal([]byte(`{
		"nextCursor": "",
		"totalCount": 2,
		"roles": [
			{"id":"a1","name":"admin","displayName":"Administrator","type":"STANDARD","roleId":99999,"accountId":1234567,"organizationId":null,"groupId":"g1"},
			{"id":"a2","name":"org_admin","displayName":"Organization admin","type":"CUSTOM","roleId":88888,"accountId":0,"organizationId":"org-1","groupId":null}
		]
	}`), &page))

	require.Len(t, page.Roles, 2)
	assert.False(t, isOrganizationWideGrant(page.Roles[0]))
	assert.True(t, isOrganizationWideGrant(page.Roles[1]))
	assert.Equal(t, 99999, page.Roles[0].RoleId)
}

// -----------------------------------------------------------------------------
// secret handling
// -----------------------------------------------------------------------------

// The keystring is the one secret a New Relic key carries. The guarantee that
// it never reaches a user rests on it never being asked for, so the query text
// is asserted directly.
//
// Synthetic: the query text itself; no live account showed this.
func TestAPIKeysQueryNeverAsksForTheKeystring(t *testing.T) {
	for _, forbidden := range []string{"\nkey\n", " key\n", "keyString", "\n        key"} {
		assert.NotContains(t, apiKeysQuery, forbidden,
			"the API key query must not select the keystring")
	}
	assert.Contains(t, apiKeysQuery, "ingestType")
	assert.Contains(t, apiKeysQuery, "createdAt")
}

// A destination's credentials live in its auth block and its properties, and a
// webhook URL routinely carries a token in its path. The channels query
// requests none of them. The destinations query selects the auth block for its
// method alone and the properties for the endpoint host alone; both decode
// through credentialReducer types, which TestNoDecodeTargetCarriesCredentialFields
// pins.
//
// Synthetic: the query text itself; no live account showed this.
func TestNotificationQueriesNeverAskForCredentials(t *testing.T) {
	for _, forbidden := range []string{"auth ", "auth{", "auth {", "properties", "secureUrl"} {
		assert.NotContains(t, notificationChannelsQuery, forbidden)
	}

	assert.NotContains(t, notificationDestinationsQuery, "secureUrl")
	authStart := strings.Index(notificationDestinationsQuery, "auth {")
	require.GreaterOrEqual(t, authStart, 0)
	authBlock := notificationDestinationsQuery[authStart:]
	authBlock = authBlock[:strings.Index(authBlock, "\n        }")]
	// Every selection inside the auth block is authType, so neither a user
	// name, a token prefix, an OAuth client nor a header can be requested.
	for _, sel := range regexp.MustCompile(`\{\s*([a-zA-Z]+)\s*\}`).FindAllStringSubmatch(authBlock, -1) {
		assert.Equal(t, "authType", sel[1], "the destination auth block may select authType only")
	}
	for _, forbidden := range []string{"user", "prefix", "customHeaders", "clientId", "accessTokenUrl", "token "} {
		assert.NotContains(t, authBlock, forbidden)
	}
}

// allQueries is every query this provider sends. Listing them here rather than
// naming three by hand means a query added later is swept by construction.
func allQueries() map[string]string {
	return map[string]string{
		"accounts":                 accountsQuery,
		"organization":             organizationQuery,
		"authDomainsWithUsers":     authDomainsWithUsersQuery,
		"domainUsersPage":          domainUsersPageQuery,
		"adminAuthDomains":         adminAuthDomainsQuery,
		"groupsWithGrants":         groupsWithGrantsQuery,
		"domainGroupsPage":         domainGroupsPageQuery,
		"roles":                    rolesQuery,
		"apiKeys":                  apiKeysQuery,
		"alertPolicies":            alertPoliciesQuery,
		"alertConditions":          alertConditionsQuery,
		"notificationDestinations": notificationDestinationsQuery,
		"notificationChannels":     notificationChannelsQuery,
		"dropRules":                dropRulesQuery,
		"retentionRules":           retentionRulesQuery,
		"workflows":                workflowsQuery,
		"syntheticMonitors":        syntheticMonitorsQuery,
		"secureCredentials":        secureCredentialsQuery,
		"obfuscationRules":         obfuscationRulesQuery,
		"obfuscationExpressions":   obfuscationExpressionsQuery,
	}
}

// No query anywhere in this provider may select credential-bearing fields. The
// official client's own queries select every one of these, which is exactly why
// this provider keeps its own query text for keys and notifications, so the
// sweep covers all queries rather than only the three that are tempting.
//
// Synthetic: the query text itself; no live account showed this.
func TestNoQueryAsksForCredentialMaterial(t *testing.T) {
	forbidden := []string{"keyString", "secureUrl", "properties", "auth {", "auth{", "auth "}
	// The destinations query selects auth and properties through reducing
	// decoders; TestNotificationQueriesNeverAskForCredentials narrows what it
	// may select from them.
	reduced := map[string]bool{"properties": true, "auth {": true, "auth{": true, "auth ": true}

	for name, query := range allQueries() {
		for _, term := range forbidden {
			if name == "notificationDestinations" && reduced[term] {
				continue
			}
			assert.NotContains(t, query, term,
				"the %s query must not select credential material (%q)", name, term)
		}
		// `key` needs word-boundary care: `keySearch` and `apiKeys` are fine,
		// a bare `key` selection is not.
		for _, term := range []string{"\nkey\n", " key\n", "\tkey\n"} {
			assert.NotContains(t, query, term,
				"the %s query must not select a bare keystring", name)
		}
	}
}

// secretBearingJSONTags are the wire names New Relic returns credential
// material under. A decode target carrying any of them would capture the secret
// into memory even if the mapping never emitted it.
var secretBearingJSONTags = map[string]string{
	"key":         "the keystring of an API or ingest key",
	"keystring":   "the keystring of an API or ingest key",
	"auth":        "a notification destination's credentials",
	"properties":  "a notification property value, which carries webhook URL paths unmasked",
	"secureurl":   "a notification destination's signed URL",
	"password":    "a password",
	"token":       "a bearer or webhook token",
	"secret":      "a secret",
	"credentials": "credentials",
}

// notCredentialFields are fields whose wire name collides with a
// credential-bearing one but which carry something else. Each entry names the
// exact Go field, so a new field of the same wire name is still caught.
var notCredentialFields = map[string]bool{
	// An entity tag is a key/values pair such as publicLocation: [AWS_US_EAST_1].
	"resources.apiEntityTag.Key": true,
}

// jsonTagsOf walks a struct type, following embedded structs, slices and
// pointers, and collects every json tag name it would decode.
//
// A field whose type is a credentialReducer is left out: it reads a
// credential-bearing wire field and keeps one non-secret fact about it, which
// TestNoSecretMaterialSurvivesDecoding proves for each reducer.
func jsonTagsOf(t reflect.Type, seen map[reflect.Type]bool, out map[string]string) {
	for t.Kind() == reflect.Ptr || t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
		t = t.Elem()
	}
	if reflect.PointerTo(t).Implements(reflect.TypeFor[credentialReducer]()) {
		return
	}
	if t.Kind() != reflect.Struct || seen[t] {
		return
	}
	seen[t] = true

	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if reflect.PointerTo(field.Type).Implements(reflect.TypeFor[credentialReducer]()) {
			continue
		}
		if name != "" && name != "-" {
			out[strings.ToLower(name)] = t.String() + "." + field.Name
		}
		jsonTagsOf(field.Type, seen, out)
	}
}

// Every type this provider decodes into is walked for credential-bearing
// fields. This is what stops the three local record types being "completed"
// back to the SDK's: swapping apiKey for apiaccess.APIAccessKey, or
// apiNotificationDestination for notifications.AiNotificationsDestination,
// reintroduces a `key` / `auth` / `properties` / `secureUrl` field and fails
// here with the field named.
func TestNoDecodeTargetCarriesCredentialFields(t *testing.T) {
	targets := map[string]any{
		"apiAccount":                 apiAccount{},
		"apiOrganization":            apiOrganization{},
		"apiUser":                    apiUser{},
		"apiUsersPage":               apiUsersPage{},
		"apiAuthDomainsPage":         apiAuthDomainsPage{},
		"apiAdminAuthDomainsPage":    apiAdminAuthDomainsPage{},
		"apiGrantedRolesPage":        apiGrantedRolesPage{},
		"apiGroupsPage":              apiGroupsPage{},
		"apiGrantAuthDomainsPage":    apiGrantAuthDomainsPage{},
		"apiRolesPage":               apiRolesPage{},
		"apiKeySearchPage":           apiKeySearchPage{},
		"apiAlertPoliciesPage":       apiAlertPoliciesPage{},
		"apiAlertConditionsPage":     apiAlertConditionsPage{},
		"apiNotificationDestination": apiNotificationDestination{},
		"apiNotificationChannel":     apiNotificationChannel{},
		"apiDropRulesList":           apiDropRulesList{},
		"apiRetentionRule":           apiRetentionRule{},
		"apiWorkflowsPage":           apiWorkflowsPage{},
		"apiSyntheticMonitor":        apiSyntheticMonitor{},
		"apiSecureCredential":        apiSecureCredential{},
		"apiObfuscationRule":         apiObfuscationRule{},
		"apiObfuscationExpression":   apiObfuscationExpression{},
	}

	for name, target := range targets {
		t.Run(name, func(t *testing.T) {
			tags := map[string]string{}
			jsonTagsOf(reflect.TypeOf(target), map[reflect.Type]bool{}, tags)

			for tag, why := range secretBearingJSONTags {
				if where, found := tags[tag]; found && !notCredentialFields[where] {
					t.Errorf("%s decodes a credential-bearing field %q (%s) at %s;"+
						" this provider must not model %s", name, tag, where, tag, why)
				}
			}
		})
	}
}

// The re-marshal sweep: feed every record type a payload that carries secret
// material in the fields New Relic would return it in, then prove none of it
// survives into the decoded struct. A struct tag added by accident later would
// fail this.
func TestNoSecretMaterialSurvivesDecoding(t *testing.T) {
	const secret = "NRAK-SUPER-SECRET-KEYSTRING"

	cases := []struct {
		name    string
		payload string
		target  func() any
	}{
		{
			name: "api key",
			payload: `{"keys":[{
				"id":"k1","name":"prod","type":"INGEST","ingestType":"LICENSE","createdAt":1709288430,
				"key":"` + secret + `","keyString":"` + secret + `"
			}]}`,
			target: func() any { return &apiKeySearchPage{} },
		},
		{
			name: "notification destination",
			payload: `{"entities":[{
				"id":"d1","name":"webhook","type":"WEBHOOK","active":true,"status":"DEFAULT",
				"auth":{"authType":"TOKEN","token":"` + secret + `"},
				"secureUrl":{"prefix":"https://hooks.example.com/` + secret + `"},
				"properties":[{"key":"url","value":"https://hooks.example.com/` + secret + `"}]
			}]}`,
			target: func() any { return &apiNotificationDestinationsPage{} },
		},
		{
			name: "notification channel",
			payload: `{"entities":[{
				"id":"c1","name":"pager","type":"WEBHOOK","product":"IINT","active":true,
				"properties":[{"key":"payload","value":"` + secret + `"}]
			}]}`,
			target: func() any { return &apiNotificationChannelsPage{} },
		},
		{
			name: "user",
			payload: `{"id":"1","email":"ada@example.com","password":"` + secret + `",
				"apiKey":"` + secret + `"}`,
			target: func() any { return &apiUser{} },
		},

		// The remaining record types carry no credential in New Relic's schema,
		// but they are swept anyway: each now decodes into a vendor-maintained
		// struct, so a field added upstream lands here without this repository
		// changing a line. That is the case this sweep exists to catch.
		{
			name: "auth domains with users",
			payload: `{"authenticationDomains":[{"id":"d1","name":"d","provisioningType":"SCIM",
				"users":{"users":[{"id":"1","password":"` + secret + `","key":"` + secret + `"}]}}]}`,
			target: func() any { return &apiAuthDomainsPage{} },
		},
		{
			name: "admin auth domains",
			payload: `{"items":[{"id":"d1","name":"d","authenticationType":"SAML_SSO",
				"provisioningType":"SCIM","organizationId":"o1","secret":"` + secret + `"}]}`,
			target: func() any { return &apiAdminAuthDomainsPage{} },
		},
		{
			name: "granted roles",
			payload: `{"roles":[{"id":"a1","name":"admin","roleId":1,"accountId":2,
				"groupId":"g1","credentials":"` + secret + `"}]}`,
			target: func() any { return &apiGrantedRolesPage{} },
		},
		{
			name: "roles",
			payload: `{"roles":[{"id":"r1","name":"admin","type":"STANDARD","scope":"ACCOUNT",
				"key":"` + secret + `"}]}`,
			target: func() any { return &apiRolesPage{} },
		},
		{
			name: "groups with grants",
			payload: `{"authenticationDomains":[{"id":"d1","groups":{"groups":[
				{"id":"g1","displayName":"Admins","token":"` + secret + `"}]}}]}`,
			target: func() any { return &apiGrantAuthDomainsPage{} },
		},
		{
			name: "alert policies",
			payload: `{"policies":[{"id":"p1","name":"p","incidentPreference":"PER_POLICY",
				"secret":"` + secret + `"}]}`,
			target: func() any { return &apiAlertPoliciesPage{} },
		},
		{
			name: "alert conditions",
			payload: `{"nrqlConditions":[{"id":"c1","name":"c","policyId":"p1",
				"nrql":{"query":"SELECT 1"},"token":"` + secret + `"}]}`,
			target: func() any { return &apiAlertConditionsPage{} },
		},
		{
			name: "drop rules",
			payload: `{"rules":[{"id":"r1","action":"DROP_DATA","nrql":"SELECT *",
				"creator":{"id":1,"email":"a@example.com"},"key":"` + secret + `"}]}`,
			target: func() any { return &apiDropRulesList{} },
		},
		{
			name: "retention rules",
			payload: `{"id":"r1","namespace":"Log","retentionInDays":30,
				"secret":"` + secret + `"}`,
			target: func() any { return &apiRetentionRule{} },
		},
		{
			// Synthetic: from https://docs.newrelic.com/docs/apis/nerdgraph/examples/nerdgraph-synthetics-tutorial/
			// with a value field added that the API never returns.
			name: "secure credential",
			payload: `{"guid":"MXxTWU5USHxTRUNVUkVfQ1JFRHxBUElfS0VZ","name":"API_KEY",
				"description":"d","value":"` + secret + `"}`,
			target: func() any { return &apiSecureCredential{} },
		},
		{
			name: "workflow",
			payload: `{"entities":[{"id":"w1","name":"wf","workflowEnabled":true,
				"destinationConfigurations":[{"channelId":"c1","name":"hook","type":"WEBHOOK","token":"` + secret + `"}]}]}`,
			target: func() any { return &apiWorkflowsPage{} },
		},
		{
			name:    "accounts",
			payload: `{"id":1,"name":"acct","key":"` + secret + `"}`,
			target:  func() any { return &apiAccount{} },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := tc.target()
			require.NoError(t, json.Unmarshal([]byte(tc.payload), target))

			roundTripped, err := json.Marshal(target)
			require.NoError(t, err)
			assert.NotContains(t, string(roundTripped), secret,
				"no field of %s may carry key material", tc.name)
		})
	}
}
