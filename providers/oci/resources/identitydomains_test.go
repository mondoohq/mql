// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"
	"time"

	"github.com/oracle/oci-go-sdk/v65/identitydomains"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestOciScimNextIndex(t *testing.T) {
	tests := []struct {
		name       string
		startIndex int
		returned   int
		total      *int
		wantNext   int
		wantMore   bool
	}{
		// SCIM indexes are 1-based, so the second page of a 200-item page
		// size starts at 201, not 200.
		{"first full page of many", 1, ociScimPageSize, new(500), ociScimPageSize + 1, true},
		{"second full page of many", 201, ociScimPageSize, new(500), 401, true},

		// next > total ends the loop.
		{"last partial page", 401, 100, new(500), 0, false},
		{"exactly consumed", 1, 200, new(200), 0, false},

		// The guard that matters: an empty page always terminates. A service
		// reporting a total larger than it will actually return would
		// otherwise spin forever.
		{"empty page with a larger total", 201, 0, new(10000), 0, false},
		{"empty page with no total", 1, 0, nil, 0, false},
		{"empty first page", 1, 0, new(0), 0, false},

		// With no total reported, only a full page implies more to come.
		{"no total, full page", 1, ociScimPageSize, nil, ociScimPageSize + 1, true},
		{"no total, short page", 1, 5, nil, 0, false},

		// A single item in a single-item collection must not loop.
		{"one of one", 1, 1, new(1), 0, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			next, more := ociScimNextIndex(tt.startIndex, tt.returned, tt.total, ociScimPageSize)
			assert.Equal(t, tt.wantMore, more, "more")
			if tt.wantMore {
				assert.Equal(t, tt.wantNext, next, "next")
			}
		})
	}
}

// TestOciScimNextIndexHonorsPageSize pins the short-page heuristic to the
// pageSize argument rather than the package constant, which is the whole reason
// it is passed in.
func TestOciScimNextIndexHonorsPageSize(t *testing.T) {
	// 50 returned against a page size of 50 is a full page: more may follow.
	next, more := ociScimNextIndex(1, 50, nil, 50)
	assert.True(t, more)
	assert.Equal(t, 51, next)

	// The same 50 against a page size of 200 is a short page: the collection
	// is exhausted. Reading the constant instead of the argument would get
	// this wrong.
	_, more = ociScimNextIndex(1, 50, nil, 200)
	assert.False(t, more)
}

// TestOciScimNextIndexTerminates walks the loop the way the listers do and
// asserts it both terminates and visits every item exactly once.
func TestOciScimNextIndexTerminates(t *testing.T) {
	for _, total := range []int{0, 1, 199, 200, 201, 999, 1000} {
		t.Run(map[bool]string{true: "many", false: "few"}[total > 200], func(t *testing.T) {
			startIndex := 1
			seen := 0
			for iterations := 0; ; iterations++ {
				if iterations > 100 {
					t.Fatalf("pagination did not terminate for total=%d", total)
				}

				remaining := total - seen
				returned := min(remaining, ociScimPageSize)
				seen += returned

				next, more := ociScimNextIndex(startIndex, returned, &total, ociScimPageSize)
				if !more {
					break
				}
				startIndex = next
			}
			assert.Equal(t, total, seen, "every item visited exactly once for total=%d", total)
		})
	}
}

func TestOciPrimaryEmail(t *testing.T) {
	t.Run("no emails", func(t *testing.T) {
		value, verified := ociPrimaryEmail(nil)
		assert.Empty(t, value)
		assert.False(t, verified)
	})

	t.Run("picks the primary, not the first", func(t *testing.T) {
		value, verified := ociPrimaryEmail([]identitydomains.UserEmails{
			{Value: new("alt@example.com"), Verified: new(true)},
			{Value: new("primary@example.com"), Primary: new(true), Verified: new(true)},
		})
		assert.Equal(t, "primary@example.com", value)
		assert.True(t, verified)
	})

	t.Run("falls back to the first when none is primary", func(t *testing.T) {
		value, verified := ociPrimaryEmail([]identitydomains.UserEmails{
			{Value: new("only@example.com"), Verified: new(false)},
		})
		assert.Equal(t, "only@example.com", value)
		assert.False(t, verified)
	})

	t.Run("an unverified primary reports unverified", func(t *testing.T) {
		// The verified flag has to follow the address that was selected,
		// not the first verified address in the list.
		value, verified := ociPrimaryEmail([]identitydomains.UserEmails{
			{Value: new("alt@example.com"), Verified: new(true)},
			{Value: new("primary@example.com"), Primary: new(true)},
		})
		assert.Equal(t, "primary@example.com", value)
		assert.False(t, verified)
	})
}

func TestOciAppCryptoArgs(t *testing.T) {
	t.Run("SAML app", func(t *testing.T) {
		// Synthetic: a SAML service provider app encrypting with 3DES and RSA-v1.5.
		app := &identitydomains.App{
			IdTokenEncAlgo: new("A128GCM"),
			UrnIetfParamsScimSchemasOracleIdcsExtensionSamlServiceProviderApp: &identitydomains.AppExtensionSamlServiceProviderApp{
				EncryptAssertion:       new(true),
				EncryptionAlgorithm:    identitydomains.AppExtensionSamlServiceProviderAppEncryptionAlgorithm3des,
				KeyEncryptionAlgorithm: identitydomains.AppExtensionSamlServiceProviderAppKeyEncryptionAlgorithmV15,
			},
		}
		args := ociAppCryptoArgs(app)
		assert.Equal(t, "A128GCM", args["idTokenEncryptionAlgorithm"].Value)
		assert.Equal(t, true, args["samlEncryptAssertion"].Value)
		assert.Equal(t, "3DES", args["samlEncryptionAlgorithm"].Value)
		assert.Equal(t, "RSA-v1.5", args["samlKeyEncryptionAlgorithm"].Value)
	})

	t.Run("app without the SAML extension", func(t *testing.T) {
		// Synthetic: an OAuth-only app carries no SAML extension.
		args := ociAppCryptoArgs(&identitydomains.App{})
		assert.Nil(t, args["idTokenEncryptionAlgorithm"].Value)
		assert.Nil(t, args["samlEncryptAssertion"].Value)
		assert.Nil(t, args["samlEncryptionAlgorithm"].Value)
		assert.Nil(t, args["samlKeyEncryptionAlgorithm"].Value)
	})

	t.Run("SAML app without encryption algorithms", func(t *testing.T) {
		// Synthetic: a SAML app that leaves both algorithms unset.
		args := ociAppCryptoArgs(&identitydomains.App{
			UrnIetfParamsScimSchemasOracleIdcsExtensionSamlServiceProviderApp: &identitydomains.AppExtensionSamlServiceProviderApp{},
		})
		assert.Nil(t, args["samlEncryptionAlgorithm"].Value)
		assert.Nil(t, args["samlKeyEncryptionAlgorithm"].Value)
	})
}

func TestOciAppOAuthArgs(t *testing.T) {
	t.Run("confidential client", func(t *testing.T) {
		// Synthetic: a confidential OAuth client trusted for the whole account,
		// holding an administrator role; no target showed this.
		created := "2026-03-04T05:06:07.000Z"
		args := ociAppOAuthArgs(&identitydomains.App{
			Meta:                   &identitydomains.Meta{Created: &created},
			ClientSecret:           new("not-to-be-exposed"),
			LoginMechanism:         identitydomains.AppLoginMechanismOidc,
			RedirectUris:           []string{"https://app.example.com/callback", "http://localhost:8080/*"},
			AllUrlSchemesAllowed:   new(true),
			PostLogoutRedirectUris: []string{"https://app.example.com/bye"},
			LogoutUri:              new("https://app.example.com/logout"),
			TrustScope:             identitydomains.AppTrustScopeAccount,
			AllowedScopes: []identitydomains.AppAllowedScopes{
				{Fqs: new("https://api.example.com/read")},
				{},
			},
			Scopes: []identitydomains.AppScopes{
				{Value: new("/read"), Fqs: new("https://api.example.com/read"), RequiresConsent: new(false)},
				{Value: new("/write")},
			},
			GrantedAppRoles: []identitydomains.AppGrantedAppRoles{{
				Value:     new("role1"),
				Display:   new("Identity Domain Administrator"),
				AppId:     new("IDCSAppId"),
				AppName:   new("IDCS Application"),
				AdminRole: new(true),
				Type:      identitydomains.AppGrantedAppRolesTypeDirect,
			}, {Value: new("role2")}},
			BypassConsent:      new(false),
			AccessTokenExpiry:  new(3600),
			RefreshTokenExpiry: new(604800),
			ClientIPChecking:   identitydomains.AppClientIPCheckingWhitelisted,
		})

		assert.Equal(t, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), args["createdAt"].Value.(*time.Time).UTC())
		assert.Equal(t, "OIDC", args["loginMechanism"].Value)
		assert.Equal(t, []any{"https://app.example.com/callback", "http://localhost:8080/*"}, args["redirectUris"].Value)
		assert.Equal(t, true, args["allUrlSchemesAllowed"].Value)
		assert.Equal(t, []any{"https://app.example.com/bye"}, args["postLogoutRedirectUris"].Value)
		assert.Equal(t, "https://app.example.com/logout", args["logoutUri"].Value)
		assert.Equal(t, "Account", args["trustScope"].Value)
		assert.Equal(t, []any{"https://api.example.com/read"}, args["allowedScopes"].Value, "an entry without a scope is dropped")
		assert.Equal(t, []any{
			map[string]any{"value": "/read", "fqs": "https://api.example.com/read", "displayName": nil, "description": nil, "requiresConsent": false},
			map[string]any{"value": "/write", "fqs": nil, "displayName": nil, "description": nil, "requiresConsent": nil},
		}, args["scopes"].Value, "an unreported requiresConsent is null, not false")
		assert.Equal(t, []any{
			map[string]any{"id": "role1", "name": "Identity Domain Administrator", "appId": "IDCSAppId", "appName": "IDCS Application", "adminRole": true, "type": "direct"},
			map[string]any{"id": "role2", "name": nil, "appId": nil, "appName": nil, "adminRole": nil, "type": nil},
		}, args["grantedAppRoles"].Value, "an unreported adminRole is null, not false")
		assert.Equal(t, false, args["bypassConsent"].Value)
		assert.Equal(t, int64(3600), args["accessTokenExpirySeconds"].Value)
		assert.Equal(t, int64(604800), args["refreshTokenExpirySeconds"].Value)
		assert.Equal(t, "whitelisted", args["clientIpChecking"].Value)

		// The secret must not reach any field, under any name.
		for name, arg := range args {
			assert.NotContains(t, fmt.Sprint(arg.Value), "not-to-be-exposed", name)
		}
	})

	t.Run("app reporting no OAuth settings", func(t *testing.T) {
		// Synthetic: an app that leaves every optional setting out; none of
		// them may read as false, zero or an empty string.
		args := ociAppOAuthArgs(&identitydomains.App{LogoutUri: new("")})
		for _, name := range []string{
			"createdAt", "loginMechanism", "allUrlSchemesAllowed", "logoutUri", "trustScope",
			"bypassConsent", "accessTokenExpirySeconds", "refreshTokenExpirySeconds", "clientIpChecking",
		} {
			assert.Nil(t, args[name].Value, name)
		}
		for _, name := range []string{"redirectUris", "postLogoutRedirectUris", "allowedScopes", "scopes", "grantedAppRoles"} {
			assert.Equal(t, []any{}, args[name].Value, name)
		}
	})
}

func TestOciAppNetworkPerimeterIDs(t *testing.T) {
	// Synthetic: a reference without a value names no perimeter and is dropped.
	ids := ociAppNetworkPerimeterIDs([]identitydomains.AppAppsNetworkPerimeters{
		{Value: new("np1")}, {}, {Value: new("")}, {Value: new("np2")},
	})
	assert.Equal(t, []string{"np1", "np2"}, ids)
	assert.Empty(t, ociAppNetworkPerimeterIDs(nil))
}

func TestOciAppCertificateValues(t *testing.T) {
	// Synthetic: the SDK types the value as an interface; only strings are certificates.
	var str any = "MIIB"
	var empty any = ""
	var number any = 42.0
	got := ociAppCertificateValues([]identitydomains.AppCertificates{
		{X509Base64Certificate: &str},
		{X509Base64Certificate: nil},
		{X509Base64Certificate: &empty},
		{X509Base64Certificate: &number},
	})
	assert.Equal(t, []string{"MIIB"}, got)
	assert.Empty(t, ociAppCertificateValues(nil))
}

func TestOciGroupUserMemberKeys(t *testing.T) {
	t.Run("no members", func(t *testing.T) {
		// Synthetic: a group listed without members; no target showed this.
		assert.Empty(t, ociGroupUserMemberKeys(nil))
	})

	t.Run("keeps both ids of each user, in the order returned", func(t *testing.T) {
		// Synthetic: a member list shaped after the SDK's GroupMembers; no
		// target showed this.
		keys := ociGroupUserMemberKeys([]identitydomains.GroupMembers{
			{Value: new("scim-bob"), Ocid: new("ocid1.user.oc1..bob"), Type: identitydomains.GroupMembersTypeUser},
			{Value: new("scim-alice"), Type: identitydomains.GroupMembersTypeUser},
		})
		assert.Equal(t, []ociGroupMemberKey{
			{id: "scim-bob", ocid: "ocid1.user.oc1..bob"},
			{id: "scim-alice"},
		}, keys)
	})

	t.Run("a member of another type is not a user", func(t *testing.T) {
		// Synthetic: the SDK enum names only User, but the field is a free
		// string on the wire; no target showed another type.
		keys := ociGroupUserMemberKeys([]identitydomains.GroupMembers{
			{Value: new("scim-app"), Type: identitydomains.GroupMembersTypeEnum("App")},
			{Value: new("scim-alice"), Type: identitydomains.GroupMembersTypeUser},
		})
		assert.Equal(t, []ociGroupMemberKey{{id: "scim-alice"}}, keys)
	})

	t.Run("a member with no type is a user, and the type is matched without case", func(t *testing.T) {
		// Synthetic: the schema declares User as the default type; no target
		// showed an absent or differently cased type.
		keys := ociGroupUserMemberKeys([]identitydomains.GroupMembers{
			{Value: new("scim-untyped")},
			{Value: new("scim-lower"), Type: identitydomains.GroupMembersTypeEnum("user")},
		})
		assert.Equal(t, []ociGroupMemberKey{{id: "scim-untyped"}, {id: "scim-lower"}}, keys)
	})

	t.Run("a member with neither id is dropped and a repeat is kept once", func(t *testing.T) {
		// Synthetic: nil pointers and a duplicated entry; no target showed
		// this.
		keys := ociGroupUserMemberKeys([]identitydomains.GroupMembers{
			{Type: identitydomains.GroupMembersTypeUser},
			{Value: new(""), Ocid: new(""), Type: identitydomains.GroupMembersTypeUser},
			{Value: new("scim-alice"), Type: identitydomains.GroupMembersTypeUser},
			{Value: new("scim-alice"), Type: identitydomains.GroupMembersTypeUser},
		})
		assert.Equal(t, []ociGroupMemberKey{{id: "scim-alice"}}, keys)
	})
}

func TestOciUsersFromList(t *testing.T) {
	user := func(id, ocid string) *mqlOciIdentityDomainUser {
		return &mqlOciIdentityDomainUser{
			Id:   plugin.TValue[string]{Data: id, State: plugin.StateIsSet},
			Ocid: plugin.TValue[string]{Data: ocid, State: plugin.StateIsSet},
		}
	}

	alice := user("scim-alice", "ocid1.user.oc1..alice")
	bob := user("scim-bob", "ocid1.user.oc1..bob")
	// A domain predating user OCIDs on memberships reports the SCIM id alone.
	legacy := user("scim-legacy", "")
	users := []any{alice, bob, legacy}

	t.Run("resolves members in member order, not list order", func(t *testing.T) {
		// Synthetic: no target showed this.
		got := ociUsersFromList(users, []ociGroupMemberKey{
			{id: "scim-bob", ocid: "ocid1.user.oc1..bob"},
			{id: "scim-alice", ocid: "ocid1.user.oc1..alice"},
		})
		assert.Equal(t, []any{bob, alice}, got)
	})

	t.Run("the OCID wins over a SCIM id naming another user", func(t *testing.T) {
		// Synthetic: contradictory ids on one member; no target showed this.
		got := ociUsersFromList(users, []ociGroupMemberKey{{id: "scim-alice", ocid: "ocid1.user.oc1..bob"}})
		assert.Equal(t, []any{bob}, got)
	})

	t.Run("falls back to the SCIM id", func(t *testing.T) {
		// Synthetic: a member without an OCID, and one whose OCID the user
		// list does not carry; no target showed this.
		got := ociUsersFromList(users, []ociGroupMemberKey{
			{id: "scim-legacy"},
			{id: "scim-alice", ocid: "ocid1.user.oc1..unknown"},
		})
		assert.Equal(t, []any{legacy, alice}, got)
	})

	t.Run("an empty OCID never matches a user that reports none", func(t *testing.T) {
		// Synthetic: without the guard every member lacking an OCID would
		// resolve to the legacy user; no target showed this.
		assert.Empty(t, ociUsersFromList(users, []ociGroupMemberKey{{id: "scim-missing"}}))
	})

	t.Run("a member the user list does not return is left out", func(t *testing.T) {
		// Synthetic: no target showed this.
		got := ociUsersFromList(users, []ociGroupMemberKey{
			{id: "scim-hidden", ocid: "ocid1.user.oc1..hidden"},
			{id: "scim-alice"},
		})
		assert.Equal(t, []any{alice}, got)
	})

	t.Run("a user named by two members is returned once", func(t *testing.T) {
		// Synthetic: one member by OCID and one by SCIM id; no target showed
		// this.
		got := ociUsersFromList(users, []ociGroupMemberKey{
			{ocid: "ocid1.user.oc1..alice"},
			{id: "scim-alice"},
		})
		assert.Equal(t, []any{alice}, got)
	})

	t.Run("entries of another type are skipped", func(t *testing.T) {
		// Synthetic: no target showed this.
		got := ociUsersFromList([]any{"garbage", alice}, []ociGroupMemberKey{{id: "scim-alice"}})
		assert.Equal(t, []any{alice}, got)
	})
}
