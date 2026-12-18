// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/okta/okta-sdk-golang/v6/okta"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

func TestResolveOktaResourceTarget(t *testing.T) {
	tests := []struct {
		name     string
		orn      string
		href     string
		wantType string
		wantID   string
	}{
		{
			name:     "group ORN",
			orn:      "orn:okta:directory:00o1a2b3c4:groups:00g5d6e7f8",
			wantType: "group",
			wantID:   "00g5d6e7f8",
		},
		{
			name:     "user ORN",
			orn:      "orn:okta:directory:00o1a2b3c4:users:00u9g8h7i6",
			wantType: "user",
			wantID:   "00u9g8h7i6",
		},
		{
			name:     "app ORN with app-type segment",
			orn:      "orn:okta:idp:00o1a2b3c4:apps:oidc:0oa1b2c3d4",
			wantType: "application",
			wantID:   "0oa1b2c3d4",
		},
		{
			name:     "group URL",
			href:     "https://example.okta.com/api/v1/groups/00g5d6e7f8",
			wantType: "group",
			wantID:   "00g5d6e7f8",
		},
		{
			name:     "user URL with trailing path",
			href:     "https://example.okta.com/api/v1/users/00u9g8h7i6/roles",
			wantType: "user",
			wantID:   "00u9g8h7i6",
		},
		{
			name:     "application URL",
			href:     "https://example.okta.com/api/v1/apps/0oa1b2c3d4",
			wantType: "application",
			wantID:   "0oa1b2c3d4",
		},
		{
			name:     "ORN preferred over href",
			orn:      "orn:okta:directory:00o1a2b3c4:groups:fromORN",
			href:     "https://example.okta.com/api/v1/users/fromHREF",
			wantType: "group",
			wantID:   "fromORN",
		},
		{
			name:     "resource-set entry self-link does not false-match",
			href:     "https://example.okta.com/api/v1/iam/resource-sets/iam1/resources/ires1",
			wantType: "",
			wantID:   "",
		},
		{
			name:     "empty inputs",
			wantType: "",
			wantID:   "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotType, gotID := resolveOktaResourceTarget(tc.orn, tc.href)
			assert.Equal(t, tc.wantType, gotType)
			assert.Equal(t, tc.wantID, gotID)
		})
	}
}

func TestOktaRoleIdFromPermissionsHref(t *testing.T) {
	tests := []struct {
		href string
		want string
	}{
		{"https://example.okta.com/api/v1/iam/roles/cr0AbCdEf/permissions", "cr0AbCdEf"},
		{"https://example.okta.com/api/v1/iam/roles/cr0AbCdEf/permissions/okta.users.read", "cr0AbCdEf"},
		// A bare roles href (no /permissions suffix) still yields the role id.
		{"https://example.okta.com/api/v1/iam/roles/cr0AbCdEf", "cr0AbCdEf"},
		{"https://example.okta.com/api/v1/apps/0oa1", ""},
		{"", ""},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.want, oktaRoleIdFromPermissionsHref(tc.href))
	}
}

func TestOktaLinkHref(t *testing.T) {
	assert.Equal(t, "https://x/api/v1/groups/g1",
		oktaLinkHref(map[string]any{"href": "https://x/api/v1/groups/g1"}))
	assert.Equal(t, "", oktaLinkHref(map[string]any{"noHref": "x"}))
	assert.Equal(t, "", oktaLinkHref("not-a-map"))
	assert.Equal(t, "", oktaLinkHref(nil))
}

func TestOktaOAuthClientID(t *testing.T) {
	tests := []struct {
		name  string
		creds any
		want  string
	}{
		{
			name: "OIDC app credentials",
			creds: map[string]any{
				"oauthClient": map[string]any{"client_id": "0oa1b2c3d4"},
			},
			want: "0oa1b2c3d4",
		},
		{
			name:  "non-oauth app (no oauthClient)",
			creds: map[string]any{"userNameTemplate": map[string]any{"type": "BUILT_IN"}},
			want:  "",
		},
		{
			name:  "oauthClient without client_id",
			creds: map[string]any{"oauthClient": map[string]any{"autoKeyRotation": true}},
			want:  "",
		},
		{name: "nil credentials", creds: nil, want: ""},
		{name: "wrong type", creds: "not-a-map", want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, oktaOAuthClientID(tc.creds))
		})
	}
}

func TestLastPathSegment(t *testing.T) {
	assert.Equal(t, "g1", lastPathSegment("https://x/api/v1/groups/g1"))
	assert.Equal(t, "g1", lastPathSegment("https://x/api/v1/groups/g1/"))
	assert.Equal(t, "solo", lastPathSegment("solo"))
	assert.Equal(t, "", lastPathSegment(""))
}

// TestOktaTimeFromUnixMillis pins the conversion for a timestamp the SDK
// reports as Unix milliseconds.
//
// The absent case is the one that matters: an agent that has never connected,
// or whose timestamp the org does not report, must leave the field null. Zero
// would convert to 1 January 1970, which reads as a real connection date and
// would make every such agent look catastrophically stale to a policy
// comparing timestamps.
func TestOktaTimeFromUnixMillis(t *testing.T) {
	t.Parallel()

	assert.Nil(t, oktaTimeFromUnixMillis(nil), "an absent timestamp must stay null")

	ms := int64(1767326745000) // 2026-01-02T03:25:45Z
	got := oktaTimeFromUnixMillis(&ms)
	if assert.NotNil(t, got) {
		assert.Equal(t, 2026, got.Year())
		assert.Equal(t, 45, got.Second())
		assert.Equal(t, time.UTC, got.Location())
	}

	// A genuine zero is a real reading and is reported as the epoch, not
	// dropped: only absence is null.
	zero := int64(0)
	got = oktaTimeFromUnixMillis(&zero)
	if assert.NotNil(t, got) {
		assert.Equal(t, 1970, got.Year())
	}
}

// TestOktaStrFrom covers reads of values the SDK collected into
// AdditionalProperties, which is where fields the generated model stopped
// declaring now arrive.
func TestOktaStrFrom(t *testing.T) {
	t.Parallel()

	props := map[string]any{"status": "ACTIVE", "count": float64(3), "nil": nil}
	assert.Equal(t, "ACTIVE", oktaStrFrom(props["status"]))
	assert.Equal(t, "", oktaStrFrom(props["count"]), "a non-string must not be coerced")
	assert.Equal(t, "", oktaStrFrom(props["nil"]))
	assert.Equal(t, "", oktaStrFrom(props["absent"]), "a missing key reads empty")
}

// TestOktaStrPtrFrom covers key properties the generated models no longer
// declare (status, alg, x5t). Okta omits them from some key listings, and an
// omitted property must read null, not an empty string.
func TestOktaStrPtrFrom(t *testing.T) {
	t.Parallel()

	// Synthetic: property shapes as they arrive in AdditionalProperties.
	props := map[string]any{"status": "ACTIVE", "count": float64(3), "nil": nil}
	if got := oktaStrPtrFrom(props["status"]); assert.NotNil(t, got) {
		assert.Equal(t, "ACTIVE", *got)
	}
	assert.Nil(t, oktaStrPtrFrom(props["count"]), "a non-string must not be coerced")
	assert.Nil(t, oktaStrPtrFrom(props["nil"]))
	assert.Nil(t, oktaStrPtrFrom(props["absent"]), "a missing key reads null")

	// Documented: one entry of the Okta management API example response for
	// GET /api/v1/idps/{idpId}/credentials/keys. It carries no status, alg,
	// key_ops or x5t, so those fields must read null.
	var key okta.IdPKeyCredential
	err := json.Unmarshal([]byte(`{
		"created": "2015-12-10T18:56:23.000Z",
		"expiresAt": "2017-12-10T18:56:22.000Z",
		"x5c": ["MIIDqDCCApCgAwIBAgIGAVGNQFX5MA0GCSqGSIb3DQEBBQUA"],
		"kid": "akm5hvbbevE341ovl0h7",
		"kty": "RSA",
		"use": "sig",
		"x5t#S256": "5GOpy9CQVtfvBmu2T8BHvpKE4OGtC3BuS046t7p9pps"
	}`), &key)
	if assert.NoError(t, err) {
		assert.Equal(t, "5GOpy9CQVtfvBmu2T8BHvpKE4OGtC3BuS046t7p9pps", oktaStr(key.X5tS256))
		for _, prop := range []string{"status", "alg", "x5t"} {
			assert.Nil(t, oktaStrPtrFrom(key.AdditionalProperties[prop]), prop)
		}
		assert.Nil(t, oktaStrListDataFrom(key.AdditionalProperties["key_ops"]).Value)
	}
}

// TestOktaStrListDataFrom covers the key_ops read: a list is passed through,
// an absent or non-list value reports null instead of an empty list.
func TestOktaStrListDataFrom(t *testing.T) {
	t.Parallel()

	// Synthetic: property shapes as they arrive in AdditionalProperties.
	props := map[string]any{"key_ops": []any{"sign", "verify"}, "scalar": "sign"}

	got := oktaStrListDataFrom(props["key_ops"])
	assert.Equal(t, types.Array(types.String), got.Type)
	assert.Equal(t, []any{"sign", "verify"}, got.Value)

	for _, key := range []string{"scalar", "absent"} {
		got := oktaStrListDataFrom(props[key])
		assert.Equal(t, types.Array(types.String), got.Type, key)
		assert.Nil(t, got.Value, key)
	}
}

// TestOktaStringMapFrom covers the inline-hook metadata read. A nested value
// is serialized rather than dropped, so a hook carrying structured metadata
// still reports it instead of showing an empty map.
func TestOktaStringMapFrom(t *testing.T) {
	t.Parallel()

	assert.Equal(t, map[string]any{}, oktaStringMapFrom(nil))
	assert.Equal(t, map[string]any{}, oktaStringMapFrom("not-an-object"))

	got := oktaStringMapFrom(map[string]any{
		"owner":  "platform",
		"empty":  nil,
		"nested": map[string]any{"a": "b"},
	})
	assert.Equal(t, "platform", got["owner"])
	assert.Equal(t, "", got["empty"])
	assert.Equal(t, `{"a":"b"}`, got["nested"])
}

// TestOktaInt64 covers the widening of an optional count.
//
// The nil case is the one worth pinning: an agent pool whose disrupted count
// the API does not report must leave the field null. A zero would assert that
// nothing is disrupted, which is the opposite reading and the one a health
// check would pass on.
func TestOktaInt64(t *testing.T) {
	t.Parallel()

	assert.Nil(t, oktaInt64(nil), "an unreported count must stay null")

	for _, n := range []int32{0, 1, 4096} {
		got := oktaInt64(&n)
		if assert.NotNil(t, got) {
			assert.Equal(t, int64(n), *got)
		}
	}
}

func TestOktaClassifiedError(t *testing.T) {
	// Synthetic: canned responses through the real SDK client; the error
	// bodies follow Okta's documented error model.
	tests := []struct {
		name   string
		rt     stubRoundTripper
		want   error
		scoped bool
	}{
		{"403 is forbidden", stubRoundTripper{status: http.StatusForbidden, body: `{"errorCode":"E0000006"}`}, llx.ErrForbidden, true},
		{"410 is gone", stubRoundTripper{status: http.StatusGone, body: `{}`}, llx.ErrGone, false},
		{"401 E0000015 is not applicable", stubRoundTripper{status: http.StatusUnauthorized, body: `{"errorCode":"E0000015"}`}, llx.ErrNotApplicable, false},
		{"401 invalid token is unauthenticated", stubRoundTripper{status: http.StatusUnauthorized, body: `{"errorCode":"E0000011"}`}, llx.ErrUnauthenticated, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := oktaCall(t, tt.rt)
			require.Error(t, err)
			got := oktaClassifiedError(resp, err, "okta.idps.read")
			assert.ErrorIs(t, got, tt.want)
			if tt.scoped {
				var lerr *llx.Error
				require.True(t, errors.As(got, &lerr))
				assert.Equal(t, []string{"okta.idps.read"}, lerr.Permissions)
			}
		})
	}

	t.Run("404 and 500 stay unclassified", func(t *testing.T) {
		for _, status := range []int{http.StatusNotFound, http.StatusInternalServerError} {
			resp, err := oktaCall(t, stubRoundTripper{status: status, body: `{}`})
			require.Error(t, err)
			assert.Same(t, err, oktaClassifiedError(resp, err, "okta.idps.read"))
		}
	})

	t.Run("transport error stays unclassified", func(t *testing.T) {
		resp, err := oktaCall(t, stubRoundTripper{transportErr: errors.New("connection refused")})
		require.Error(t, err)
		assert.Equal(t, err, oktaClassifiedError(resp, err, "okta.idps.read"))
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(oktaClassifiedError(resp, err, "okta.idps.read")))
	})

	t.Run("nil error", func(t *testing.T) {
		assert.NoError(t, oktaClassifiedError(nil, nil, "okta.idps.read"))
	})
}
