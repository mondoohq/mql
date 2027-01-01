// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestMetadataBoolFlagIfRead(t *testing.T) {
	const key = "enable-oslogin-2fa"
	yes, no := true, false
	for _, tc := range []struct {
		name string
		md   map[string]any
		want *bool
	}{
		// Synthetic: no metadata was read, so the answer is unknown; no target showed this.
		{name: "nil metadata", md: nil, want: nil},
		// Synthetic: a project that never set the key reads as a measured false; no target showed this.
		{name: "key absent", md: map[string]any{}, want: &no},
		// Synthetic: another key must not switch this one on; no target showed this.
		{name: "only OS Login set", md: map[string]any{"enable-oslogin": "TRUE"}, want: &no},
		// Synthetic: the spelling Google documents; no target showed this.
		{name: "TRUE", md: map[string]any{key: "TRUE"}, want: &yes},
		// Synthetic: the value is not case sensitive; no target showed this.
		{name: "true", md: map[string]any{key: "true"}, want: &yes},
		// Synthetic: an explicit off; no target showed this.
		{name: "false", md: map[string]any{key: "false"}, want: &no},
		// Synthetic: the guest agent does not accept Y for its own keys; no target showed this.
		{name: "Y", md: map[string]any{key: "Y"}, want: &no},
		// Synthetic: a word that is no boolean leaves the setting off; no target showed this.
		{name: "other value", md: map[string]any{key: "enforced"}, want: &no},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := metadataBoolFlagIfRead(tc.md, key)
			if tc.want == nil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, *tc.want, *got)
		})
	}
}

func TestUsageExportBucketName(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		// Synthetic: the three forms the Compute API documents for bucketName; no target showed this.
		{name: "bare name", raw: "usage-reports", want: "usage-reports"},
		{name: "gs scheme", raw: "gs://usage-reports", want: "usage-reports"},
		{name: "https prefix", raw: "https://storage.googleapis.com/usage-reports", want: "usage-reports"},
		// Synthetic: a trailing slash or object path is not part of the bucket name; no target showed this.
		{name: "trailing slash", raw: "gs://usage-reports/", want: "usage-reports"},
		{name: "object path", raw: "https://storage.googleapis.com/usage-reports/daily", want: "usage-reports"},
		// Synthetic: nothing configured names no bucket; no target showed this.
		{name: "empty", raw: "", want: ""},
		{name: "scheme only", raw: "gs://", want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, usageExportBucketName(tc.raw))
		})
	}
}

// seedComputeProjectEndpoint serves the Cloud Resource Manager get that
// initGcpProject makes and the Compute projects.get with the given body. It
// returns the number of Compute calls made.
func seedComputeProjectEndpoint(t *testing.T, env *testEnv, status int, body string) *int {
	t.Helper()
	seedProjectEndpoint(t, env)
	gets := 0
	env.Mux.HandleFunc("/compute/v1/projects/"+testProjectId, func(w http.ResponseWriter, r *http.Request) {
		gets++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	})
	return &gets
}

func newDefaultsTestService(env *testEnv, projectId string) *mqlGcpProjectComputeService {
	s := &mqlGcpProjectComputeService{MqlRuntime: env.Runtime}
	s.ProjectId = plugin.TValue[string]{Data: projectId, State: plugin.StateIsSet}
	return s
}

func isNull[T any](v *plugin.TValue[T]) bool {
	return v.State&plugin.StateIsNull != 0
}

// Synthetic: a projects.get body in the documented shape of the Compute API;
// no live project was read.
func TestComputeProjectDefaults(t *testing.T) {
	t.Run("reads the settings from one projects.get", func(t *testing.T) {
		env := setupTestEnv(t, projectScopes())
		gets := seedComputeProjectEndpoint(t, env, http.StatusOK, fmt.Sprintf(`{
			"name": %q,
			"defaultNetworkTier": "STANDARD",
			"vmDnsSetting": "ZONAL_ONLY",
			"cloudArmorTier": "CA_ENTERPRISE_PAYGO",
			"commonInstanceMetadata": {"items": [
				{"key": "enable-oslogin", "value": "TRUE"},
				{"key": "enable-oslogin-2fa", "value": "TRUE"}
			]}
		}`, testProjectId))
		s := newDefaultsTestService(env, testProjectId)

		tier := s.GetDefaultNetworkTier()
		require.NoError(t, tier.Error)
		assert.Equal(t, "STANDARD", tier.Data)

		dns := s.GetVmDnsSetting()
		require.NoError(t, dns.Error)
		assert.Equal(t, "ZONAL_ONLY", dns.Data)

		armor := s.GetCloudArmorTier()
		require.NoError(t, armor.Error)
		assert.Equal(t, "CA_ENTERPRISE_PAYGO", armor.Data)

		twoFactor := s.GetProjectOsLoginTwoFactorEnabled()
		require.NoError(t, twoFactor.Error)
		assert.True(t, twoFactor.Data)
		assert.False(t, isNull(twoFactor))

		assert.Equal(t, 1, *gets, "the metadata and every default come from the same cached record")
	})

	t.Run("settings the project does not report", func(t *testing.T) {
		env := setupTestEnv(t, projectScopes())
		seedComputeProjectEndpoint(t, env, http.StatusOK, fmt.Sprintf(`{"name": %q}`, testProjectId))
		s := newDefaultsTestService(env, testProjectId)

		tier := s.GetDefaultNetworkTier()
		require.NoError(t, tier.Error)
		assert.Empty(t, tier.Data)

		sa := s.GetDefaultServiceAccount()
		require.NoError(t, sa.Error)
		assert.Nil(t, sa.Data)
		assert.True(t, isNull(sa), "no default service account is a null, with the state set")

		bucket := s.GetUsageExportBucket()
		require.NoError(t, bucket.Error)
		assert.Nil(t, bucket.Data)
		assert.True(t, isNull(bucket), "no usage export is a null, with the state set")

		twoFactor := s.GetProjectOsLoginTwoFactorEnabled()
		require.NoError(t, twoFactor.Error)
		assert.False(t, twoFactor.Data)
		assert.False(t, isNull(twoFactor), "a key absent from metadata that was read is false, not null")
	})

	t.Run("no project to read", func(t *testing.T) {
		env := setupTestEnv(t, projectScopes())
		gets := seedComputeProjectEndpoint(t, env, http.StatusOK, `{}`)
		s := newDefaultsTestService(env, "")

		dns := s.GetVmDnsSetting()
		require.NoError(t, dns.Error)
		assert.True(t, isNull(dns))

		twoFactor := s.GetProjectOsLoginTwoFactorEnabled()
		require.NoError(t, twoFactor.Error)
		assert.True(t, isNull(twoFactor), "metadata that was not read gives no answer")

		assert.Zero(t, *gets)
	})

	t.Run("a refused read is a Forbidden error", func(t *testing.T) {
		env := setupTestEnv(t, projectScopes())
		seedComputeProjectEndpoint(t, env, http.StatusForbidden,
			`{"error": {"code": 403, "message": "Required 'compute.projects.get' permission", "status": "PERMISSION_DENIED"}}`)
		s := newDefaultsTestService(env, testProjectId)

		tier := s.GetDefaultNetworkTier()
		require.Error(t, tier.Error)
		assert.True(t, errors.Is(tier.Error, llx.ErrForbidden))

		twoFactor := s.GetProjectOsLoginTwoFactorEnabled()
		assert.Error(t, twoFactor.Error, "a refused metadata read must not read as false")
	})
}
