// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/utils/syncx"
	"google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
	"google.golang.org/api/storage/v1"
)

func TestEvaluateBucketPublic(t *testing.T) {
	tests := []struct {
		name             string
		pap              string
		iamMembers       []string
		acl              []*storage.BucketAccessControl
		defaultObjectAcl []*storage.ObjectAccessControl
		want             bool
	}{
		{
			name: "PAP enforced wins over public IAM member",
			pap:  "enforced",
			iamMembers: []string{
				"user:alice@example.com",
				"allUsers",
			},
			want: false,
		},
		{
			name: "PAP enforced wins over public bucket ACL",
			pap:  "enforced",
			acl: []*storage.BucketAccessControl{
				{Entity: "allAuthenticatedUsers", Role: "READER"},
			},
			want: false,
		},
		{
			name: "PAP enforced wins over public default object ACL",
			pap:  "enforced",
			defaultObjectAcl: []*storage.ObjectAccessControl{
				{Entity: "allUsers", Role: "READER"},
			},
			want: false,
		},
		{
			name:       "PAP inherited + IAM allUsers is public",
			pap:        "inherited",
			iamMembers: []string{"user:alice@example.com", "allUsers"},
			want:       true,
		},
		{
			name:       "PAP unspecified + IAM allAuthenticatedUsers is public",
			pap:        "unspecified",
			iamMembers: []string{"allAuthenticatedUsers"},
			want:       true,
		},
		{
			name: "PAP inherited + bucket ACL allUsers is public",
			pap:  "inherited",
			acl: []*storage.BucketAccessControl{
				{Entity: "user-alice@example.com", Role: "OWNER"},
				{Entity: "allUsers", Role: "READER"},
			},
			want: true,
		},
		{
			name: "PAP inherited + default object ACL allAuthenticatedUsers is public",
			pap:  "inherited",
			defaultObjectAcl: []*storage.ObjectAccessControl{
				{Entity: "allAuthenticatedUsers", Role: "READER"},
			},
			want: true,
		},
		{
			name:       "PAP inherited + only private grants is not public",
			pap:        "inherited",
			iamMembers: []string{"user:alice@example.com", "serviceAccount:svc@p.iam.gserviceaccount.com"},
			acl: []*storage.BucketAccessControl{
				{Entity: "user-alice@example.com", Role: "OWNER"},
				{Entity: "project-owners-123", Role: "OWNER"},
			},
			defaultObjectAcl: []*storage.ObjectAccessControl{
				{Entity: "project-viewers-123", Role: "READER"},
			},
			want: false,
		},
		{
			name: "all empty is not public",
			pap:  "",
			want: false,
		},
		{
			name: "nil ACL entries are skipped",
			pap:  "inherited",
			acl: []*storage.BucketAccessControl{
				nil,
				{Entity: "allUsers", Role: "READER"},
			},
			defaultObjectAcl: []*storage.ObjectAccessControl{nil},
			want:             true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateBucketPublic(tc.pap, tc.iamMembers, tc.acl, tc.defaultObjectAcl)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestBucketRetentionHelpers(t *testing.T) {
	t.Run("nil policies return 0", func(t *testing.T) {
		assert.Equal(t, int64(0), bucketRetentionPeriodSeconds(nil))
		assert.Equal(t, int64(0), bucketSoftDeleteRetentionSeconds(nil))
	})
	t.Run("values are returned", func(t *testing.T) {
		assert.Equal(t, int64(86400), bucketRetentionPeriodSeconds(&storage.BucketRetentionPolicy{RetentionPeriod: 86400}))
		assert.Equal(t, int64(604800), bucketSoftDeleteRetentionSeconds(&storage.BucketSoftDeletePolicy{RetentionDurationSeconds: 604800}))
	})
}

func TestBucketHardDeletePause(t *testing.T) {
	t.Run("absent soft-delete policy is not paused", func(t *testing.T) {
		enabled, effective := bucketHardDeletePause(nil)
		assert.False(t, enabled)
		assert.Nil(t, effective)
	})
	t.Run("absent pause block is not paused", func(t *testing.T) {
		enabled, effective := bucketHardDeletePause(&storage.BucketSoftDeletePolicy{RetentionDurationSeconds: 604800})
		assert.False(t, enabled)
		assert.Nil(t, effective)
	})
	t.Run("enabled pause with effective time", func(t *testing.T) {
		enabled, effective := bucketHardDeletePause(&storage.BucketSoftDeletePolicy{
			HardDeletePause: &storage.BucketSoftDeletePolicyHardDeletePause{
				Enabled:       true,
				EffectiveTime: "2026-09-01T12:30:00.123Z",
			},
		})
		assert.True(t, enabled)
		if assert.NotNil(t, effective) {
			assert.Equal(t, time.Date(2026, 9, 1, 12, 30, 0, 123000000, time.UTC), effective.UTC())
		}
	})
	t.Run("disabled pause keeps its effective time", func(t *testing.T) {
		enabled, effective := bucketHardDeletePause(&storage.BucketSoftDeletePolicy{
			HardDeletePause: &storage.BucketSoftDeletePolicyHardDeletePause{
				Enabled:       false,
				EffectiveTime: "2026-09-01T12:30:00Z",
			},
		})
		assert.False(t, enabled)
		if assert.NotNil(t, effective) {
			assert.Equal(t, time.Date(2026, 9, 1, 12, 30, 0, 0, time.UTC), effective.UTC())
		}
	})
	t.Run("empty or unparseable effective time is nil, not year 1", func(t *testing.T) {
		for _, ts := range []string{"", "not-a-time"} {
			enabled, effective := bucketHardDeletePause(&storage.BucketSoftDeletePolicy{
				HardDeletePause: &storage.BucketSoftDeletePolicyHardDeletePause{Enabled: true, EffectiveTime: ts},
			})
			assert.True(t, enabled)
			assert.Nil(t, effective, ts)
		}
	})
	t.Run("decodes the API JSON shape", func(t *testing.T) {
		var sdp storage.BucketSoftDeletePolicy
		err := json.Unmarshal([]byte(`{"retentionDurationSeconds":"604800","hardDeletePause":{"enabled":true,"effectiveTime":"2026-09-01T12:30:00Z"}}`), &sdp)
		assert.NoError(t, err)
		enabled, effective := bucketHardDeletePause(&sdp)
		assert.True(t, enabled)
		assert.NotNil(t, effective)
	})
}

func TestEffectiveTagsToInterface(t *testing.T) {
	tests := []struct {
		name string
		in   map[string]string
		want map[string]any
	}{
		{
			name: "nil input returns empty map",
			in:   nil,
			want: map[string]any{},
		},
		{
			name: "empty input returns empty map",
			in:   map[string]string{},
			want: map[string]any{},
		},
		{
			name: "project-scoped tag key",
			in:   map[string]string{"123456789012/env": "production"},
			want: map[string]any{"123456789012/env": "production"},
		},
		{
			name: "org-scoped tag key is preserved as-is",
			in:   map[string]string{"815471563813/glz-resource-optout": "true"},
			want: map[string]any{"815471563813/glz-resource-optout": "true"},
		},
		{
			name: "multiple tags are all converted",
			in: map[string]string{
				"815471563813/glz-resource-optout":   "true",
				"815471563813/dtit:sec:infosecclass": "internal",
				"123456789012/env":                   "production",
			},
			want: map[string]any{
				"815471563813/glz-resource-optout":   "true",
				"815471563813/dtit:sec:infosecclass": "internal",
				"123456789012/env":                   "production",
			},
		},
		{
			name: "tag with empty value is preserved",
			in:   map[string]string{"815471563813/cost-center": ""},
			want: map[string]any{"815471563813/cost-center": ""},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := effectiveTagsToInterface(tc.in)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestBucketTagKeyMatching(t *testing.T) {
	// Demonstrates the correct MQL pattern for checking tag existence:
	// since org-managed keys are namespaced as "orgNumber/keyName",
	// a suffix match (contains) is needed rather than exact equality.
	tests := []struct {
		name       string
		tags       map[string]any
		searchKey  string
		wantExists bool
	}{
		{
			name:       "exact match on namespaced key",
			tags:       map[string]any{"815471563813/glz-resource-optout": "true"},
			searchKey:  "815471563813/glz-resource-optout",
			wantExists: true,
		},
		{
			name:       "suffix match (MQL regex pattern) finds namespaced key",
			tags:       map[string]any{"815471563813/glz-resource-optout": "true"},
			searchKey:  "glz-resource-optout",
			wantExists: true,
		},
		{
			name:       "key not present",
			tags:       map[string]any{"815471563813/env": "production"},
			searchKey:  "glz-resource-optout",
			wantExists: false,
		},
		{
			name:       "empty tags map",
			tags:       map[string]any{},
			searchKey:  "glz-resource-optout",
			wantExists: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Simulate the MQL `tags.keys.any(_ == /suffix/)` pattern.
			found := false
			for k := range tc.tags {
				if k == tc.searchKey || (len(k) > len(tc.searchKey) && k[len(k)-len(tc.searchKey)-1] == '/' && k[len(k)-len(tc.searchKey):] == tc.searchKey) {
					found = true
					break
				}
			}
			assert.Equal(t, tc.wantExists, found)
		})
	}
}

func TestBucketEffectiveTags(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })

	get := func(t *testing.T, status int, body string) (map[string]any, error) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Contains(t, r.URL.EscapedPath(), "/v3/locations/us-east1/effectiveTagBindingCollections/")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		svc, err := cloudresourcemanager.NewService(context.Background(),
			option.WithEndpoint(srv.URL+"/"),
			option.WithHTTPClient(srv.Client()))
		require.NoError(t, err)
		resp, err := svc.Locations.EffectiveTagBindingCollections.Get("locations/us-east1/effectiveTagBindingCollections/b").Context(context.Background()).Do()
		return bucketEffectiveTags("b", resp, err)
	}

	// Measured: GCP project bucket with one tag binding, 2026-10-30 (project id
	// replaced). effectiveTagBindingCollections.Get answered with this body.
	ok := `{"name":"locations/us-east1/effectiveTagBindingCollections/x","effectiveTags":{"example-project/mqlv1030-env":"dev"}}`
	// Synthetic: a principal without storage.buckets.listEffectiveTags. The
	// 403 PERMISSION_DENIED status was seen live via REST on a public bucket,
	// 2026-10-30; the message text is invented.
	denied := `{"error":{"code":403,"message":"The caller does not have permission","status":"PERMISSION_DENIED"}}`
	// Synthetic: the bucket is gone; no target showed this.
	notFound := `{"error":{"code":404,"message":"not found","status":"NOT_FOUND"}}`

	for _, structured := range []bool{false, true} {
		if structured {
			plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		} else {
			plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
		}

		tags, err := get(t, http.StatusOK, ok)
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"example-project/mqlv1030-env": "dev"}, tags)

		tags, err = get(t, http.StatusForbidden, denied)
		if structured {
			require.Error(t, err)
			assert.True(t, errors.Is(err, llx.ErrForbidden))
			assert.Nil(t, tags)
		} else {
			// v13 behavior: a refusal reads as no tags.
			require.NoError(t, err)
			assert.Equal(t, map[string]any{}, tags)
		}

		tags, err = get(t, http.StatusNotFound, notFound)
		if structured {
			require.Error(t, err)
			assert.False(t, errors.Is(err, llx.ErrForbidden))
			assert.Nil(t, tags)
		} else {
			require.NoError(t, err)
			assert.Equal(t, map[string]any{}, tags)
		}
	}
}

func TestBucketPublic(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })

	// Synthetic bodies.
	const (
		denied     = `{"error":{"code":403,"message":"Access denied"}}`
		noACL      = `{"name":"orders"}`
		publicACL  = `{"name":"orders","acl":[{"entity":"allUsers","role":"READER"}]}`
		publicIAM  = `{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}`
		privateIAM = `{"bindings":[{"role":"roles/storage.objectViewer","members":["user:jane@example.com"]}]}`
	)
	public := func(t *testing.T, iamStatus int, iamBody string, aclStatus int, aclBody string) *plugin.TValue[bool] {
		env := setupTestEnv(t, []string{cloudresourcemanager.CloudPlatformReadOnlyScope, iam.CloudPlatformScope, storage.CloudPlatformScope})
		serve := func(path string, status int, body string) {
			env.Mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(body))
			})
		}
		serve("/storage/v1/b/orders/iam", iamStatus, iamBody)
		serve("/storage/v1/b/orders", aclStatus, aclBody)
		return (&mqlGcpProjectStorageServiceBucket{
			MqlRuntime:             env.Runtime,
			Name:                   plugin.TValue[string]{Data: "orders", State: plugin.StateIsSet},
			PublicAccessPrevention: plugin.TValue[string]{Data: "inherited", State: plugin.StateIsSet},
		}).GetPublic()
	}

	for _, structured := range []bool{false, true} {
		if structured {
			plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		} else {
			plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
		}

		got := public(t, 200, publicIAM, 200, noACL)
		require.NoError(t, got.Error)
		assert.True(t, got.Data)

		got = public(t, 200, privateIAM, 200, noACL)
		require.NoError(t, got.Error)
		assert.False(t, got.IsNull())
		assert.False(t, got.Data)

		// A public ACL settles it without the policy.
		got = public(t, 403, denied, 200, publicACL)
		require.NoError(t, got.Error)
		assert.False(t, got.IsNull())
		assert.True(t, got.Data)

		// Nothing public in the ACL says nothing about the policy.
		for _, acl := range []struct {
			status int
			body   string
		}{{200, noACL}, {403, denied}} {
			got = public(t, 403, denied, acl.status, acl.body)
			assert.True(t, got.IsNull())
			if structured {
				assert.ErrorIs(t, got.Error, llx.ErrForbidden)
			} else {
				assert.NoError(t, got.Error)
			}
		}
	}
}

// Synthetic: a discovered bucket asset reads its own bucket. The connection
// has no credentials, so an init that asks the API fails here.
func TestInitStorageBucketUsesTheListedBucket(t *testing.T) {
	conn, err := connection.NewGcpConnection(1, &inventory.Asset{
		PlatformIds: []string{connection.NewResourcePlatformID("cloud-storage", testProjectId, "us-central1", "bucket", "listed")},
	}, &inventory.Config{
		Type:        "gcp",
		Options:     map[string]string{"project-id": testProjectId},
		Credentials: []*vault.Credential{{Type: vault.CredentialType_json, Secret: []byte("not a key")}},
	})
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn, Callback: &testCallbacks{}}
	listed, err := mqlBucketFromAPI(runtime, testProjectId, &storage.Bucket{Id: "listed", Name: "listed", Location: "US-CENTRAL1"})
	require.NoError(t, err)
	// NewResource stores what the listers build; this test calls the builder.
	runtime.Resources.Set(ResourceGcpProjectStorageServiceBucket+"\x00"+listed.MqlID(), listed)

	_, got, err := initGcpProjectStorageServiceBucket(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Same(t, listed, got)

	// A reference that only knows the name resolves in the connection's project.
	_, got, err = initGcpProjectStorageServiceBucket(runtime, map[string]*llx.RawData{"name": llx.StringData("listed")})
	require.NoError(t, err)
	assert.Same(t, listed, got)

	_, _, err = initGcpProjectStorageServiceBucket(runtime, map[string]*llx.RawData{"name": llx.StringData("elsewhere")})
	assert.Error(t, err, "a bucket that was not listed is still fetched")
}
