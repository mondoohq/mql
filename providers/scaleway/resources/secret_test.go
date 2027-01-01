// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	secret "github.com/scaleway/scaleway-sdk-go/api/secret/v1beta1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestSecretArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/secret-manager/#path-secrets-list-secrets
	var resp secret.ListSecretsResponse
	require.NoError(t, json.Unmarshal([]byte(`{"secrets":[
		{"id":"s1","organization_id":"org-1","project_id":"proj-1","name":"db-password","status":"ready",
		 "created_at":"2026-01-01T00:00:00Z","updated_at":"2026-02-01T00:00:00Z","tags":["prod"],
		 "version_count":3,"description":"Primary database","managed":false,"protected":true,
		 "type":"database_credentials","path":"/prod",
		 "ephemeral_policy":{"time_to_live":"2592000s","expires_once_accessed":false,"action":"disable"},
		 "used_by":["edge_services"],"deletion_requested_at":null,"key_id":"k1","region":"fr-par"},
		{"id":"s2","project_id":"proj-1","name":"plain","status":"locked","version_count":1,"type":"opaque","path":"/",
		 "ephemeral_policy":null,"used_by":[],"key_id":null,"region":"nl-ams","tags":[]}
	],"total_count":2}`), &resp))

	args := secretArgs(resp.Secrets[0])
	assert.Equal(t, "db-password", args["name"].Value)
	assert.Equal(t, "/prod", args["path"].Value)
	assert.Equal(t, "database_credentials", args["type"].Value)
	assert.Equal(t, true, args["protected"].Value)
	assert.Equal(t, int64(3), args["versionCount"].Value)
	assert.Equal(t, []any{"edge_services"}, args["usedBy"].Value)
	assert.Equal(t, true, args["ephemeral"].Value)
	assert.Equal(t, int64(2592000), args["versionTimeToLiveSeconds"].Value)
	assert.Equal(t, false, args["versionExpiresOnceAccessed"].Value)
	assert.Equal(t, "disable", args["versionExpirationAction"].Value)
	assert.Nil(t, args["deletionRequestedAt"].Value)

	// Synthetic: a secret whose versions never expire reports null, not zero
	// or false, for the policy's values.
	args = secretArgs(resp.Secrets[1])
	assert.Equal(t, false, args["ephemeral"].Value)
	assert.Nil(t, args["versionTimeToLiveSeconds"].Value)
	assert.Nil(t, args["versionExpiresOnceAccessed"].Value)
	assert.Nil(t, args["versionExpirationAction"].Value)
	assert.Equal(t, "locked", args["status"].Value)
}

func TestSecretVersionArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/secret-manager/#path-secret-versions-list-versions-of-a-secret-using-the-secrets-id
	// A version carries no value in this answer; a data field with a
	// sentinel proves none would be mapped.
	var resp secret.ListSecretVersionsResponse
	require.NoError(t, json.Unmarshal([]byte(`{"versions":[
		{"revision":2,"secret_id":"s1","status":"enabled","created_at":"2026-03-01T00:00:00Z","updated_at":"2026-03-01T00:00:00Z",
		 "deleted_at":null,"description":"rotated","latest":true,"data":"SENTINEL",
		 "ephemeral_properties":{"expires_at":"2026-04-01T00:00:00Z","expires_once_accessed":false,"action":"disable"},"region":"fr-par"},
		{"revision":1,"secret_id":"s1","status":"disabled","latest":false,"ephemeral_properties":null,"region":"fr-par"}
	],"total_count":2}`), &resp))

	latest := secretVersionArgs("s1", resp.Versions[0])
	assert.Equal(t, int64(2), latest["revision"].Value)
	assert.Equal(t, true, latest["latest"].Value)
	assert.Equal(t, time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC), *latest["expiresAt"].Value.(*time.Time))
	for name, v := range latest {
		if s, ok := v.Value.(string); ok {
			assert.NotContains(t, s, "SENTINEL", "field %s carries a value", name)
		}
	}

	old := secretVersionArgs("s1", resp.Versions[1])
	assert.Nil(t, old["expiresAt"].Value)
	assert.Equal(t, "disabled", old["status"].Value)
	// Two revisions of one secret are two resources.
	assert.NotEqual(t, latest["__id"].Value, old["__id"].Value)
}

func TestListSecretsIncludesScheduledForDeletion(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/secret-manager/#path-secrets-list-secrets
	// s2 is scheduled between the two calls, so both answers have it.
	client := deletionStateClient(t,
		`{"secrets":[{"id":"s1","name":"live"},{"id":"s2","name":"moving"}],"total_count":2}`,
		`{"secrets":[{"id":"s2","name":"moving"},{"id":"s3","name":"going","deletion_requested_at":"2026-12-01T00:00:00Z"}],"total_count":2}`)
	got, err := listSecrets(secret.NewAPI(client), scw.RegionFrPar, "org-1")
	require.NoError(t, err)
	require.Len(t, got, 3)
	assert.Equal(t, "s1", got[0].ID)
	assert.Equal(t, "s2", got[1].ID)
	assert.Equal(t, "s3", got[2].ID)
	assert.NotNil(t, secretArgs(got[2])["deletionRequestedAt"].Value)
}

func TestSecretKey(t *testing.T) {
	// Synthetic: a secret encrypted by a customer key, by a customer key no
	// list has, and by Secret Manager's own key; no target showed this.
	runtime := testRuntime()
	rt, err := root(runtime)
	require.NoError(t, err)
	k, err := CreateResource(runtime, "scaleway.keyManager.key", map[string]*llx.RawData{
		"__id": llx.StringData("scaleway.keyManager.key/k1"),
		"id":   llx.StringData("k1"),
	})
	require.NoError(t, err)
	rt.KeyManagerKeys = plugin.TValue[[]any]{Data: []any{k}, State: plugin.StateIsSet}

	withKey := func(id, keyID string) *mqlScalewaySecret {
		res, err := CreateResource(runtime, "scaleway.secret", map[string]*llx.RawData{
			"__id": llx.StringData("scaleway.secret/" + id),
			"id":   llx.StringData(id),
		})
		require.NoError(t, err)
		s := res.(*mqlScalewaySecret)
		s.cacheKeyID = keyID
		return s
	}

	found := withKey("s1", "k1").GetKey()
	require.NoError(t, found.Error)
	assert.Same(t, k, found.Data)

	missing := withKey("s2", "k-gone").GetKey()
	assert.ErrorIs(t, missing.Error, llx.ErrNotFound, "a customer key that is not found must not read as no customer key")

	own := withKey("s3", "").GetKey()
	require.NoError(t, own.Error)
	assert.True(t, own.IsNull())
}
