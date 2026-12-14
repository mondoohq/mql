// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"
)

func k8sFromManifestFile(t *testing.T, path string) *mqlK8s {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Options: map[string]string{}}},
	}, manifest.WithManifestFile(path))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}
	obj, err := CreateResource(runtime, "k8s", nil)
	require.NoError(t, err)
	return obj.(*mqlK8s)
}

func externalSecretsByKey(t *testing.T, k *mqlK8s) map[string]*mqlK8sExternalSecret {
	t.Helper()
	list := k.GetExternalSecrets()
	require.NoError(t, list.Error)
	out := map[string]*mqlK8sExternalSecret{}
	for _, x := range list.Data {
		es := x.(*mqlK8sExternalSecret)
		out[es.Namespace.Data+"/"+es.Name.Data] = es
	}
	return out
}

func secretStoresByID(t *testing.T, k *mqlK8s) map[string]*mqlK8sSecretStore {
	t.Helper()
	list := k.GetSecretStores()
	require.NoError(t, list.Error)
	out := map[string]*mqlK8sSecretStore{}
	for _, x := range list.Data {
		s := x.(*mqlK8sSecretStore)
		out[s.Id.Data] = s
	}
	return out
}

func secretByKey(t *testing.T, k *mqlK8s, namespace, name string) *mqlK8sSecret {
	t.Helper()
	list := k.GetSecrets()
	require.NoError(t, list.Error)
	for _, x := range list.Data {
		s := x.(*mqlK8sSecret)
		if s.Namespace.Data == namespace && s.Name.Data == name {
			return s
		}
	}
	t.Fatalf("no secret %s/%s", namespace, name)
	return nil
}

func namesOf[T interface {
	GetNamespace() *plugin.TValue[string]
	GetName() *plugin.TValue[string]
}](t *testing.T, tv *plugin.TValue[[]any]) []string {
	t.Helper()
	require.NoError(t, tv.Error)
	out := []string{}
	for _, x := range tv.Data {
		v := x.(T)
		out = append(out, v.GetNamespace().Data+"/"+v.GetName().Data)
	}
	return out
}

func TestExternalSecretFields(t *testing.T) {
	// Synthetic: testdata/external_secrets.yaml, example values.
	k := k8sFromManifestFile(t, "testdata/external_secrets.yaml")
	all := externalSecretsByKey(t, k)
	require.Len(t, all, 4)

	db := all["team-a/db-creds"]
	require.NotNil(t, db)
	assertValue(t, db.GetRefreshInterval(), "15m", "refreshInterval")
	assertValue(t, db.GetCreationPolicy(), "Merge", "creationPolicy")
	// The duplicate data key is listed once, and dataFrom extract keys follow
	// the data keys.
	assert.Equal(t, []any{"prod/db/password", "prod/db/username", "prod/db/config"}, db.GetRemoteKeys().Data)
	assert.Equal(t, []any{"^app-"}, db.GetRemoteKeyPatterns().Data)
	assert.Equal(t, []any{"/prod/app"}, db.GetRemotePaths().Data)
	assertValue(t, db.GetReady(), false, "ready")
	assertValue(t, db.GetReadyReason(), "SecretSyncedError", "readyReason")
	require.NoError(t, db.GetRefreshTime().Error)
	require.NotNil(t, db.GetRefreshTime().Data)
	assert.True(t, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).Equal(*db.GetRefreshTime().Data))

	api := all["team-a/api-token"]
	require.NotNil(t, api)
	assertNull(t, api.GetRefreshInterval(), "refreshInterval")
	assertNull(t, api.GetCreationPolicy(), "creationPolicy")
	assertValue(t, api.GetReady(), true, "ready")
	assert.Equal(t, []any{}, api.GetRemoteKeyPatterns().Data)

	orphan := all["team-b/orphan"]
	require.NotNil(t, orphan)
	assertNull(t, orphan.GetReady(), "ready")
	assertNull(t, orphan.GetReadyReason(), "readyReason")
	assertNull(t, orphan.GetRefreshTime(), "refreshTime")
}

func TestExternalSecretStore(t *testing.T) {
	// Synthetic: testdata/external_secrets.yaml, example values.
	k := k8sFromManifestFile(t, "testdata/external_secrets.yaml")
	all := externalSecretsByKey(t, k)

	// No kind means SecretStore in the ExternalSecret's own namespace, not
	// the team-b SecretStore of the same name.
	store := all["team-a/db-creds"].GetStore()
	require.NoError(t, store.Error)
	require.NotNil(t, store.Data)
	assert.Equal(t, "secretstore:team-a:aws-store", store.Data.Id.Data)

	// A ClusterSecretStore reference resolves to the cluster-scoped store.
	cluster := all["team-a/api-token"].GetStore()
	require.NoError(t, cluster.Error)
	require.NotNil(t, cluster.Data)
	assert.Equal(t, "clustersecretstore:vault-global", cluster.Data.Id.Data)

	assertNull(t, all["team-b/orphan"].GetStore(), "store")
}

func TestExternalSecretTargetSecret(t *testing.T) {
	// Synthetic: testdata/external_secrets.yaml, example values.
	k := k8sFromManifestFile(t, "testdata/external_secrets.yaml")
	all := externalSecretsByKey(t, k)

	s := all["team-a/db-creds"].GetSecret()
	require.NoError(t, s.Error)
	require.NotNil(t, s.Data)
	assert.Equal(t, "db-secret", s.Data.Name.Data)

	// No target name: the Secret is named like the ExternalSecret.
	s = all["team-a/api-token"].GetSecret()
	require.NoError(t, s.Error)
	require.NotNil(t, s.Data)
	assert.Equal(t, "team-a", s.Data.Namespace.Data)
	assert.Equal(t, "api-token", s.Data.Name.Data)

	assertNull(t, all["team-b/orphan"].GetSecret(), "secret")
}

func TestSecretStoreFields(t *testing.T) {
	// Synthetic: testdata/external_secrets.yaml, example values.
	k := k8sFromManifestFile(t, "testdata/external_secrets.yaml")
	stores := secretStoresByID(t, k)
	require.Len(t, stores, 3)

	aws := stores["secretstore:team-a:aws-store"]
	require.NotNil(t, aws)
	assertValue(t, aws.GetKind(), "SecretStore", "kind")
	assertValue(t, aws.GetClusterScoped(), false, "clusterScoped")
	assertValue(t, aws.GetProvider(), "aws", "provider")
	assertValue(t, aws.GetAwsService(), "SecretsManager", "awsService")
	assertValue(t, aws.GetAwsRegion(), "us-east-1", "awsRegion")
	assertNull(t, aws.GetVaultServer(), "vaultServer")
	assertValue(t, aws.GetReady(), true, "ready")
	assertValue(t, aws.GetReadyReason(), "Valid", "readyReason")

	gcp := stores["secretstore:team-b:aws-store"]
	require.NotNil(t, gcp)
	assertValue(t, gcp.GetProvider(), "gcpsm", "provider")
	assertValue(t, gcp.GetGcpProjectID(), "example-project", "gcpProjectID")
	assertNull(t, gcp.GetAwsRegion(), "awsRegion")
	assertNull(t, gcp.GetReady(), "ready")

	vault := stores["clustersecretstore:vault-global"]
	require.NotNil(t, vault)
	assertValue(t, vault.GetClusterScoped(), true, "clusterScoped")
	assertValue(t, vault.GetNamespace(), "", "namespace")
	assertValue(t, vault.GetVaultServer(), "https://vault.example.com:8200", "vaultServer")
	assertValue(t, vault.GetVaultPath(), "secret", "vaultPath")
	assertValue(t, vault.GetReady(), false, "ready")
}

func TestSecretStoreExternalSecrets(t *testing.T) {
	// Synthetic: testdata/external_secrets.yaml, example values.
	k := k8sFromManifestFile(t, "testdata/external_secrets.yaml")
	stores := secretStoresByID(t, k)

	assert.ElementsMatch(t, []string{"team-a/db-creds", "team-a/merge-db"},
		namesOf[*mqlK8sExternalSecret](t, stores["secretstore:team-a:aws-store"].GetExternalSecrets()))
	assert.Equal(t, []string{"team-a/api-token"},
		namesOf[*mqlK8sExternalSecret](t, stores["clustersecretstore:vault-global"].GetExternalSecrets()))
	// team-b/orphan names a store called missing-store, not this one.
	assert.Empty(t, namesOf[*mqlK8sExternalSecret](t, stores["secretstore:team-b:aws-store"].GetExternalSecrets()))
}

func TestSecretExternalSecrets(t *testing.T) {
	// Synthetic: testdata/external_secrets.yaml, example values.
	k := k8sFromManifestFile(t, "testdata/external_secrets.yaml")

	// Two ExternalSecrets merge into db-secret.
	assert.ElementsMatch(t, []string{"team-a/db-creds", "team-a/merge-db"},
		namesOf[*mqlK8sExternalSecret](t, secretByKey(t, k, "team-a", "db-secret").GetExternalSecrets()))
	// Default target name.
	assert.Equal(t, []string{"team-a/api-token"},
		namesOf[*mqlK8sExternalSecret](t, secretByKey(t, k, "team-a", "api-token").GetExternalSecrets()))
	assert.Empty(t, namesOf[*mqlK8sExternalSecret](t, secretByKey(t, k, "team-a", "plain").GetExternalSecrets()))
}

func TestExternalSecretsV1beta1Only(t *testing.T) {
	// Synthetic: an operator that serves only external-secrets.io/v1beta1.
	k := k8sFromManifestFile(t, "testdata/external_secrets_v1beta1.yaml")
	all := externalSecretsByKey(t, k)
	require.Len(t, all, 1)
	es := all["legacy/legacy"]
	require.NotNil(t, es)
	assert.Equal(t, []any{"legacy-password"}, es.GetRemoteKeys().Data)

	store := es.GetStore()
	require.NoError(t, store.Error)
	require.NotNil(t, store.Data)
	assertValue(t, store.Data.GetProvider(), "azurekv", "provider")
	assertValue(t, store.Data.GetAzureVaultUrl(), "https://kv-example.vault.azure.net", "azureVaultUrl")
}

func TestExternalSecretsCRDAbsent(t *testing.T) {
	// Synthetic: a manifest without External Secrets Operator or Secrets
	// Store CSI Driver objects reads as empty lists, not an error.
	k := k8sFromManifestFile(t, "testdata/backendtlspolicy.yaml")
	for name, tv := range map[string]*plugin.TValue[[]any]{
		"externalSecrets":       k.GetExternalSecrets(),
		"secretStores":          k.GetSecretStores(),
		"secretProviderClasses": k.GetSecretProviderClasses(),
	} {
		require.NoError(t, tv.Error, name)
		assert.Empty(t, tv.Data, name)
	}
}

func TestExternalSecretRemoteRefs(t *testing.T) {
	t.Run("absent spec", func(t *testing.T) {
		// Synthetic: an ExternalSecret that reads nothing.
		keys, patterns, paths := externalSecretRemoteRefs(nil)
		assert.Equal(t, []string{}, keys)
		assert.Equal(t, []string{}, patterns)
		assert.Equal(t, []string{}, paths)
	})
	t.Run("generator source contributes no key", func(t *testing.T) {
		// Synthetic: a dataFrom entry backed by a generator.
		keys, _, _ := externalSecretRemoteRefs(map[string]any{
			"dataFrom": []any{map[string]any{"sourceRef": map[string]any{"generatorRef": map[string]any{"kind": "Password", "name": "pw"}}}},
		})
		assert.Equal(t, []string{}, keys)
	})
}
