// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func secretProviderClassesByKey(t *testing.T, k *mqlK8s) map[string]*mqlK8sSecretProviderClass {
	t.Helper()
	list := k.GetSecretProviderClasses()
	require.NoError(t, list.Error)
	out := map[string]*mqlK8sSecretProviderClass{}
	for _, x := range list.Data {
		c := x.(*mqlK8sSecretProviderClass)
		out[c.Namespace.Data+"/"+c.Name.Data] = c
	}
	return out
}

func TestSecretProviderClassFields(t *testing.T) {
	// Synthetic: testdata/external_secrets.yaml, example values.
	k := k8sFromManifestFile(t, "testdata/external_secrets.yaml")
	all := secretProviderClassesByKey(t, k)
	require.Len(t, all, 4)

	aws := all["team-a/aws-spc"]
	require.NotNil(t, aws)
	assertValue(t, aws.GetProvider(), "aws", "provider")
	assert.Equal(t, []any{"objects", "region"}, aws.GetParameterKeys().Data)
	assert.Equal(t, []any{"prod/web/api-key", "/prod/web/config"}, aws.GetRemoteObjects().Data)
	assertValue(t, aws.GetAwsRegion(), "us-west-2", "awsRegion")
	assertNull(t, aws.GetAzureKeyVaultName(), "azureKeyVaultName")

	azure := all["team-a/azure-spc"]
	require.NotNil(t, azure)
	assert.Equal(t, []any{"keyvaultName", "objects", "tenantId"}, azure.GetParameterKeys().Data)
	assert.Equal(t, []any{"web-cert", "web-key"}, azure.GetRemoteObjects().Data)
	assertValue(t, azure.GetAzureKeyVaultName(), "kv-example", "azureKeyVaultName")

	gcp := all["team-a/gcp-spc"]
	require.NotNil(t, gcp)
	assert.Equal(t, []any{"projects/example-project/secrets/web/versions/latest"}, gcp.GetRemoteObjects().Data)
	assertNull(t, gcp.GetAwsRegion(), "awsRegion")

	vault := all["team-b/vault-spc"]
	require.NotNil(t, vault)
	assert.Equal(t, []any{"secret/data/db"}, vault.GetRemoteObjects().Data)
	assertValue(t, vault.GetVaultAddress(), "https://vault.example.com:8200", "vaultAddress")
}

func TestSecretProviderClassSecrets(t *testing.T) {
	// Synthetic: testdata/external_secrets.yaml. aws-spc names csi-synced,
	// which exists, and not-created-yet, which does not.
	k := k8sFromManifestFile(t, "testdata/external_secrets.yaml")
	all := secretProviderClassesByKey(t, k)
	assert.Equal(t, []string{"team-a/csi-synced"}, namesOf[*mqlK8sSecret](t, all["team-a/aws-spc"].GetSecrets()))
	assert.Empty(t, namesOf[*mqlK8sSecret](t, all["team-a/gcp-spc"].GetSecrets()))
}

func TestSecretProviderClassPods(t *testing.T) {
	// Synthetic: testdata/external_secrets.yaml. Pods named web in team-a and
	// team-b both mount a class named aws-spc; only team-a has that class.
	// other-driver names aws-spc through a different CSI driver.
	k := k8sFromManifestFile(t, "testdata/external_secrets.yaml")
	all := secretProviderClassesByKey(t, k)
	assert.Equal(t, []string{"team-a/web"}, namesOf[*mqlK8sPod](t, all["team-a/aws-spc"].GetPods()))
	assert.Empty(t, namesOf[*mqlK8sPod](t, all["team-a/azure-spc"].GetPods()))
}

func TestSecretSecretProviderClasses(t *testing.T) {
	// Synthetic: testdata/external_secrets.yaml, example values.
	k := k8sFromManifestFile(t, "testdata/external_secrets.yaml")
	assert.Equal(t, []string{"team-a/aws-spc"},
		namesOf[*mqlK8sSecretProviderClass](t, secretByKey(t, k, "team-a", "csi-synced").GetSecretProviderClasses()))
	assert.Empty(t, namesOf[*mqlK8sSecretProviderClass](t, secretByKey(t, k, "team-a", "db-secret").GetSecretProviderClasses()))
}

func TestSecretProviderClassRemoteObjects(t *testing.T) {
	t.Run("unparseable parameter", func(t *testing.T) {
		// Synthetic: an objects parameter that is not YAML.
		assert.Equal(t, []string{}, secretProviderClassRemoteObjects("aws", map[string]string{"objects": "{not yaml"}))
	})
	t.Run("unknown provider", func(t *testing.T) {
		// Synthetic: a provider plugin whose parameter format is not read.
		assert.Equal(t, []string{}, secretProviderClassRemoteObjects("example", map[string]string{"objects": "- objectName: x"}))
	})
	t.Run("azure entry that does not parse is skipped", func(t *testing.T) {
		// Synthetic: one malformed array document beside a valid one.
		got := secretProviderClassRemoteObjects("azure", map[string]string{
			"objects": "array:\n  - \"{bad\"\n  - |\n    objectName: good\n",
		})
		assert.Equal(t, []string{"good"}, got)
	})
}
