// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/composer/v1"
)

func TestComposerEnvironmentSettingsDecode(t *testing.T) {
	// Synthetic: an environment record in the shape of the Cloud Composer API
	// reference (environments.list); no live environment was available to
	// measure.
	raw := `{
		"name": "projects/my-project/locations/us-central1/environments/example",
		"storageConfig": {"bucket": "us-central1-example-bucket"},
		"config": {
			"dagGcsPrefix": "gs://other-bucket/dags",
			"nodeConfig": {
				"serviceAccount": "runner@my-project.iam.gserviceaccount.com",
				"network": "projects/my-project/global/networks/composer-net",
				"subnetwork": "projects/my-project/regions/us-central1/subnetworks/composer-subnet"
			},
			"privateEnvironmentConfig": {
				"enablePrivateEnvironment": true,
				"privateClusterConfig": {"enablePrivateEndpoint": true}
			},
			"masterAuthorizedNetworksConfig": {
				"enabled": true,
				"cidrBlocks": [
					{"displayName": "office", "cidrBlock": "203.0.113.0/24"},
					{"cidrBlock": "198.51.100.7/32"}
				]
			},
			"softwareConfig": {
				"envVariables": {"SMTP_PASSWORD": "example-variable-value", "API_URL": "https://example.com"},
				"airflowConfigOverrides": {
					"smtp-smtp_password": "example-override-value",
					"core-dags_are_paused_at_creation": "True"
				},
				"pypiPackages": {"numpy": "==1.12.0", "requests": ""},
				"webServerPluginsMode": "PLUGINS_DISABLED"
			}
		}
	}`
	var e composer.Environment
	require.NoError(t, json.Unmarshal([]byte(raw), &e))

	s := composerEnvironmentSettingsOf(&e)
	assert.Equal(t, "runner@my-project.iam.gserviceaccount.com", s.serviceAccount)
	assert.Equal(t, "projects/my-project/global/networks/composer-net", s.network)
	assert.Equal(t, "projects/my-project/regions/us-central1/subnetworks/composer-subnet", s.subnetwork)
	// The storage configuration wins over the DAG prefix.
	assert.Equal(t, "us-central1-example-bucket", s.bucket)
	require.NotNil(t, s.privateEndpointEnabled)
	assert.True(t, *s.privateEndpointEnabled)
	require.NotNil(t, s.masterAuthorizedNetworksEnabled)
	assert.True(t, *s.masterAuthorizedNetworksEnabled)
	assert.Equal(t, []string{"203.0.113.0/24", "198.51.100.7/32"}, s.masterAuthorizedNetworksCidrs)
	// Sorted names, and no value in either list.
	assert.Equal(t, []string{"API_URL", "SMTP_PASSWORD"}, s.environmentVariableNames)
	assert.Equal(t, []string{"core-dags_are_paused_at_creation", "smtp-smtp_password"}, s.airflowConfigOverrideNames)
	assert.Equal(t, map[string]string{"numpy": "==1.12.0", "requests": ""}, s.pypiPackages)
	assert.Equal(t, "PLUGINS_DISABLED", s.webServerPluginsMode)
}

func TestComposerEnvironmentSettingsAbsentMessages(t *testing.T) {
	// Synthetic: records with optional messages missing at each level; no
	// target showed these.
	tests := []struct {
		name string
		env  *composer.Environment
	}{
		{"nil record", nil},
		{"no config", &composer.Environment{Name: "example"}},
		{"empty config", &composer.Environment{Config: &composer.EnvironmentConfig{}}},
		{"private environment without cluster config", &composer.Environment{Config: &composer.EnvironmentConfig{
			PrivateEnvironmentConfig: &composer.PrivateEnvironmentConfig{EnablePrivateEnvironment: true},
		}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := composerEnvironmentSettingsOf(tc.env)
			assert.Empty(t, s.serviceAccount)
			assert.Empty(t, s.network)
			assert.Empty(t, s.subnetwork)
			assert.Empty(t, s.bucket)
			// Not reported is nil, never false or an empty allowlist.
			assert.Nil(t, s.privateEndpointEnabled)
			assert.Nil(t, s.masterAuthorizedNetworksEnabled)
			assert.Nil(t, s.masterAuthorizedNetworksCidrs)
			// The name lists are empty, not nil.
			assert.Equal(t, []string{}, s.environmentVariableNames)
			assert.Equal(t, []string{}, s.airflowConfigOverrideNames)
			assert.Empty(t, s.pypiPackages)
			assert.Empty(t, s.webServerPluginsMode)
		})
	}
}

func TestComposerEnvironmentSettingsReportedButOff(t *testing.T) {
	// Synthetic: the messages are present with every setting at its zero
	// value, which is a reported "off" and not an unknown; no target showed
	// this.
	s := composerEnvironmentSettingsOf(&composer.Environment{Config: &composer.EnvironmentConfig{
		PrivateEnvironmentConfig: &composer.PrivateEnvironmentConfig{
			PrivateClusterConfig: &composer.PrivateClusterConfig{},
		},
		MasterAuthorizedNetworksConfig: &composer.MasterAuthorizedNetworksConfig{
			// Synthetic: nil and empty entries are skipped.
			CidrBlocks: []*composer.CidrBlock{nil, {DisplayName: "unnamed"}},
		},
		SoftwareConfig: &composer.SoftwareConfig{},
	}})
	require.NotNil(t, s.privateEndpointEnabled)
	assert.False(t, *s.privateEndpointEnabled)
	require.NotNil(t, s.masterAuthorizedNetworksEnabled)
	assert.False(t, *s.masterAuthorizedNetworksEnabled)
	assert.Equal(t, []string{}, s.masterAuthorizedNetworksCidrs)
	assert.Equal(t, []string{}, s.environmentVariableNames)
	assert.Equal(t, []string{}, s.airflowConfigOverrideNames)
}

func TestComposerEnvironmentSettingsBucket(t *testing.T) {
	env := func(storageBucket, dagPrefix string) *composer.Environment {
		e := &composer.Environment{Config: &composer.EnvironmentConfig{DagGcsPrefix: dagPrefix}}
		if storageBucket != "" {
			e.StorageConfig = &composer.StorageConfig{Bucket: storageBucket}
		}
		return e
	}
	// Synthetic: without a storage configuration the bucket comes from the
	// DAG prefix; no target showed this.
	assert.Equal(t, "us-central1-example-bucket", composerEnvironmentSettingsOf(env("", "gs://us-central1-example-bucket/dags")).bucket)
	// Synthetic: an empty bucket name in the storage configuration falls back
	// to the DAG prefix as well.
	e := env("", "gs://prefix-bucket/dags")
	e.StorageConfig = &composer.StorageConfig{}
	assert.Equal(t, "prefix-bucket", composerEnvironmentSettingsOf(e).bucket)
	// Synthetic: neither source names a bucket.
	assert.Empty(t, composerEnvironmentSettingsOf(env("", "")).bucket)
	assert.Empty(t, composerEnvironmentSettingsOf(env("", "gs://")).bucket)
	// Synthetic: a storage configuration on a record without a config.
	assert.Equal(t, "only-storage", composerEnvironmentSettingsOf(&composer.Environment{
		StorageConfig: &composer.StorageConfig{Bucket: "only-storage"},
	}).bucket)
}

func TestComposerServiceAccountInProject(t *testing.T) {
	// Synthetic: a user-managed account of the environment's project and a
	// Compute Engine default account; no target showed these.
	assert.True(t, composerServiceAccountInProject("runner@my-project.iam.gserviceaccount.com", "my-project"))
	assert.True(t, composerServiceAccountInProject("123456789-compute@developer.gserviceaccount.com", "my-project"))
	// Synthetic: accounts the project's service account list cannot hold.
	assert.False(t, composerServiceAccountInProject("runner@other-project.iam.gserviceaccount.com", "my-project"))
	assert.False(t, composerServiceAccountInProject("service-123@gcp-sa-composer.iam.gserviceaccount.com", "my-project"))
	assert.False(t, composerServiceAccountInProject("someone@example.com", "my-project"))
	// Synthetic: nothing to look up.
	assert.False(t, composerServiceAccountInProject("", "my-project"))
	assert.False(t, composerServiceAccountInProject("runner@my-project.iam.gserviceaccount.com", ""))
	assert.False(t, composerServiceAccountInProject("123456789-compute@developer.gserviceaccount.com", ""))
}
