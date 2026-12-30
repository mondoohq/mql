// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/appengine/v1"
)

func TestAppEngineVersionVpcAccessDecode(t *testing.T) {
	// Synthetic: the version shape from the App Engine Admin API reference; no
	// live version with direct VPC egress was available to measure.
	raw := `{
		"id": "v1",
		"vpcAccess": {
			"vpcEgress": "ALL_TRAFFIC",
			"networkInterfaces": [
				{"network": "default", "subnet": "apps", "tags": ["web", "egress"]}
			]
		}
	}`
	var v appengine.Version
	require.NoError(t, json.Unmarshal([]byte(raw), &v))
	require.NotNil(t, v.VpcAccess)
	assert.Equal(t, "ALL_TRAFFIC", v.VpcAccess.VpcEgress)
	require.Len(t, v.VpcAccess.NetworkInterfaces, 1)
	ni := v.VpcAccess.NetworkInterfaces[0]
	assert.Equal(t, "default", ni.Network)
	assert.Equal(t, "apps", ni.Subnet)
	assert.Equal(t, []string{"web", "egress"}, ni.Tags)
}

func TestAppEngineNetworkPath(t *testing.T) {
	// Synthetic: no network, a short name, and a full path.
	assert.Equal(t, "", appEngineNetworkPath("p", ""))
	assert.Equal(t, "projects/p/global/networks/default", appEngineNetworkPath("p", "default"))
	assert.Equal(t, "projects/host/global/networks/shared", appEngineNetworkPath("p", "projects/host/global/networks/shared"))
}

func TestAppEngineSubnetworkPath(t *testing.T) {
	// Synthetic: a full subnetwork path is kept as given.
	assert.Equal(t, "projects/host/regions/us-east1/subnetworks/s",
		appEngineSubnetworkPath("p", "us-central1", "", "projects/host/regions/us-east1/subnetworks/s"))

	// Synthetic: a short subnetwork name lives in the version's project and region.
	assert.Equal(t, "projects/p/regions/us-central1/subnetworks/apps",
		appEngineSubnetworkPath("p", "us-central1", "default", "apps"))

	// Synthetic: with a Shared VPC network path, a short subnetwork name lives in the host project.
	assert.Equal(t, "projects/host/regions/us-central1/subnetworks/apps",
		appEngineSubnetworkPath("p", "us-central1", "projects/host/global/networks/shared", "apps"))

	// Synthetic: an omitted subnetwork is the one named like the network.
	assert.Equal(t, "projects/p/regions/us-central1/subnetworks/default",
		appEngineSubnetworkPath("p", "us-central1", "default", ""))

	// Synthetic: nothing to resolve, or a short name with no known region.
	assert.Equal(t, "", appEngineSubnetworkPath("p", "us-central1", "", ""))
	assert.Equal(t, "", appEngineSubnetworkPath("p", "", "default", "apps"))
}

func TestAppEngineLocationRegion(t *testing.T) {
	// Synthetic: the two App Engine locations whose names differ from the
	// Compute region, and one that matches it.
	assert.Equal(t, "us-central1", appEngineLocationRegion("us-central"))
	assert.Equal(t, "europe-west1", appEngineLocationRegion("europe-west"))
	assert.Equal(t, "asia-northeast1", appEngineLocationRegion("asia-northeast1"))
	assert.Equal(t, "", appEngineLocationRegion(""))
}

func TestAppEngineIngressTrafficAllowed(t *testing.T) {
	// Measured: the default service of an App Engine app that never set ingress
	// (2026-11-15) returned "networkSettings": null.
	assert.Equal(t, "INGRESS_TRAFFIC_ALLOWED_ALL", appEngineIngressTrafficAllowed(nil))
	// Synthetic: the documented values; no target showed these.
	assert.Equal(t, "INGRESS_TRAFFIC_ALLOWED_ALL", appEngineIngressTrafficAllowed(&appengine.NetworkSettings{}))
	assert.Equal(t, "INGRESS_TRAFFIC_ALLOWED_ALL", appEngineIngressTrafficAllowed(&appengine.NetworkSettings{IngressTrafficAllowed: "INGRESS_TRAFFIC_ALLOWED_UNSPECIFIED"}))
	assert.Equal(t, "INGRESS_TRAFFIC_ALLOWED_INTERNAL_ONLY", appEngineIngressTrafficAllowed(&appengine.NetworkSettings{IngressTrafficAllowed: "INGRESS_TRAFFIC_ALLOWED_INTERNAL_ONLY"}))
	assert.Equal(t, "INGRESS_TRAFFIC_ALLOWED_INTERNAL_AND_LB", appEngineIngressTrafficAllowed(&appengine.NetworkSettings{IngressTrafficAllowed: "INGRESS_TRAFFIC_ALLOWED_INTERNAL_AND_LB"}))
}

func TestAppEngineVersionIdentityAndHandlersDecode(t *testing.T) {
	// Synthetic: the version shape from the App Engine Admin API reference
	// (view=FULL); no live version was available to measure.
	raw := `{
		"id": "v1",
		"runtimeChannel": "canary",
		"serviceAccount": "runner@my-project.iam.gserviceaccount.com",
		"envVariables": {"DB_PASSWORD": "hunter2", "API_URL": "https://example.com"},
		"buildEnvVariables": {"NPM_TOKEN": "t0ken"},
		"handlers": [
			{"urlRegex": "/static", "securityLevel": "SECURE_ALWAYS"},
			{"urlRegex": ".*", "securityLevel": "SECURE_OPTIONAL"}
		]
	}`
	var v appengine.Version
	require.NoError(t, json.Unmarshal([]byte(raw), &v))
	assert.Equal(t, "canary", v.RuntimeChannel)
	assert.Equal(t, "runner@my-project.iam.gserviceaccount.com", v.ServiceAccount)
	assert.Equal(t, []string{"API_URL", "DB_PASSWORD"}, appEngineEnvVariableNames(v.EnvVariables))
	assert.Equal(t, []string{"NPM_TOKEN"}, appEngineEnvVariableNames(v.BuildEnvVariables))
	got := appEngineHttpsOnly(v.Handlers)
	require.NotNil(t, got)
	assert.False(t, *got)
}

func TestAppEngineEnvVariableNames(t *testing.T) {
	// Synthetic: names come back sorted and no value leaks into the list.
	names := appEngineEnvVariableNames(map[string]string{
		"ZETA":  "secret-z",
		"alpha": "secret-a",
		"BETA":  "",
	})
	assert.Equal(t, []string{"BETA", "ZETA", "alpha"}, names)

	// Synthetic: a version without variables has an empty list, not a nil one.
	empty := appEngineEnvVariableNames(nil)
	assert.NotNil(t, empty)
	assert.Empty(t, empty)
}

func TestAppEngineHttpsOnly(t *testing.T) {
	h := func(levels ...string) []*appengine.UrlMap {
		res := make([]*appengine.UrlMap, 0, len(levels))
		for _, l := range levels {
			res = append(res, &appengine.UrlMap{UrlRegex: "/", SecurityLevel: l})
		}
		return res
	}

	// Synthetic: versions whose handlers say nothing; the answer is unknown.
	assert.Nil(t, appEngineHttpsOnly(nil), "no handlers field (flexible environment)")
	assert.Nil(t, appEngineHttpsOnly([]*appengine.UrlMap{}), "empty handler list")
	assert.Nil(t, appEngineHttpsOnly([]*appengine.UrlMap{nil}), "only a nil handler")

	tests := []struct {
		name     string
		handlers []*appengine.UrlMap
		want     bool
	}{
		// Synthetic: every handler redirects HTTP to HTTPS.
		{"single always", h("SECURE_ALWAYS"), true},
		{"all always", h("SECURE_ALWAYS", "SECURE_ALWAYS"), true},
		{"nil entry skipped", append(h("SECURE_ALWAYS"), nil), true},
		// Synthetic: one handler of each level that serves plain HTTP.
		{"optional", h("SECURE_ALWAYS", "SECURE_OPTIONAL"), false},
		{"default", h("SECURE_DEFAULT", "SECURE_ALWAYS"), false},
		{"never", h("SECURE_NEVER"), false},
		// Synthetic: a handler with no security level does not redirect.
		{"unspecified", h("SECURE_ALWAYS", "SECURE_UNSPECIFIED"), false},
		{"absent level", h("SECURE_ALWAYS", ""), false},
		{"only absent level", h(""), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := appEngineHttpsOnly(tc.handlers)
			require.NotNil(t, got)
			assert.Equal(t, tc.want, *got)
		})
	}
}

func TestAppEngineServiceAccountProject(t *testing.T) {
	// Synthetic: the App Engine default account and a user-managed account.
	assert.Equal(t, "my-project", appEngineServiceAccountProject("my-project@appspot.gserviceaccount.com"))
	assert.Equal(t, "my-project", appEngineServiceAccountProject("runner@my-project.iam.gserviceaccount.com"))
	// Synthetic: addresses that name no project this provider can list.
	assert.Equal(t, "", appEngineServiceAccountProject(""))
	assert.Equal(t, "", appEngineServiceAccountProject("app.example.com@appspot.gserviceaccount.com"))
	assert.Equal(t, "", appEngineServiceAccountProject("123456789-compute@developer.gserviceaccount.com"))
	assert.Equal(t, "", appEngineServiceAccountProject("service-123@gcp-sa-appengine.iam.gserviceaccount.com"))
	assert.Equal(t, "", appEngineServiceAccountProject("someone@example.com"))
}
