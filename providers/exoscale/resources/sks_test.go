// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	v3 "github.com/exoscale/egoscale/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSksClusterArgsUnrestrictedAPIServerIsNull(t *testing.T) {
	args := sksClusterArgs("ch-gva-2", v3.SKSCluster{ID: "c1"})
	// An absent allow-list is null, not an empty list that reads as
	// "nothing allowed".
	assert.Nil(t, args["allowedNetworks"].Value)
	assert.Equal(t, false, args["auditEnabled"].Value)
	assert.Equal(t, "", args["oidcIssuerUrl"].Value)
}

func TestSksClusterArgsReadsSecuritySettings(t *testing.T) {
	enabled := true
	nets := v3.SKSClusterAllowedNetworks{"10.0.0.0/8"}
	args := sksClusterArgs("ch-gva-2", v3.SKSCluster{
		ID:              "c1",
		AllowedNetworks: &nets,
		Audit:           &v3.SKSAudit{Enabled: &enabled, Endpoint: "https://audit.example.com"},
		Oidc:            &v3.SKSOidc{IssuerURL: "https://idp.example.com", ClientID: "k8s", RequiredClaim: map[string]string{"aud": "k8s"}},
		AutoUpgrade:     &enabled,
	})
	assert.Equal(t, []any{"10.0.0.0/8"}, args["allowedNetworks"].Value)
	assert.Equal(t, true, args["auditEnabled"].Value)
	assert.Equal(t, "https://audit.example.com", args["auditEndpoint"].Value)
	assert.Equal(t, "https://idp.example.com", args["oidcIssuerUrl"].Value)
	assert.Equal(t, map[string]any{"aud": "k8s"}, args["oidcRequiredClaim"].Value)
	assert.Equal(t, true, args["autoUpgrade"].Value)
	// An unset optional flag is null, not false.
	assert.Nil(t, args["enableKubeProxy"].Value)
	assert.Nil(t, args["enableOperatorsCa"].Value)

	args = sksClusterArgs("ch-gva-2", v3.SKSCluster{ID: "c1", EnableOperatorsCA: &enabled})
	assert.Equal(t, true, args["enableOperatorsCa"].Value)
}

func TestSksClusterArgsAuditBlockWithoutFlagIsDisabled(t *testing.T) {
	args := sksClusterArgs("ch-gva-2", v3.SKSCluster{ID: "c1", Audit: &v3.SKSAudit{}})
	assert.Equal(t, false, args["auditEnabled"].Value)
}

// Synthetic: a node pool record as ListSKSClusters encodes it; no live
// cluster was read.
func TestNodepoolArgsKubeletSettings(t *testing.T) {
	var np v3.SKSNodepool
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "np1",
		"ip-forwarding": true,
		"kube-reserved": {"cpu": "200m", "memory": "512Mi"},
		"system-reserved": {"ephemeral-storage": "1Gi"},
		"cpu-manager": {"policy": "static", "policy-options": ["full-pcpus-only"], "reconcile-period": "10s"}
	}`), &np))
	args := nodepoolArgs("ch-gva-2", np)
	assert.Equal(t, true, args["ipForwarding"].Value)
	assert.Equal(t, map[string]any{"cpu": "200m", "memory": "512Mi"}, args["kubeReserved"].Value)
	assert.Equal(t, map[string]any{"ephemeral-storage": "1Gi"}, args["systemReserved"].Value)
	assert.Equal(t, "static", args["cpuManagerPolicy"].Value)
	assert.Equal(t, []any{"full-pcpus-only"}, args["cpuManagerPolicyOptions"].Value)
	assert.Equal(t, "10s", args["cpuManagerReconcilePeriod"].Value)
}

// Synthetic: a node pool without the optional kubelet settings.
func TestNodepoolArgsAbsentKubeletSettingsAreNull(t *testing.T) {
	args := nodepoolArgs("ch-gva-2", v3.SKSNodepool{ID: "np1", KubeReserved: &v3.ReservedResources{}})
	assert.Nil(t, args["ipForwarding"].Value)
	// An empty reservation block reserves nothing, the same as none.
	assert.Nil(t, args["kubeReserved"].Value)
	assert.Nil(t, args["systemReserved"].Value)
	assert.Nil(t, args["cpuManagerPolicy"].Value)
	assert.Nil(t, args["cpuManagerPolicyOptions"].Value)
	assert.Nil(t, args["cpuManagerReconcilePeriod"].Value)
}

func TestParseKubernetesVersion(t *testing.T) {
	cases := []struct {
		in   string
		want kubernetesVersion
		ok   bool
	}{
		// Synthetic: a full version as ListSKSClusters reports it; no live cluster was read.
		{"1.31.4", kubernetesVersion{major: 1, minor: 31, patch: 4}, true},
		// Synthetic: a v-prefixed version; no target showed this.
		{"v1.31.4", kubernetesVersion{major: 1, minor: 31, patch: 4}, true},
		// Synthetic: a version naming only the minor release; no target showed this.
		{"1.31", kubernetesVersion{major: 1, minor: 31}, true},
		// Synthetic: two-digit components compare as numbers, not text; no target showed this.
		{"1.9.10", kubernetesVersion{major: 1, minor: 9, patch: 10}, true},
		// Synthetic: malformed strings; no target showed these.
		{"", kubernetesVersion{}, false},
		{"latest", kubernetesVersion{}, false},
		{"1", kubernetesVersion{}, false},
		{"1.31.", kubernetesVersion{}, false},
		{"1.x.4", kubernetesVersion{}, false},
		{"1.31.4.2", kubernetesVersion{}, false},
		{"1.31.4-rc.1", kubernetesVersion{}, false},
		{"1.-31.4", kubernetesVersion{}, false},
	}
	for _, tc := range cases {
		got, ok := parseKubernetesVersion(tc.in)
		assert.Equal(t, tc.ok, ok, tc.in)
		assert.Equal(t, tc.want, got, tc.in)
	}
}

func TestSksVersionSupported(t *testing.T) {
	catalog := []string{"1.33.2", "1.32.6", "1.31.10"}
	cases := []struct {
		name      string
		version   string
		catalog   []string
		supported bool
		known     bool
	}{
		// Synthetic: the cluster runs exactly an offered version; no live account was read.
		{"exact match", "1.32.6", catalog, true, true},
		// Synthetic: the catalog names a newer patch of the cluster's minor release, which is still supported.
		{"newer patch available", "1.31.2", catalog, true, true},
		// Synthetic: the cluster is ahead of the patch the catalog names for its minor release.
		{"patch ahead of catalog", "1.33.5", catalog, true, true},
		// Synthetic: the cluster's minor release is no longer in the catalog.
		{"version dropped from the catalog", "1.29.14", catalog, false, true},
		// Synthetic: 1.3 must not match 1.31 or 1.33 by text prefix.
		{"minor is compared as a number", "1.3.1", catalog, false, true},
		// Synthetic: same minor number under another major is another release.
		{"major differs", "2.32.6", catalog, false, true},
		// Synthetic: an empty catalog says nothing, so the answer is unknown and not false.
		{"empty catalog", "1.32.6", []string{}, false, false},
		{"nil catalog", "1.32.6", nil, false, false},
		// Synthetic: a catalog with no parsable entry is as silent as an empty one.
		{"catalog of unparsable entries", "1.32.6", []string{"latest", ""}, false, false},
		// Synthetic: a cluster version that is not a version number cannot be judged.
		{"malformed cluster version", "one.thirty", catalog, false, false},
		{"empty cluster version", "", catalog, false, false},
		// Synthetic: v-prefixed strings on either side compare like bare ones.
		{"v-prefixed cluster version", "v1.31.2", catalog, true, true},
		{"v-prefixed catalog", "1.31.2", []string{"v1.31.10"}, true, true},
		{"v-prefixed and dropped", "v1.29.14", []string{"v1.31.10"}, false, true},
		// Synthetic: an unparsable catalog entry is skipped, the rest still decide.
		{"unparsable entry beside a match", "1.31.2", []string{"latest", "1.31.10"}, true, true},
		{"unparsable entry beside no match", "1.29.2", []string{"latest", "1.31.10"}, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			supported, known := sksVersionSupported(tc.version, tc.catalog)
			assert.Equal(t, tc.supported, supported)
			assert.Equal(t, tc.known, known)
		})
	}
}

func TestSksLatestVersion(t *testing.T) {
	cases := []struct {
		name    string
		catalog []string
		want    string
		ok      bool
	}{
		// Synthetic: catalogs in several orders; no live account was read.
		{"newest first", []string{"1.33.2", "1.32.6", "1.31.10"}, "1.33.2", true},
		{"newest last", []string{"1.31.10", "1.32.6", "1.33.2"}, "1.33.2", true},
		// Synthetic: 1.9 sorts after 1.10 as text and before it as a version.
		{"numeric minor order", []string{"1.9.9", "1.10.0"}, "1.10.0", true},
		{"numeric patch order", []string{"1.31.9", "1.31.10"}, "1.31.10", true},
		// Synthetic: the catalog's own spelling is returned.
		{"v-prefixed", []string{"v1.31.10", "v1.33.2"}, "v1.33.2", true},
		// Synthetic: entries that are not versions are ignored.
		{"unparsable entry", []string{"latest", "1.31.10"}, "1.31.10", true},
		// Synthetic: nothing to report is unknown, not an empty version.
		{"empty catalog", []string{}, "", false},
		{"nil catalog", nil, "", false},
		{"only unparsable entries", []string{"latest"}, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := sksLatestVersion(tc.catalog)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.ok, ok)
		})
	}
}

// Synthetic: deprecated-resource records in the encoding of the SDK's JSON
// tags; no live cluster was read.
func TestSksDeprecatedResourceRows(t *testing.T) {
	var in []v3.SKSClusterDeprecatedResource
	require.NoError(t, json.Unmarshal([]byte(`[
		{"group": "flowcontrol.apiserver.k8s.io", "version": "v1beta3", "resource": "flowschemas", "subresource": "status", "removed-release": "1.32"},
		{"version": "v1", "resource": "componentstatuses", "removed-release": "1.19"}
	]`), &in))
	assert.Equal(t, []any{
		map[string]any{
			"group":          "flowcontrol.apiserver.k8s.io",
			"version":        "v1beta3",
			"resource":       "flowschemas",
			"subresource":    "status",
			"removedRelease": "1.32",
		},
		// The core group and an absent subresource are empty strings.
		map[string]any{
			"group":          "",
			"version":        "v1",
			"resource":       "componentstatuses",
			"subresource":    "",
			"removedRelease": "1.19",
		},
	}, sksDeprecatedResourceRows(in))

	// Synthetic: a cluster using no deprecated API yields an empty list, not null.
	assert.Equal(t, []any{}, sksDeprecatedResourceRows(nil))
}
