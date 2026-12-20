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
