// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
)

func TestGatewayServices(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/load_balancer_services.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	services := func(name string) *plugin.TValue[[]any] {
		obj, err := NewResource(runtime, "k8s.gateway", map[string]*llx.RawData{
			"name":      llx.StringData(name),
			"namespace": llx.StringData("infra"),
		})
		require.NoError(t, err)
		return obj.(*mqlK8sGateway).GetServices()
	}

	// Synthetic: the implementation labels the Service it creates with the
	// Gateway's name, in the Gateway's namespace, and the Service's address is
	// also the Gateway's status address; it is listed once. A Service with the
	// same label in another namespace belongs to another Gateway named edge.
	assert.Equal(t, []string{"infra/edge-proxy"}, namespacedNames(t, services("edge")))

	// Synthetic: the labelled Service has no address yet and the Gateway
	// reports none; the label alone matches.
	assert.Equal(t, []string{"infra/by-label-proxy"}, namespacedNames(t, services("by-label")))

	// Synthetic: the Service lives in the controller's namespace without the
	// label; it is found through the Gateway's status address.
	assert.Equal(t, []string{"gateway-system/envoy-infra-by-address"}, namespacedNames(t, services("by-address")))

	// Synthetic: no labelled Service and no status address.
	assert.Equal(t, []string{}, namespacedNames(t, services("pending")))
}
