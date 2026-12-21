// Copyright Mondoo, Inc. 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/iam/v1"
)

// A peer network in a project the identity cannot read, such as the
// Google-managed producer network behind private services access, resolves
// to null instead of failing the peering.
func TestNetworkPeeringUnreadablePeerNetwork(t *testing.T) {
	env := setupTestEnv(t, []string{cloudresourcemanager.CloudPlatformReadOnlyScope, iam.CloudPlatformScope, compute.CloudPlatformScope})
	env.Mux.HandleFunc("/v3/projects/tenant-tp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":403,"message":"Permission 'resourcemanager.projects.get' denied","status":"PERMISSION_DENIED"}}`))
	})

	res, err := CreateResource(env.Runtime, "gcp.project.computeService.network.peering", map[string]*llx.RawData{
		"id":   llx.StringData("gcloud.compute.network/1/peering/servicenetworking-googleapis-com"),
		"name": llx.StringData("servicenetworking-googleapis-com"),
	})
	require.NoError(t, err)
	peering := res.(*mqlGcpProjectComputeServiceNetworkPeering)
	peering.cacheNetworkUrl = "https://www.googleapis.com/compute/v1/projects/tenant-tp/global/networks/servicenetworking"

	net := peering.GetNetwork()
	require.NoError(t, net.Error)
	assert.Nil(t, net.Data)
	assert.True(t, net.IsNull())
}
