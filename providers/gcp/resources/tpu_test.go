// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	tpu "google.golang.org/api/tpu/v2"
)

// Synthetic: a TPU VM as the v2 API documents it; no live node was available.
const tpuNodeJSON = `{
  "name": "projects/my-project/locations/us-central2-b/nodes/train-1",
  "id": "8231409283746123",
  "acceleratorType": "v4-8",
  "acceleratorConfig": {"type": "V4", "topology": "2x2x1"},
  "runtimeVersion": "tpu-ubuntu2204-base",
  "state": "READY",
  "health": "HEALTHY",
  "networkConfig": {"network": "default", "subnetwork": "default", "enableExternalIps": true},
  "networkEndpoints": [
    {"ipAddress": "10.130.0.2", "port": 8470, "accessConfig": {"externalIp": "34.1.2.3"}},
    {"ipAddress": "10.130.0.3", "port": 8470}
  ],
  "serviceAccount": {"email": "trainer@my-project.iam.gserviceaccount.com", "scope": ["https://www.googleapis.com/auth/devstorage.read_only"]},
  "schedulingConfig": {"spot": true},
  "shieldedInstanceConfig": {"enableSecureBoot": true},
  "dataDisks": [{"sourceDisk": "projects/my-project/zones/us-central2-b/disks/data", "mode": "READ_ONLY"}],
  "bootDiskConfig": {"customerEncryptionKey": {"kmsKeyName": "projects/kms/locations/us-central2/keyRings/r/cryptoKeys/k"}},
  "queuedResource": "projects/123456789/locations/us-central2-b/queuedResources/qr-1",
  "upcomingMaintenance": {"type": "SCHEDULED", "maintenanceStatus": "PENDING", "canReschedule": true}
}`

func TestTpuNodeDecode(t *testing.T) {
	var n tpu.Node
	require.NoError(t, json.Unmarshal([]byte(tpuNodeJSON), &n))

	assert.Equal(t, int64(8231409283746123), n.Id)
	assert.Equal(t, "us-central2-b", tpuLocationOf(n.Name))
	cfgs := tpuNetworkConfigs(&n)
	require.Len(t, cfgs, 1)
	assert.Equal(t, "projects/my-project/global/networks/default", tpuNetworkPath("my-project", cfgs[0].Network))
	assert.Equal(t, "projects/my-project/regions/us-central2/subnetworks/default", tpuSubnetworkPath("my-project", "us-central2-b", cfgs[0].Subnetwork))
	assert.Equal(t, []any{"34.1.2.3"}, tpuExternalIps(n.NetworkEndpoints))
	assert.True(t, tpuHasPublicIp(cfgs, n.NetworkEndpoints))
	assert.False(t, tpuUsesDefaultServiceAccount(n.ServiceAccount))
	assert.False(t, tpuHasFullCloudPlatformScope(n.ServiceAccount))
	assert.True(t, n.SchedulingConfig.Spot)
	assert.True(t, n.ShieldedInstanceConfig.EnableSecureBoot)
	assert.Equal(t, "projects/kms/locations/us-central2/keyRings/r/cryptoKeys/k", n.BootDiskConfig.CustomerEncryptionKey.KmsKeyName)

	endpoints := tpuNetworkEndpoints(n.NetworkEndpoints)
	require.Len(t, endpoints, 2)
	assert.Equal(t, map[string]any{"ipAddress": "10.130.0.3", "port": int64(8470), "externalIp": ""}, endpoints[1])

	m := tpuUpcomingMaintenance(n.UpcomingMaintenance)
	assert.Equal(t, "SCHEDULED", m["type"])
	assert.Equal(t, true, m["canReschedule"])
	assert.Nil(t, tpuUpcomingMaintenance(nil))
}

func TestTpuNameWithoutProject(t *testing.T) {
	// Synthetic: a node names its queued resource by project number, the
	// queued resource listing by project id.
	assert.Equal(t,
		tpuNameWithoutProject("projects/my-project/locations/us-central2-b/queuedResources/qr-1"),
		tpuNameWithoutProject("projects/123456789/locations/us-central2-b/queuedResources/qr-1"))
	assert.NotEqual(t,
		tpuNameWithoutProject("projects/p/locations/us-central2-b/queuedResources/qr-1"),
		tpuNameWithoutProject("projects/p/locations/us-central1-a/queuedResources/qr-1"))
	assert.Equal(t, "qr-1", tpuNameWithoutProject("qr-1"))
}

func TestTpuLocationOf(t *testing.T) {
	assert.Equal(t, "europe-west4-a", tpuLocationOf("projects/p/locations/europe-west4-a/acceleratorTypes/v5p-8"))
	assert.Equal(t, "", tpuLocationOf("projects/p"))
	assert.Equal(t, "", tpuLocationOf(""))
}

func TestTpuNetworkPaths(t *testing.T) {
	// Synthetic: the API accepts and may return either a bare name or a path.
	assert.Equal(t, "projects/p/global/networks/vpc", tpuNetworkPath("p", "vpc"))
	assert.Equal(t, "projects/other/global/networks/vpc", tpuNetworkPath("p", "projects/other/global/networks/vpc"))
	assert.Equal(t, "", tpuNetworkPath("p", ""))

	assert.Equal(t, "projects/p/regions/europe-west4/subnetworks/sn", tpuSubnetworkPath("p", "europe-west4-a", "sn"))
	assert.Equal(t, "projects/o/regions/r/subnetworks/sn", tpuSubnetworkPath("p", "europe-west4-a", "projects/o/regions/r/subnetworks/sn"))
	assert.Equal(t, "", tpuSubnetworkPath("p", "europe-west4-a", ""))

	assert.Equal(t, "us-central2", zoneRegion("us-central2-b"))
	assert.Equal(t, "global", zoneRegion("global"))
}

func TestTpuServiceAccountPredicates(t *testing.T) {
	// Synthetic: Cloud TPU uses the Compute Engine default account when no
	// email is set, and grants all Cloud APIs when no scope is set.
	cases := []struct {
		name        string
		sa          *tpu.ServiceAccount
		wantDefault bool
		wantFull    bool
	}{
		{"absent", nil, true, true},
		{"empty", &tpu.ServiceAccount{}, true, true},
		{"default by email", &tpu.ServiceAccount{Email: "123-compute@developer.gserviceaccount.com", Scope: []string{"https://www.googleapis.com/auth/cloud-platform"}}, true, true},
		{"custom, short cloud-platform scope", &tpu.ServiceAccount{Email: "a@p.iam.gserviceaccount.com", Scope: []string{"cloud-platform"}}, false, true},
		{"custom, narrow scope", &tpu.ServiceAccount{Email: "a@p.iam.gserviceaccount.com", Scope: []string{"https://www.googleapis.com/auth/devstorage.read_only"}}, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.wantDefault, tpuUsesDefaultServiceAccount(c.sa))
			assert.Equal(t, c.wantFull, tpuHasFullCloudPlatformScope(c.sa))
		})
	}
}

func TestTpuNetworkConfigs(t *testing.T) {
	single := &tpu.NetworkConfig{Network: "a"}
	multi := []*tpu.NetworkConfig{{Network: "b"}, {Network: "c"}}
	// Synthetic: the two fields are mutually exclusive in the API.
	assert.Equal(t, []*tpu.NetworkConfig{single}, tpuNetworkConfigs(&tpu.Node{NetworkConfig: single}))
	assert.Equal(t, multi, tpuNetworkConfigs(&tpu.Node{NetworkConfigs: multi}))
	assert.Nil(t, tpuNetworkConfigs(&tpu.Node{}))
	assert.Nil(t, tpuNetworkConfigs(nil))
}

func TestTpuHasPublicIp(t *testing.T) {
	// Synthetic: a stopped node has no endpoints but its config requests external IPs.
	assert.True(t, tpuHasPublicIp([]*tpu.NetworkConfig{{EnableExternalIps: true}}, nil))
	assert.True(t, tpuHasPublicIp(nil, []*tpu.NetworkEndpoint{{AccessConfig: &tpu.AccessConfig{ExternalIp: "34.1.2.3"}}}))
	assert.False(t, tpuHasPublicIp([]*tpu.NetworkConfig{{EnableExternalIps: false}, nil}, []*tpu.NetworkEndpoint{{IpAddress: "10.0.0.2"}, {AccessConfig: &tpu.AccessConfig{}}, nil}))
	assert.False(t, tpuHasPublicIp(nil, nil))
	assert.Equal(t, []any{}, tpuExternalIps(nil))
}

func TestTpuQueuedResourceTier(t *testing.T) {
	assert.Equal(t, "SPOT", tpuQueuedResourceTier(&tpu.QueuedResource{Spot: &tpu.Spot{}}))
	assert.Equal(t, "GUARANTEED", tpuQueuedResourceTier(&tpu.QueuedResource{Guaranteed: &tpu.Guaranteed{MinDuration: "3600s"}}))
	assert.Equal(t, "", tpuQueuedResourceTier(&tpu.QueuedResource{}))
	assert.Equal(t, "", tpuQueuedResourceTier(nil))
}

func TestTpuQueuedResourceDecode(t *testing.T) {
	// Synthetic: a queued resource as the v2 API documents it.
	const raw = `{
	  "name": "projects/p/locations/us-central2-b/queuedResources/qr-1",
	  "spot": {},
	  "queueingPolicy": {"validUntilTime": "2026-12-31T00:00:00Z", "validInterval": {"startTime": "2026-12-01T00:00:00Z"}},
	  "state": {"state": "FAILED", "stateInitiator": "SERVICE", "failedData": {"error": {"code": 8, "message": "out of capacity"}}},
	  "tpu": {"nodeSpec": [{"parent": "projects/p/locations/us-central2-b", "multisliceParams": {"nodeCount": 2, "nodeIdPrefix": "np"}, "node": {"acceleratorType": "v4-8"}}]}
	}`
	var qr tpu.QueuedResource
	require.NoError(t, json.Unmarshal([]byte(raw), &qr))
	assert.Equal(t, "SPOT", tpuQueuedResourceTier(&qr))
	assert.Equal(t, "out of capacity", qr.State.FailedData.Error.Message)
	require.NotNil(t, parseTime(qr.QueueingPolicy.ValidUntilTime))
	require.NotNil(t, parseTime(qr.QueueingPolicy.ValidInterval.StartTime))
	assert.Nil(t, parseTime(qr.QueueingPolicy.ValidInterval.EndTime))
	require.Len(t, qr.Tpu.NodeSpec, 1)
	assert.Equal(t, int64(2), qr.Tpu.NodeSpec[0].MultisliceParams.NodeCount)
	assert.Equal(t, "us-central2-b", tpuLocationOf(qr.Tpu.NodeSpec[0].Parent))
}

func TestTpuLocationParent(t *testing.T) {
	// Synthetic: zones and regions as locations.list reports them.
	assert.Equal(t, "projects/p1/locations/us-central2-b", tpuLocationParent("p1", "us-central2-b"))
	assert.Equal(t, "projects/p1/locations/us-central1", tpuLocationParent("p1", "us-central1"))
	// Synthetic: anything else is dropped before it reaches a request path.
	for _, id := range []string{"", "global", "us-central1-b/../../x", "US-CENTRAL1-A", "us-central1-ab", "us central1"} {
		assert.Equal(t, "", tpuLocationParent("p1", id), id)
	}
	assert.Equal(t, "", tpuLocationParent("", "us-central2-b"))
}

func TestTpuRefInProject(t *testing.T) {
	// Synthetic: references as a TPU node reports them.
	assert.True(t, tpuRefInProject("projects/p1/zones/us-central2-b/disks/d", "p1"))
	assert.True(t, tpuRefInProject("https://www.googleapis.com/compute/v1/projects/p1/global/networks/default", "p1"))
	assert.True(t, tpuRefInProject("https://compute.googleapis.com/compute/v1/projects/p1/regions/us-central2/subnetworks/s", "p1"))
	// Synthetic: a Shared VPC host project or another project is not looked up.
	assert.False(t, tpuRefInProject("projects/host/global/networks/shared", "p1"))
	assert.False(t, tpuRefInProject("zones/us-central2-b/disks/d", "p1"))
	assert.False(t, tpuRefInProject("projects/p1/zones/z/disks/d", ""))
}
