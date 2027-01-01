// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"testing"
	"time"

	"cloud.google.com/go/container/apiv1/containerpb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNodeTaintID(t *testing.T) {
	// Kubernetes taints are uniquely identified by (key, value, effect). A node
	// pool may carry siblings that share any one or two of those — collisions
	// here silently drop taints from the runtime cache.
	cases := []struct {
		name string
		want string
		got  string
	}{
		{
			name: "happy path",
			want: "pool1/taints/dedicated/team-a/NoSchedule",
			got:  nodeTaintID("pool1", "dedicated", "team-a", "NoSchedule"),
		},
		{
			name: "same key, different value",
			want: "pool1/taints/dedicated/team-b/NoSchedule",
			got:  nodeTaintID("pool1", "dedicated", "team-b", "NoSchedule"),
		},
		{
			name: "same key & value, different effect",
			want: "pool1/taints/dedicated/team-a/PreferNoSchedule",
			got:  nodeTaintID("pool1", "dedicated", "team-a", "PreferNoSchedule"),
		},
	}
	seen := make(map[string]string, len(cases))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.got)
			if prev, exists := seen[tc.got]; exists {
				t.Fatalf("id collision: %q produced by both %q and %q", tc.got, prev, tc.name)
			}
			seen[tc.got] = tc.name
		})
	}
}

func TestBuildGKENotificationConfig(t *testing.T) {
	t.Run("nil input returns nil", func(t *testing.T) {
		result, err := buildGKENotificationConfig(nil, "parent", nil)
		require.NoError(t, err)
		assert.Nil(t, result)
	})

	t.Run("nil pubsub returns nil", func(t *testing.T) {
		nc := &containerpb.NotificationConfig{Pubsub: nil}
		result, err := buildGKENotificationConfig(nil, "parent", nc)
		require.NoError(t, err)
		assert.Nil(t, result)
	})
}

func TestGkeRbacInsecureBindings(t *testing.T) {
	t.Run("nil config defaults to secure (both false)", func(t *testing.T) {
		unauth, auth := gkeRbacInsecureBindings(nil)
		assert.False(t, unauth)
		assert.False(t, auth)
	})
	t.Run("flags are surfaced", func(t *testing.T) {
		trueVal, falseVal := true, false
		cfg := &containerpb.RBACBindingConfig{
			EnableInsecureBindingSystemUnauthenticated: &trueVal,
			EnableInsecureBindingSystemAuthenticated:   &falseVal,
		}
		unauth, auth := gkeRbacInsecureBindings(cfg)
		assert.True(t, unauth)
		assert.False(t, auth)
	})
}

func TestNewGkeDatabaseEncryption(t *testing.T) {
	t.Run("no configuration", func(t *testing.T) {
		got := newGkeDatabaseEncryption(nil)
		assert.Equal(t, gkeDatabaseEncryption{}, got)
	})

	t.Run("encrypted with a Cloud KMS key", func(t *testing.T) {
		got := newGkeDatabaseEncryption(&containerpb.DatabaseEncryption{
			State:        containerpb.DatabaseEncryption_ENCRYPTED,
			KeyName:      "projects/p/locations/us-central1/keyRings/r/cryptoKeys/k",
			CurrentState: containerpb.DatabaseEncryption_CURRENT_STATE_ENCRYPTED.Enum(),
		})
		assert.Equal(t, "ENCRYPTED", got.state)
		assert.Equal(t, "CURRENT_STATE_ENCRYPTED", got.currentState)
		assert.Equal(t, "projects/p/locations/us-central1/keyRings/r/cryptoKeys/k", got.keyName)
		assert.Equal(t, map[string]any{
			"state":        "ENCRYPTED",
			"keyName":      "projects/p/locations/us-central1/keyRings/r/cryptoKeys/k",
			"currentState": "CURRENT_STATE_ENCRYPTED",
		}, got.dict)
	})

	t.Run("requested but failed", func(t *testing.T) {
		got := newGkeDatabaseEncryption(&containerpb.DatabaseEncryption{
			State:        containerpb.DatabaseEncryption_ENCRYPTED,
			KeyName:      "projects/p/locations/us-central1/keyRings/r/cryptoKeys/k",
			CurrentState: containerpb.DatabaseEncryption_CURRENT_STATE_ENCRYPTION_ERROR.Enum(),
		})
		assert.Equal(t, "ENCRYPTED", got.state)
		assert.Equal(t, "CURRENT_STATE_ENCRYPTION_ERROR", got.currentState)
	})

	t.Run("not encrypted", func(t *testing.T) {
		got := newGkeDatabaseEncryption(&containerpb.DatabaseEncryption{
			State:        containerpb.DatabaseEncryption_DECRYPTED,
			CurrentState: containerpb.DatabaseEncryption_CURRENT_STATE_DECRYPTED.Enum(),
		})
		assert.Equal(t, "DECRYPTED", got.state)
		assert.Equal(t, "CURRENT_STATE_DECRYPTED", got.currentState)
		assert.Empty(t, got.keyName)
	})

	t.Run("no current state reported", func(t *testing.T) {
		got := newGkeDatabaseEncryption(&containerpb.DatabaseEncryption{
			State: containerpb.DatabaseEncryption_DECRYPTED,
		})
		assert.Equal(t, "DECRYPTED", got.state)
		assert.Empty(t, got.currentState)
		require.Contains(t, got.dict, "currentState")
	})
}

func TestUpgradeInfoTime(t *testing.T) {
	s := func(v string) *string { return &v }
	// Measured: FetchClusterUpgradeInfo on a live zonal GKE 1.36 cluster on the
	// REGULAR channel, 2026-11-23, returned date-only values:
	// endOfStandardSupportTimestamp "2027-08-09",
	// endOfExtendedSupportTimestamp "2028-06-09".
	got := upgradeInfoTime(s("2027-08-09"))
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2027, 8, 9, 0, 0, 0, 0, time.UTC), got.UTC())
	got = upgradeInfoTime(s("2028-06-09"))
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2028, 6, 9, 0, 0, 0, 0, time.UTC), got.UTC())
	// Synthetic: RFC 3339 timestamp, the form the field name suggests.
	got = upgradeInfoTime(s("2027-02-14T00:00:00Z"))
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2027, 2, 14, 0, 0, 0, 0, time.UTC), got.UTC())
	// Synthetic: unset, empty, and unparseable values are null, not year 1.
	assert.Nil(t, upgradeInfoTime(nil))
	assert.Nil(t, upgradeInfoTime(s("")))
	assert.Nil(t, upgradeInfoTime(s("soon")))
}

func TestUpgradeStatusStrings(t *testing.T) {
	// Synthetic: enum values render as their API names.
	assert.Equal(t, []any{"ACTIVE", "MINOR_UPGRADE_PAUSED"}, upgradeStatusStrings([]containerpb.ClusterUpgradeInfo_AutoUpgradeStatus{
		containerpb.ClusterUpgradeInfo_ACTIVE, containerpb.ClusterUpgradeInfo_MINOR_UPGRADE_PAUSED,
	}))
	assert.Equal(t, []any{"MAINTENANCE_WINDOW", "SYSTEM_CONFIG"}, upgradePausedReasonStrings([]containerpb.ClusterUpgradeInfo_AutoUpgradePausedReason{
		containerpb.ClusterUpgradeInfo_MAINTENANCE_WINDOW, containerpb.ClusterUpgradeInfo_SYSTEM_CONFIG,
	}))
	assert.Empty(t, upgradeStatusStrings(nil))
	assert.Empty(t, upgradePausedReasonStrings(nil))
}

func TestGkeClusterCaPem(t *testing.T) {
	// Synthetic: the API reports the CA as base64 of a PEM document.
	pemData := pemFromDer(testCertificateDER(t, "gke-ca"))
	got, err := gkeClusterCaPem(base64.StdEncoding.EncodeToString([]byte(pemData)))
	require.NoError(t, err)
	assert.Equal(t, pemData, got)

	got, err = gkeClusterCaPem("")
	require.NoError(t, err)
	assert.Equal(t, "", got)

	_, err = gkeClusterCaPem("-----BEGIN CERTIFICATE-----")
	assert.Error(t, err)
}

func TestGkeAuthorizedNetworksConfig(t *testing.T) {
	legacy := &containerpb.MasterAuthorizedNetworksConfig{
		Enabled:                     true,
		GcpPublicCidrsAccessEnabled: new(true),
	}
	modern := &containerpb.MasterAuthorizedNetworksConfig{
		Enabled:                           true,
		GcpPublicCidrsAccessEnabled:       new(false),
		PrivateEndpointEnforcementEnabled: new(true),
	}

	// Synthetic: a cluster that reports no authorized-networks config at all; no target showed this.
	t.Run("neither config reported", func(t *testing.T) {
		assert.Nil(t, gkeAuthorizedNetworksConfig(&containerpb.Cluster{}))
	})

	// Synthetic: a response carrying only the legacy cluster-level block; no target showed this.
	t.Run("legacy config only", func(t *testing.T) {
		got := gkeAuthorizedNetworksConfig(&containerpb.Cluster{
			MasterAuthorizedNetworksConfig: legacy, //nolint:staticcheck
		})
		require.NotNil(t, got)
		require.NotNil(t, got.GcpPublicCidrsAccessEnabled)
		assert.True(t, *got.GcpPublicCidrsAccessEnabled)
		// Absent in the response: stays nil so the field reads null, not false.
		assert.Nil(t, got.PrivateEndpointEnforcementEnabled)
	})

	// Synthetic: both blocks present and disagreeing, the modern one wins; no target showed this.
	t.Run("modern config wins over legacy", func(t *testing.T) {
		got := gkeAuthorizedNetworksConfig(&containerpb.Cluster{
			MasterAuthorizedNetworksConfig: legacy, //nolint:staticcheck
			ControlPlaneEndpointsConfig: &containerpb.ControlPlaneEndpointsConfig{
				IpEndpointsConfig: &containerpb.ControlPlaneEndpointsConfig_IPEndpointsConfig{
					AuthorizedNetworksConfig: modern,
				},
			},
		})
		require.NotNil(t, got)
		require.NotNil(t, got.GcpPublicCidrsAccessEnabled)
		assert.False(t, *got.GcpPublicCidrsAccessEnabled)
		require.NotNil(t, got.PrivateEndpointEnforcementEnabled)
		assert.True(t, *got.PrivateEndpointEnforcementEnabled)
	})

	// Synthetic: IP endpoints config without an authorized-networks block falls back to legacy; no target showed this.
	t.Run("modern endpoints config without authorized networks", func(t *testing.T) {
		got := gkeAuthorizedNetworksConfig(&containerpb.Cluster{
			MasterAuthorizedNetworksConfig: legacy, //nolint:staticcheck
			ControlPlaneEndpointsConfig: &containerpb.ControlPlaneEndpointsConfig{
				IpEndpointsConfig: &containerpb.ControlPlaneEndpointsConfig_IPEndpointsConfig{},
			},
		})
		require.NotNil(t, got)
		require.NotNil(t, got.GcpPublicCidrsAccessEnabled)
		assert.True(t, *got.GcpPublicCidrsAccessEnabled)
	})
}

func TestGkeClusterPrivateNodesEnabled(t *testing.T) {
	// Synthetic: neither the network config default nor a private cluster config; no target showed this.
	t.Run("not reported", func(t *testing.T) {
		assert.Nil(t, gkeClusterPrivateNodesEnabled(&containerpb.Cluster{}))
		assert.Nil(t, gkeClusterPrivateNodesEnabled(&containerpb.Cluster{
			NetworkConfig: &containerpb.NetworkConfig{},
		}))
	})

	// Synthetic: the network config default is explicitly false, which is not the same as absent; no target showed this.
	t.Run("network config default false", func(t *testing.T) {
		got := gkeClusterPrivateNodesEnabled(&containerpb.Cluster{
			NetworkConfig: &containerpb.NetworkConfig{DefaultEnablePrivateNodes: new(false)},
		})
		require.NotNil(t, got)
		assert.False(t, *got)
	})

	// Synthetic: the network config default wins over a disagreeing legacy block; no target showed this.
	t.Run("network config default wins over private cluster config", func(t *testing.T) {
		got := gkeClusterPrivateNodesEnabled(&containerpb.Cluster{
			NetworkConfig:        &containerpb.NetworkConfig{DefaultEnablePrivateNodes: new(true)},
			PrivateClusterConfig: &containerpb.PrivateClusterConfig{EnablePrivateNodes: false}, //nolint:staticcheck
		})
		require.NotNil(t, got)
		assert.True(t, *got)
	})

	// Synthetic: only the legacy private cluster config is reported; no target showed this.
	t.Run("legacy private cluster config", func(t *testing.T) {
		got := gkeClusterPrivateNodesEnabled(&containerpb.Cluster{
			PrivateClusterConfig: &containerpb.PrivateClusterConfig{EnablePrivateNodes: true}, //nolint:staticcheck
		})
		require.NotNil(t, got)
		assert.True(t, *got)

		got = gkeClusterPrivateNodesEnabled(&containerpb.Cluster{
			PrivateClusterConfig: &containerpb.PrivateClusterConfig{},
		})
		require.NotNil(t, got)
		assert.False(t, *got)
	})
}

func TestGkeClusterDefaultKubeletReadonlyPortEnabled(t *testing.T) {
	withKubelet := func(kc *containerpb.NodeKubeletConfig) *containerpb.Cluster {
		return &containerpb.Cluster{
			NodePoolDefaults: &containerpb.NodePoolDefaults{
				NodeConfigDefaults: &containerpb.NodeConfigDefaults{NodeKubeletConfig: kc},
			},
		}
	}

	// Synthetic: no node pool defaults, and defaults without a kubelet setting; no target showed this.
	t.Run("no default set", func(t *testing.T) {
		assert.Nil(t, gkeClusterDefaultKubeletReadonlyPortEnabled(&containerpb.Cluster{}))
		assert.Nil(t, gkeClusterDefaultKubeletReadonlyPortEnabled(withKubelet(nil)))
		assert.Nil(t, gkeClusterDefaultKubeletReadonlyPortEnabled(withKubelet(&containerpb.NodeKubeletConfig{})))
	})

	// Synthetic: the port is explicitly closed, which reads false rather than null; no target showed this.
	t.Run("explicitly disabled", func(t *testing.T) {
		got := gkeClusterDefaultKubeletReadonlyPortEnabled(withKubelet(&containerpb.NodeKubeletConfig{
			InsecureKubeletReadonlyPortEnabled: new(false),
		}))
		require.NotNil(t, got)
		assert.False(t, *got)
	})

	// Synthetic: the port is explicitly open; no target showed this.
	t.Run("explicitly enabled", func(t *testing.T) {
		got := gkeClusterDefaultKubeletReadonlyPortEnabled(withKubelet(&containerpb.NodeKubeletConfig{
			InsecureKubeletReadonlyPortEnabled: new(true),
		}))
		require.NotNil(t, got)
		assert.True(t, *got)
	})
}
