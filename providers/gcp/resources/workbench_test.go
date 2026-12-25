// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
	notebooksv2 "google.golang.org/api/notebooks/v2"
)

func TestWorkbenchBindingsToIampb(t *testing.T) {
	// Synthetic: a plain binding, a conditional binding and a nil entry.
	got := workbenchBindingsToIampb([]*notebooksv2.Binding{
		{Role: "roles/notebooks.runner", Members: []string{"user:a@example.com", "allUsers"}},
		nil,
		{Role: "roles/notebooks.admin", Members: []string{"group:ml@example.com"}, Condition: &notebooksv2.Expr{
			Title: "until 2027", Expression: `request.time < timestamp("2027-01-01T00:00:00Z")`, Description: "temporary",
		}},
	})
	require.Len(t, got, 2)
	assert.Equal(t, "roles/notebooks.runner", got[0].Role)
	assert.Equal(t, []string{"user:a@example.com", "allUsers"}, got[0].Members)
	assert.Nil(t, got[0].Condition)
	assert.Equal(t, "roles/notebooks.admin", got[1].Role)
	require.NotNil(t, got[1].Condition)
	assert.Equal(t, "until 2027", got[1].Condition.Title)
	assert.Equal(t, `request.time < timestamp("2027-01-01T00:00:00Z")`, got[1].Condition.Expression)
	assert.Equal(t, "temporary", got[1].Condition.Description)

	assert.Empty(t, workbenchBindingsToIampb(nil))
}

func TestNewMqlWorkbenchInstanceUpgradeHistory(t *testing.T) {
	const name = "projects/p1/locations/us-central1-a/instances/nb"

	t.Run("set", func(t *testing.T) {
		// Synthetic: a failed upgrade, a rollback and a nil entry. The first
		// two share a creation time and must stay apart.
		runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
		inst, err := newMqlWorkbenchInstance(runtime, "p1", &notebooksv2.Instance{
			Name:             name,
			EnableManagedEuc: true,
			UpgradeHistory: []*notebooksv2.UpgradeHistoryEntry{
				{Action: "UPGRADE", State: "FAILED", TargetVersion: "m120", CreateTime: "2026-01-02T03:04:05Z"},
				nil,
				{Action: "ROLLBACK", State: "SUCCEEDED", TargetVersion: "m113", CreateTime: "2026-01-02T03:04:05Z"},
			},
		})
		require.NoError(t, err)
		assert.True(t, inst.ManagedEndUserCredentialsEnabled.Data)
		require.Len(t, inst.UpgradeHistory.Data, 2)
		first := inst.UpgradeHistory.Data[0].(*mqlGcpProjectWorkbenchServiceInstanceUpgradeHistoryEntry)
		assert.Equal(t, "UPGRADE", first.Action.Data)
		assert.Equal(t, "FAILED", first.State.Data)
		assert.Equal(t, "m120", first.TargetVersion.Data)
		require.NotNil(t, first.CreatedAt.Data)
		assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), first.CreatedAt.Data.UTC())
		second := inst.UpgradeHistory.Data[1].(*mqlGcpProjectWorkbenchServiceInstanceUpgradeHistoryEntry)
		assert.Equal(t, "ROLLBACK", second.Action.Data)
	})

	t.Run("unset", func(t *testing.T) {
		// Synthetic: an instance that was never upgraded.
		runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
		inst, err := newMqlWorkbenchInstance(runtime, "p1", &notebooksv2.Instance{Name: name})
		require.NoError(t, err)
		assert.False(t, inst.ManagedEndUserCredentialsEnabled.Data)
		assert.False(t, inst.UpgradeHistory.IsNull())
		assert.Empty(t, inst.UpgradeHistory.Data)
	})
}

func TestWorkbenchDisablePublicIp(t *testing.T) {
	// Synthetic: an instance without a GCE setup says nothing about public IPs.
	assert.Nil(t, workbenchDisablePublicIp(nil))

	// Synthetic: the setting is read as given, false included.
	v := workbenchDisablePublicIp(&notebooksv2.GceSetup{DisablePublicIp: true})
	require.NotNil(t, v)
	assert.True(t, *v)

	v = workbenchDisablePublicIp(&notebooksv2.GceSetup{})
	require.NotNil(t, v)
	assert.False(t, *v)
}

func TestWorkbenchGceRefs(t *testing.T) {
	t.Run("nil setup", func(t *testing.T) {
		// Synthetic: an instance whose API record carries no gceSetup.
		sas, nets, subnets := workbenchGceRefs(nil)
		assert.Nil(t, sas)
		assert.Nil(t, nets)
		assert.Nil(t, subnets)
	})

	t.Run("dedupes and skips empty values", func(t *testing.T) {
		// Synthetic: two NICs on the same network, one with no subnet, plus nil
		// entries; no target showed this.
		sas, nets, subnets := workbenchGceRefs(&notebooksv2.GceSetup{
			ServiceAccounts: []*notebooksv2.ServiceAccount{
				{Email: "nb@p1.iam.gserviceaccount.com"},
				nil,
				{Email: ""},
				{Email: "nb@p1.iam.gserviceaccount.com"},
			},
			NetworkInterfaces: []*notebooksv2.NetworkInterface{
				{Network: "projects/p1/global/networks/default", Subnet: "projects/p1/regions/us-central1/subnetworks/default"},
				nil,
				{Network: "projects/p1/global/networks/default"},
				{Network: "projects/host/global/networks/shared", Subnet: "projects/host/regions/us-central1/subnetworks/ml"},
			},
		})
		assert.Equal(t, []string{"nb@p1.iam.gserviceaccount.com"}, sas)
		assert.Equal(t, []string{"projects/p1/global/networks/default", "projects/host/global/networks/shared"}, nets)
		assert.Equal(t, []string{"projects/p1/regions/us-central1/subnetworks/default", "projects/host/regions/us-central1/subnetworks/ml"}, subnets)
	})
}

func TestWorkbenchGceSetupDict(t *testing.T) {
	// Synthetic: Secure Boot off, vTPM on.
	in := &notebooksv2.GceSetup{
		MachineType:            "e2-standard-4",
		ShieldedInstanceConfig: &notebooksv2.ShieldedInstanceConfig{EnableVtpm: true},
	}
	d, err := workbenchGceSetupDict(in)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{
		"machineType":        "e2-standard-4",
		"disablePublicIp":    false,
		"enableIpForwarding": false,
		"shieldedInstanceConfig": map[string]any{
			"enableSecureBoot":          false,
			"enableVtpm":                true,
			"enableIntegrityMonitoring": false,
		},
	}, d)
	assert.Empty(t, in.ShieldedInstanceConfig.ForceSendFields, "the API response is not changed")

	// Synthetic: the API returned no Shielded VM settings, so none are claimed.
	d, err = workbenchGceSetupDict(&notebooksv2.GceSetup{})
	require.NoError(t, err)
	assert.NotContains(t, d, "shieldedInstanceConfig")

	d, err = workbenchGceSetupDict(nil)
	require.NoError(t, err)
	assert.Nil(t, d)
}
