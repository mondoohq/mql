// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/vsphere/connection/vsimulator"
)

// TestApplianceFields resolves the vCenter appliance fields through the
// runtime against vcsim. Synthetic: SSH access comes from govmomi's appliance
// simulator (disabled by default), the rest from the endpoints vsimulator adds.
func TestApplianceFields(t *testing.T) {
	vs, srv, connRes := newTestService()
	defer vs.Close()

	ssh := rootField(t, srv, connRes.Id, "applianceSshEnabled")
	assert.Equal(t, []byte{0}, ssh.Data.Value)

	assert.Equal(t, vsimulator.ApplianceTimeSync, string(rootField(t, srv, connRes.Id, "applianceTimeSync").Data.Value))

	ntp := rootField(t, srv, connRes.Id, "applianceNtpServers")
	require.Len(t, ntp.Data.Array, 1)
	assert.Equal(t, vsimulator.ApplianceNtpServer, string(ntp.Data.Array[0].Value))

	policy := rootField(t, srv, connRes.Id, "applianceLocalAccountsPolicy")
	policyID := string(policy.Data.Value)
	for name, want := range map[string]int64{
		"maxDays":  vsimulator.ApplianceMaxDays,
		"minDays":  vsimulator.ApplianceMinDays,
		"warnDays": vsimulator.ApplianceWarnDays,
	} {
		got := field(t, srv, connRes.Id, "vsphere.appliance.localAccountsPolicy", policyID, name)
		assert.Equal(t, want, got.Data.RawData().Value, name)
	}
}
