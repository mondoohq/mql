// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/IBM-Cloud/power-go-client/power/models"
	"github.com/go-openapi/strfmt"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestPowerInstanceArgs(t *testing.T) {
	id, name, procs := "pvm-1", "aix-1", 0.5
	args := powerInstanceArgs(&models.PVMInstanceReference{
		PvmInstanceID: &id,
		ServerName:    &name,
		Crn:           "crn:v1:bluemix:public:power-iaas:wdc06:a/acc:ws::pvm-instance:pvm-1",
		Processors:    &procs,
		Networks: []*models.PVMInstanceNetwork{
			{IPAddress: "10.0.0.5", ExternalIP: "203.0.113.9", NetworkID: "n-1"},
			{IPAddress: "10.1.0.5", NetworkID: "n-2"},
			nil,
		},
	})
	assert.Equal(t, []any{"10.0.0.5", "10.1.0.5"}, args["ipAddresses"].Value)
	assert.Equal(t, []any{"203.0.113.9"}, args["externalIps"].Value)
	assert.Equal(t, 0.5, args["processors"].Value)
	// A zero creation date is absent, not year 1.
	assert.Nil(t, args["createdAt"].Value)
}

func TestPowerTime(t *testing.T) {
	assert.Nil(t, powerTime(strfmt.DateTime{}).Value)
}

func TestPowerInstanceArgsUpdatedAt(t *testing.T) {
	updated := strfmt.DateTime(time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC))
	args := powerInstanceArgs(&models.PVMInstanceReference{UpdatedDate: updated})
	assert.Equal(t, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), *args["updatedAt"].Value.(*time.Time))
	assert.Nil(t, powerInstanceArgs(&models.PVMInstanceReference{})["updatedAt"].Value, "an absent update date is null")
}

func powerNetwork(id, typ string) *mqlIbmPowerNetwork {
	n := &mqlIbmPowerNetwork{}
	n.Id = plugin.TValue[string]{Data: id, State: plugin.StateIsSet}
	n.Type = plugin.TValue[string]{Data: typ, State: plugin.StateIsSet}
	return n
}

func TestPublicNetworks(t *testing.T) {
	// Synthetic: one network of each type.
	pub := powerNetwork("n-pub", "pub-vlan")
	priv := powerNetwork("n-priv", "vlan")
	dhcp := powerNetwork("n-dhcp", "dhcp-vlan")
	assert.Equal(t, []any{pub}, publicNetworks([]any{priv, pub, dhcp}))
	assert.Equal(t, []any{}, publicNetworks([]any{priv}))
}

func TestPowerNsgRefsCovers(t *testing.T) {
	str := func(s string) *string { return &s }
	// Synthetic: an instance with two network interfaces; the first names
	// its group.
	refs := newPowerNsgRefs([]*models.PVMInstanceNetwork{
		{IPAddress: "10.0.0.5", NetworkInterfaceID: "nic-1", NetworkSecurityGroupIDs: []string{"nsg-1"}},
		{IPAddress: "10.1.0.5", NetworkInterfaceID: "nic-2"},
		nil,
	})

	assert.True(t, refs.covers(&models.NetworkSecurityGroup{ID: str("nsg-1")}), "the instance names the group")
	assert.True(t, refs.covers(&models.NetworkSecurityGroup{ID: str("nsg-2"), Members: []*models.NetworkSecurityGroupMember{
		{ID: str("m-1"), Type: str("network-interface"), Target: str("nic-2")},
	}}), "the group lists one of the instance's interfaces")
	assert.True(t, refs.covers(&models.NetworkSecurityGroup{ID: str("nsg-3"), Members: []*models.NetworkSecurityGroupMember{
		{ID: str("m-2"), Type: str("ipv4-address"), Target: str("10.1.0.5")},
	}}), "the group lists one of the instance's addresses")

	other := &models.NetworkSecurityGroup{ID: str("nsg-4"), Members: []*models.NetworkSecurityGroupMember{
		{ID: str("m-3"), Type: str("network-interface"), Target: str("nic-9")},
		// An address under the interface type is not the same member.
		{ID: str("m-4"), Type: str("network-interface"), Target: str("10.0.0.5")},
		{ID: str("m-5"), Type: str("ipv4-address")},
		nil,
	}}
	assert.False(t, refs.covers(other))
	assert.False(t, refs.covers(nil))
	assert.False(t, newPowerNsgRefs(nil).covers(&models.NetworkSecurityGroup{ID: str("nsg-1")}))
}
