// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/vmware/govmomi/vim25/types"
)

// Synthetic: a host whose VM list names a virtual machine the connection
// cannot see; no target showed this.
func TestResolveVms(t *testing.T) {
	ref := func(moid string) types.ManagedObjectReference {
		return types.ManagedObjectReference{Type: "VirtualMachine", Value: moid}
	}
	web, db := &mqlVsphereVm{}, &mqlVsphereVm{}
	inv := &vsphereInventory{vms: map[string]*mqlVsphereVm{
		ref("vm-101").Encode(): web,
		ref("vm-102").Encode(): db,
	}}

	got := inv.resolveVms([]types.ManagedObjectReference{ref("vm-102"), ref("vm-999"), ref("vm-101")})
	assert.Len(t, got, 2, "a reference outside the inventory is left out")
	assert.Same(t, db, got[0], "in the order the host lists them")
	assert.Same(t, web, got[1])

	// A host reference with the same id is another object.
	assert.Empty(t, inv.resolveVms([]types.ManagedObjectReference{{Type: "HostSystem", Value: "vm-101"}}))
	assert.Empty(t, inv.resolveVms(nil))
}
