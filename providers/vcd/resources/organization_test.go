// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vmware/go-vcloud-director/v3/govcd"
	"github.com/vmware/go-vcloud-director/v3/types/v56"
)

func TestVmsWithTheSameName(t *testing.T) {
	runtime := newTestRuntime()

	// Synthetic: two virtual machines named "web" in different vApps, as
	// query records with an href and no id.
	one, err := newMqlVcdVm(runtime, &types.QueryResultVMRecordType{HREF: "https://vcd.example.com/api/vApp/vm-1", Name: "web", ContainerName: "blue"})
	require.NoError(t, err)
	two, err := newMqlVcdVm(runtime, &types.QueryResultVMRecordType{HREF: "https://vcd.example.com/api/vApp/vm-2", Name: "web", ContainerName: "green"})
	require.NoError(t, err)
	assert.Equal(t, "blue", one.(*mqlVcdVm).ContainerName.Data)
	assert.Equal(t, "green", two.(*mqlVcdVm).ContainerName.Data)

	again, err := newMqlVcdVm(runtime, &types.QueryResultVMRecordType{HREF: "https://vcd.example.com/api/vApp/vm-1", Name: "web"})
	require.NoError(t, err)
	assert.Same(t, one, again)
}

func TestVdcsWithTheSameName(t *testing.T) {
	runtime := newTestRuntime()

	// Synthetic: a VDC named "prod" in two organizations.
	one, err := newMqlVcdVdc(runtime, &govcd.Vdc{Vdc: &types.Vdc{ID: "urn:vcloud:vdc:1", Name: "prod", VMQuota: 10}})
	require.NoError(t, err)
	two, err := newMqlVcdVdc(runtime, &govcd.Vdc{Vdc: &types.Vdc{ID: "urn:vcloud:vdc:2", Name: "prod", VMQuota: 20}})
	require.NoError(t, err)
	assert.Equal(t, int64(10), one.VmQuota.Data)
	assert.Equal(t, int64(20), two.VmQuota.Data)
}

func TestVdcGroupsWithTheSameName(t *testing.T) {
	runtime := newTestRuntime()

	// Synthetic: a VDC group named "prod" in two organizations.
	one, err := newMqlVcdVdcGroup(runtime, &types.VdcGroup{Id: "urn:vcloud:vdcGroup:1", Name: "prod", DfwEnabled: true})
	require.NoError(t, err)
	two, err := newMqlVcdVdcGroup(runtime, &types.VdcGroup{Id: "urn:vcloud:vdcGroup:2", Name: "prod"})
	require.NoError(t, err)
	assert.True(t, one.(*mqlVcdVdcGroup).DfwEnabled.Data)
	assert.False(t, two.(*mqlVcdVdcGroup).DfwEnabled.Data)
}
