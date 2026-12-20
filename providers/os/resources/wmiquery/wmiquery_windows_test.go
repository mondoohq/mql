// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package wmiquery

import (
	"errors"
	"sync"
	"testing"

	ole "github.com/go-ole/go-ole"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func withQuery(t *testing.T, f func(string, string, []string) ([]Row, error)) {
	t.Helper()
	orig := query
	query = f
	t.Cleanup(func() { query = orig })
}

// The WMI library panics on some failures of its own (COM setup, a nil
// session); Query must turn that into an error.
func TestQueryRecoversPanic(t *testing.T) {
	withQuery(t, func(string, string, []string) ([]Row, error) {
		panic("couldn't initialize the WmiSessionManager")
	})
	rows, err := Query("SELECT Name FROM Win32_OperatingSystem", "Name")
	require.Error(t, err)
	assert.Nil(t, rows)
	assert.Contains(t, err.Error(), "panicked")
	assert.Contains(t, err.Error(), "Win32_OperatingSystem")
}

func TestQueryPassesErrorsAndResults(t *testing.T) {
	want := errors.New("access denied")
	withQuery(t, func(string, string, []string) ([]Row, error) { return nil, want })
	_, err := Query("SELECT x FROM y", "x")
	assert.ErrorIs(t, err, want)

	withQuery(t, func(ns, _ string, props []string) ([]Row, error) {
		assert.Equal(t, `root\cimv2`, ns)
		assert.Equal(t, []string{"Name"}, props)
		return []Row{{"Name": "host"}}, nil
	})
	rows, err := Query("SELECT Name FROM y", "Name")
	require.NoError(t, err)
	assert.Equal(t, "host", rows[0].String("Name"))
}

func TestQueryNamespacePassesNamespace(t *testing.T) {
	withQuery(t, func(ns, _ string, _ []string) ([]Row, error) {
		assert.Equal(t, `root\Microsoft\Windows\DeviceGuard`, ns)
		return nil, nil
	})
	_, err := QueryNamespace(`root\Microsoft\Windows\DeviceGuard`, "SELECT x FROM y", "x")
	require.NoError(t, err)
}

// Real queries on the machine that runs the test.
func TestQueryLive(t *testing.T) {
	rows, err := Query("SELECT Caption, Version, OSType, TotalVisibleMemorySize FROM Win32_OperatingSystem",
		"Caption", "Version", "OSType", "TotalVisibleMemorySize")
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.NotEmpty(t, rows[0].String("Caption"))
	assert.NotEmpty(t, rows[0].String("Version"))

	osType, ok := rows[0].Int64("OSType")
	require.True(t, ok, "OSType is a uint16")
	assert.Equal(t, int64(18), osType, "18 is WINNT")

	// a uint64, which WMI sends as a string
	mem, ok := rows[0].Int64("TotalVisibleMemorySize")
	require.True(t, ok, "TotalVisibleMemorySize: %T %v", rows[0]["TotalVisibleMemorySize"], rows[0]["TotalVisibleMemorySize"])
	assert.Positive(t, mem)
}

// ChassisTypes is the value whose type the struct-based WMI library could not
// read: it panicked when ChassisTypes was declared []uint16.
func TestQueryChassisTypesLive(t *testing.T) {
	rows, err := Query("SELECT ChassisTypes FROM Win32_SystemEnclosure", "ChassisTypes")
	require.NoError(t, err)
	require.NotEmpty(t, rows)
	types, ok := rows[0].Int64s("ChassisTypes")
	require.True(t, ok, "ChassisTypes: %T %v", rows[0]["ChassisTypes"], rows[0]["ChassisTypes"])
	assert.NotEmpty(t, types)
}

func TestQueryUnknownPropertyLive(t *testing.T) {
	_, err := Query("SELECT Caption FROM Win32_OperatingSystem", "NoSuchProperty")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "NoSuchProperty")
}

func TestQueryNoRowsLive(t *testing.T) {
	rows, err := Query("SELECT Name FROM Win32_Service WHERE Name = 'no-such-service-mql'", "Name")
	require.NoError(t, err)
	assert.Empty(t, rows)
}

// A failed query must not read as one that matched nothing: to a caller an
// empty list is an answer.
func TestQueryFailuresLive(t *testing.T) {
	for name, q := range map[string]string{
		"syntax error":     "SELECT FROM WHERE",
		"unknown class":    "SELECT Name FROM Win32_NoSuchClassMql",
		"unknown property": "SELECT Name FROM Win32_Service WHERE NoSuchProperty = 1",
	} {
		rows, err := Query(q, "Name")
		assert.Error(t, err, name)
		assert.Nil(t, rows, name)
	}

	_, err := QueryNamespace(`root\NoSuchNamespaceMql`, "SELECT Name FROM Win32_Service", "Name")
	assert.Error(t, err)
}

func TestEnumError(t *testing.T) {
	assert.NoError(t, enumError(nil))
	assert.NoError(t, enumError(ole.NewError(1)), "S_FALSE ends the rows")
	assert.Error(t, enumError(ole.NewError(0x80041003)), "WBEM_E_ACCESS_DENIED")
	assert.Error(t, enumError(errors.New("other")))
}

// Queries from several goroutines each set COM up on their own locked thread.
func TestQueryConcurrentLive(t *testing.T) {
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			rows, err := Query("SELECT Version FROM Win32_OperatingSystem", "Version")
			if assert.NoError(t, err) && assert.Len(t, rows, 1) {
				assert.NotEmpty(t, rows[0].String("Version"))
			}
		})
	}
	wg.Wait()
}

// Win32_DeviceGuard lives outside root\cimv2. VirtualizationBasedSecurityStatus
// is 0 (not enabled), 1 (enabled, not running) or 2 (running).
func TestQueryNamespaceDeviceGuardLive(t *testing.T) {
	rows, err := QueryNamespace(`root\Microsoft\Windows\DeviceGuard`,
		"SELECT VirtualizationBasedSecurityStatus FROM Win32_DeviceGuard", "VirtualizationBasedSecurityStatus")
	require.NoError(t, err)
	require.Len(t, rows, 1)
	status, ok := rows[0].Int64("VirtualizationBasedSecurityStatus")
	require.True(t, ok, "VirtualizationBasedSecurityStatus: %T %v", rows[0]["VirtualizationBasedSecurityStatus"], rows[0]["VirtualizationBasedSecurityStatus"])
	assert.Contains(t, []int64{0, 1, 2}, status)
}
