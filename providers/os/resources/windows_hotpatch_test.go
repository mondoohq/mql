// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	detwin "go.mondoo.com/mql/providers/os/detector/windows"
	"go.mondoo.com/mql/providers/os/resources/windows"
	"go.mondoo.com/mql/utils/syncx"
)

func newWindowsHotpatch(t *testing.T, pf *inventory.Platform, stdout string) *mqlWindowsHotpatch {
	t.Helper()
	data := &mock.TomlData{Commands: map[string]*mock.Command{}}
	if stdout != "" {
		data.Commands[detwin.HotpatchStateCommand(pf.Arch)] = &mock.Command{Stdout: stdout}
	}
	conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithData(data))
	require.NoError(t, err)
	return &mqlWindowsHotpatch{MqlRuntime: &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}}
}

func hotpatchTestPlatform(title, version, build, arch, productType string) *inventory.Platform {
	return &inventory.Platform{
		Name:    "windows",
		Title:   title,
		Version: version,
		Build:   build,
		Arch:    arch,
		Family:  []string{"windows", "os"},
		Labels:  map[string]string{"windows.mondoo.com/product-type": productType},
	}
}

func TestWindowsHotpatchServer(t *testing.T) {
	pf := hotpatchTestPlatform("Windows Server 2025 Datacenter", "26100", "4652", "AMD64", "3")

	t.Run("enrolled", func(t *testing.T) {
		r := newWindowsHotpatch(t, pf, `{"Name":"Hotpatch Enrollment Package","HotPatchTableSize":"4096","EnableVirtualizationBasedSecurity":"1","VirtualizationBasedSecurityStatus":"2","AllowRebootlessUpdates":"1"}`)
		assert.True(t, r.GetEligible().Data)
		assert.True(t, r.GetEnrolled().Data)
		assert.Equal(t, detwin.HotpatchPackage, r.GetEnrollmentPackage().Data)
		assert.Equal(t, int64(4096), r.GetHotPatchTableSize().Data)
		assert.True(t, r.GetVbsConfigured().Data)
		assert.True(t, r.GetVbsRunning().Data)
		// the client policy is null on servers even when the value exists
		require.NoError(t, r.GetRebootlessUpdatesPolicy().Error)
		assert.True(t, r.GetRebootlessUpdatesPolicy().IsNull())
	})

	t.Run("not enrolled, values absent", func(t *testing.T) {
		r := newWindowsHotpatch(t, pf, `{}`)
		assert.True(t, r.GetEligible().Data)
		assert.False(t, r.GetEnrolled().Data)
		assert.False(t, r.GetEnrolled().IsNull())
		assert.True(t, r.GetEnrollmentPackage().IsNull(), "an absent package is null, like the other absent values")
		assert.True(t, r.GetHotPatchTableSize().IsNull())
		assert.True(t, r.GetVbsConfigured().IsNull())
		assert.True(t, r.GetVbsRunning().IsNull(), "without a WMI answer the running state is null, not false")
		assert.True(t, r.GetServicingBranch().IsNull(), "an absent branch is null")
	})

	t.Run("Azure Edition on the hotpatch branch", func(t *testing.T) {
		r := newWindowsHotpatch(t, pf, `{"Branch":"lt_release_svc_hotpatch_prod1","HotPatchTableSize":"8192","EnableVirtualizationBasedSecurity":"1"}`)
		assert.True(t, r.GetEnrolled().Data)
		assert.Equal(t, "lt_release_svc_hotpatch_prod1", r.GetServicingBranch().Data)
		assert.True(t, r.GetEnrollmentPackage().IsNull())
	})

	t.Run("baseline branch is reported and not enrolled", func(t *testing.T) {
		r := newWindowsHotpatch(t, pf, `{"Branch":"lt_release_svc_prod1","HotPatchTableSize":"8192","EnableVirtualizationBasedSecurity":"1"}`)
		assert.False(t, r.GetEnrolled().Data)
		assert.Equal(t, "lt_release_svc_prod1", r.GetServicingBranch().Data)
	})

	t.Run("enrollment needs a non-zero table size", func(t *testing.T) {
		r := newWindowsHotpatch(t, pf, `{"Name":"Hotpatch Enrollment Package","HotPatchTableSize":"0","EnableVirtualizationBasedSecurity":"1"}`)
		assert.False(t, r.GetEnrolled().Data)
		assert.Equal(t, int64(0), r.GetHotPatchTableSize().Data)
		assert.False(t, r.GetHotPatchTableSize().IsNull())
	})

	t.Run("Server 2019 is not eligible and never enrolled", func(t *testing.T) {
		r := newWindowsHotpatch(t, hotpatchTestPlatform("Windows Server 2019 Datacenter", "17763", "1", "AMD64", "3"),
			`{"Name":"Hotpatch Enrollment Package","HotPatchTableSize":"4096","EnableVirtualizationBasedSecurity":"1"}`)
		assert.False(t, r.GetEligible().Data)
		assert.False(t, r.GetEnrolled().Data)
		assert.Equal(t, detwin.HotpatchPackage, r.GetEnrollmentPackage().Data, "raw values are reported regardless")
	})
}

func TestWindowsHotpatchClient(t *testing.T) {
	configured := `{"AllowRebootlessUpdates":"1","EnableVirtualizationBasedSecurity":"1","VirtualizationBasedSecurityStatus":"2"}`

	t.Run("configured x64 Enterprise", func(t *testing.T) {
		r := newWindowsHotpatch(t, hotpatchTestPlatform("Windows 11 Enterprise", "26100", "3000", "AMD64", "1"), configured)
		assert.True(t, r.GetEligible().Data)
		assert.True(t, r.GetEnrolled().Data)
		assert.True(t, r.GetRebootlessUpdatesPolicy().Data)
		assert.True(t, r.GetVbsRunning().Data)
		assert.True(t, r.GetEnrollmentPackage().IsNull())
		assert.True(t, r.GetHotPatchTableSize().IsNull())
	})

	t.Run("VBS configured but not running", func(t *testing.T) {
		r := newWindowsHotpatch(t, hotpatchTestPlatform("Windows 11 Pro", "26100", "3000", "AMD64", "1"),
			`{"AllowRebootlessUpdates":"1","EnableVirtualizationBasedSecurity":"1","VirtualizationBasedSecurityStatus":"1"}`)
		assert.True(t, r.GetEligible().Data)
		assert.False(t, r.GetEnrolled().Data)
		assert.True(t, r.GetVbsConfigured().Data)
		assert.False(t, r.GetVbsRunning().Data)
		assert.False(t, r.GetVbsRunning().IsNull())
	})

	t.Run("policy absent", func(t *testing.T) {
		r := newWindowsHotpatch(t, hotpatchTestPlatform("Windows 11 Enterprise", "26100", "3000", "AMD64", "1"), `{"VirtualizationBasedSecurityStatus":"2"}`)
		assert.False(t, r.GetEnrolled().Data)
		assert.True(t, r.GetRebootlessUpdatesPolicy().IsNull())
	})

	t.Run("arm64 below the arm64 minimum UBR", func(t *testing.T) {
		r := newWindowsHotpatch(t, hotpatchTestPlatform("Windows 11 Enterprise", "26100", "3000", "ARM64", "1"), configured)
		assert.False(t, r.GetEligible().Data)
		assert.False(t, r.GetEnrolled().Data)
		assert.True(t, r.GetRebootlessUpdatesPolicy().Data, "the raw policy is still reported")
	})

	t.Run("arm64 at the arm64 minimum UBR", func(t *testing.T) {
		r := newWindowsHotpatch(t, hotpatchTestPlatform("Windows 11 Enterprise", "26100", "4929", "ARM64", "1"), configured)
		assert.True(t, r.GetEligible().Data)
		assert.True(t, r.GetEnrolled().Data)
	})

	t.Run("Home edition", func(t *testing.T) {
		r := newWindowsHotpatch(t, hotpatchTestPlatform("Windows 11 Home", "26200", "6000", "AMD64", "1"), configured)
		assert.False(t, r.GetEligible().Data)
		assert.False(t, r.GetEnrolled().Data)
	})
}

func TestWindowsHotpatchUnknownPlatform(t *testing.T) {
	r := newWindowsHotpatch(t, hotpatchTestPlatform("Windows", "", "", "AMD64", ""), `{}`)
	assert.True(t, r.GetEligible().IsNull())
	assert.True(t, r.GetEnrolled().IsNull())
}

func TestWindowsHotpatchReadFailure(t *testing.T) {
	r := newWindowsHotpatch(t, hotpatchTestPlatform("Windows Server 2022 Datacenter: Azure Edition", "20348", "2762", "AMD64", "3"), "")
	// eligibility needs only the platform
	assert.True(t, r.GetEligible().Data)
	assert.Error(t, r.GetEnrolled().Error)
	assert.Error(t, r.GetVbsRunning().Error)
}

func TestWindowsHotpatchNotWindows(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "ubuntu", Family: []string{"debian", "linux", "unix", "os"}}})
	require.NoError(t, err)
	r := &mqlWindowsHotpatch{MqlRuntime: &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}}
	assert.Error(t, r.GetEligible().Error)
	assert.Error(t, r.GetEnrolled().Error)
}

func TestWindowsHotpatchUpdates(t *testing.T) {
	pf := hotpatchTestPlatform("Windows Server 2025 Datacenter Azure Edition", "26100", "33922", "AMD64", "3")
	newHotpatch := func(t *testing.T, stdout string, exit int) *mqlWindowsHotpatch {
		data := &mock.TomlData{Commands: map[string]*mock.Command{
			windows.HotpatchUpdatesCommand(): {Stdout: stdout, ExitStatus: exit},
		}}
		conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithData(data))
		require.NoError(t, err)
		return &mqlWindowsHotpatch{MqlRuntime: &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}}
	}

	// Measured: Windows Server 2025 Datacenter Azure Edition, hotpatching on,
	// 2026-12-13; the command output of that host.
	t.Run("installed hotpatch", func(t *testing.T) {
		got, err := newHotpatch(t, `[{"PackageName":"Package_for_HotpatchFix_33922~31bf3856ad364e35~amd64~~26100.33922.1.0","Identifier":"KB5143588","ReleaseType":"Security Update","InstallTimeHigh":31295591,"InstallTimeLow":93732572}]`, 0).updates()
		require.NoError(t, err)
		require.Len(t, got, 1)
		e := got[0].(*mqlWindowsUpdateEntry)
		assert.Equal(t, "KB5143588", e.KbId.Data)
		assert.Equal(t, "Package_for_HotpatchFix_33922~31bf3856ad364e35~amd64~~26100.33922.1.0", e.UpdateId.Data)
		assert.Equal(t, "Security Updates", e.Classification.Data)
		require.NotNil(t, e.Date.Data)
		assert.Equal(t, 2026, e.Date.Data.Year())
	})

	// Synthetic: a host without hotpatches.
	t.Run("none installed", func(t *testing.T) {
		got, err := newHotpatch(t, "[]", 0).updates()
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	// Synthetic: a failed command is an error, not an empty list, even when it
	// printed a list before failing.
	t.Run("command fails", func(t *testing.T) {
		_, err := newHotpatch(t, "[]", 1).updates()
		require.Error(t, err)
	})

	// Synthetic: not applicable off Windows.
	t.Run("not windows", func(t *testing.T) {
		conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "ubuntu", Family: []string{"linux", "unix", "os"}}})
		require.NoError(t, err)
		w := &mqlWindowsHotpatch{MqlRuntime: &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}}
		_, err = w.updates()
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrNotApplicable), err)
	})
}
