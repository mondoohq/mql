// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cpe

import (
	"testing"

	"github.com/facebookincubator/nvdtools/wfn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlatformCPE(t *testing.T) {

	type testdata struct {
		platform    string
		version     string
		workstation bool
		cpe         string
	}

	tests := []testdata{
		{
			platform:    "windows",
			version:     "10000",
			workstation: true,
			cpe:         "cpe:2.3:o:microsoft:windows:10:*:*:*:*:*:*:*",
		},
		{
			platform:    "windows",
			version:     "20000",
			workstation: true,
			cpe:         "cpe:2.3:o:microsoft:windows:11:*:*:*:*:*:*:*",
		},
		{
			platform: "windows",
			version:  "14393",
			cpe:      "cpe:2.3:o:microsoft:windows_server_2016:-:*:*:*:*:*:*:*",
		},
		{
			platform: "windows",
			version:  "17763",
			cpe:      "cpe:2.3:o:microsoft:windows_server_2019:-:*:*:*:*:*:*:*",
		},
		{
			platform: "windows",
			version:  "20348",
			cpe:      "cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*",
		},
		// Measured: Windows Server 23H2 Datacenter (Azure image), build 25398, 2026-12-05.
		{
			platform: "windows",
			version:  "25398",
			cpe:      "cpe:2.3:o:microsoft:windows_server_2022_23h2:-:*:*:*:*:*:*:*",
		},
		// Measured: Windows Server 2025 Datacenter (Desktop and Core), build 26100, 2026-12-05.
		{
			platform: "windows",
			version:  "26100",
			cpe:      "cpe:2.3:o:microsoft:windows_server_2025:-:*:*:*:*:*:*:*",
		},
		{
			platform: "debian",
			version:  "10.7",
			cpe:      "cpe:2.3:o:debian:debian_linux:10.7:*:*:*:*:*:*:*",
		},
		{
			platform: "centos",
			version:  "7.9",
			cpe:      "cpe:2.3:o:centos:centos:7.9:*:*:*:*:*:*:*",
		},
		// CentOS Stream is its own platform name but keeps the centos:centos
		// product: that is the CPE_NAME its own os-release declares, and NVD has
		// no centos_stream product to point at instead. Without an entry of its
		// own PlatformCPE reports no CPE at all for a Stream host.
		{
			platform: "centos-stream",
			version:  "9",
			cpe:      "cpe:2.3:o:centos:centos:9:*:*:*:*:*:*:*",
		},
		{
			platform: "macos",
			version:  "10.14",
			cpe:      "cpe:2.3:o:apple:mac_os_x:10.14.0:*:*:*:*:*:*:*",
		},
		{
			platform: "aix",
			version:  "7.2",
			cpe:      "cpe:2.3:o:ibm:aix:7.2:*:*:*:*:*:*:*",
		},
		{
			platform: "alpine",
			version:  "3.18.4",
			cpe:      "cpe:2.3:o:alpinelinux:alpine_linux:3.18.4:*:*:*:*:*:*:*",
		},
		{
			platform: "ubuntu",
			version:  "20.04",
			cpe:      "cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:lts:*:*:*",
		},
		{
			platform: "ubuntu",
			version:  "22.04",
			cpe:      "cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:lts:*:*:*",
		},
		// SUSE puts the service pack in the update field (os-release CPE_NAME
		// cpe:/o:suse:sles:15:sp7); from SLES 16 on the update is the full
		// version (cpe:/o:suse:sles:16:16.0).
		{
			platform: "sles",
			version:  "15.7",
			cpe:      "cpe:2.3:o:suse:suse_linux_enterprise_server:15:sp7:*:*:*:*:*:*",
		},
		{
			platform: "sles",
			version:  "12.5",
			cpe:      "cpe:2.3:o:suse:suse_linux_enterprise_server:12:sp5:*:*:*:*:*:*",
		},
		{
			platform: "sles",
			version:  "15",
			cpe:      "cpe:2.3:o:suse:suse_linux_enterprise_server:15:*:*:*:*:*:*:*",
		},
		{
			platform: "sles",
			version:  "16.0",
			cpe:      "cpe:2.3:o:suse:suse_linux_enterprise_server:16:16.0:*:*:*:*:*:*",
		},
		{
			platform: "amazonlinux",
			version:  "2",
			cpe:      "cpe:2.3:o:amazon:linux_2:-:*:*:*:*:*:*:*",
		},
		{
			platform: "amazonlinux",
			version:  "2023",
			cpe:      "cpe:2.3:o:amazon:linux_2023:-:*:*:*:*:*:*:*",
		},
	}

	for _, test := range tests {
		cpe, ok := PlatformCPE(test.platform, test.version, test.workstation)
		assert.True(t, ok)
		assert.Equal(t, test.cpe, cpe, "platform: %s, version: %s", test.platform, test.version)
	}
}

// A Windows server build without a known product has no CPE. PlatformCPE
// must report that instead of an empty CPE, which asset.cpes turned into the
// error "invalid cpe: ".
func TestPlatformCPEUnknownWindowsServerBuild(t *testing.T) {
	// Synthetic: Windows Server 2012 R2 (9600) and an unreleased server build;
	// no product is mapped for either.
	for _, version := range []string{"9600", "29999"} {
		cpe, ok := PlatformCPE("windows", version, false)
		assert.False(t, ok, "version %s", version)
		assert.Empty(t, cpe, "version %s", version)
	}
}

func TestPlatformCPEUbuntuLTS(t *testing.T) {
	tests := []struct {
		version string
		lts     bool
	}{
		// Measured: asset.version on Ubuntu 22.04, 24.04, 26.04 and 26.10
		// containers, 2026-12-04. os-release VERSION ends in "LTS" on 22.04,
		// 24.04 and 26.04 ("26.04.1 LTS (Resolute Raccoon)"), not on 26.10.
		{version: "22.04", lts: true},
		{version: "24.04", lts: true},
		{version: "26.04", lts: true},
		{version: "26.10", lts: false},
		// Synthetic: earlier LTS and interim releases; no target showed these.
		{version: "8.04", lts: true},
		{version: "12.04", lts: true},
		{version: "14.04", lts: true},
		{version: "16.04", lts: true},
		{version: "18.04", lts: true},
		{version: "20.04", lts: true},
		{version: "6.06", lts: false},
		{version: "17.04", lts: false},
		{version: "23.04", lts: false},
		{version: "24.10", lts: false},
		{version: "25.04", lts: false},
		// Synthetic: future releases follow the same rule.
		{version: "28.04", lts: true},
		{version: "27.04", lts: false},
		{version: "28.10", lts: false},
		// Synthetic: malformed or point-release versions are not tagged.
		{version: "24.04.1", lts: false},
		{version: "24", lts: false},
	}

	for _, tc := range tests {
		t.Run(tc.version, func(t *testing.T) {
			swEdition := "*"
			if tc.lts {
				swEdition = "lts"
			}
			want := "cpe:2.3:o:canonical:ubuntu_linux:" + tc.version + ":*:*:*:" + swEdition + ":*:*:*"
			cpe, ok := PlatformCPE("ubuntu", tc.version, false)
			assert.True(t, ok)
			assert.Equal(t, want, cpe)
		})
	}
}

func TestOsReleaseCPE(t *testing.T) {
	got, ok := OsReleaseCPE("cpe:/o:suse:sles:15:sp7")
	assert.True(t, ok)
	assert.Equal(t, "cpe:2.3:o:suse:sles:15:sp7:*:*:*:*:*:*", got)

	_, ok = OsReleaseCPE("")
	assert.False(t, ok)
	_, ok = OsReleaseCPE("not a cpe")
	assert.False(t, ok)
}

// Debian sid's version is "forky/sid". Put into the CPE as is, the "/" made
// the formatted string invalid; CPE 2.3 quotes it.
func TestPlatformCPEQuotesTheVersion(t *testing.T) {
	cpe, ok := PlatformCPE("debian", "forky/sid", false)
	require.True(t, ok)
	assert.Equal(t, `cpe:2.3:o:debian:debian_linux:forky\/sid:*:*:*:*:*:*:*`, cpe)
	attr, err := wfn.UnbindFmtString(cpe)
	require.NoError(t, err)
	assert.Equal(t, `forky\/sid`, attr.Version)

	cpe, ok = PlatformCPE("debian", "12.15", false)
	require.True(t, ok)
	assert.Equal(t, "cpe:2.3:o:debian:debian_linux:12.15:*:*:*:*:*:*:*", cpe)
}
