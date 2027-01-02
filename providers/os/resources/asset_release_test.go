// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/detector"
)

// Measured: the recordings of real hosts that platform detection is tested with.
func TestAssetRelease(t *testing.T) {
	tests := []struct {
		recording string
		release   string
		edition   string
	}{
		{"detect-windows11-24h2.toml", "24H2", "Enterprise LTSC"},
		{"detect-windows2016.toml", "2016", "Standard Evaluation"},
		{"detect-windows2019.toml", "2019", "Datacenter"},
		{"detect-windows2022.toml", "2022", "Datacenter"},
		{"detect-windows2025.toml", "2025", "Datacenter"},
		{"detect-windows2025-azure-edition-hotpatch.toml", "2025", "Datacenter Azure Edition"},
		{"detect-rhel-8.toml", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.recording, func(t *testing.T) {
			asset := &inventory.Asset{}
			conn, err := mock.New(0, asset, mock.WithPath("../detector/testdata/"+tt.recording))
			require.NoError(t, err)
			pf, ok := detector.DetectOS(conn)
			require.True(t, ok)
			asset.Platform = pf

			res := &mqlAsset{MqlRuntime: &plugin.Runtime{Connection: conn}}
			name := res.GetReleaseName()
			require.NoError(t, name.Error)
			assert.Equal(t, tt.release, name.Data)
			assert.Equal(t, tt.release == "", name.IsNull())

			edition := res.GetReleaseEdition()
			require.NoError(t, edition.Error)
			assert.Equal(t, tt.edition, edition.Data)
			assert.Equal(t, tt.edition == "", edition.IsNull())
		})
	}
}

func TestWindowsReleaseName(t *testing.T) {
	tests := []struct {
		name           string
		title          string
		version        string
		displayVersion string
		want           string
	}{
		// Synthetic: releases that no recording in the repository covers.
		{"server 2012 R2 from WMI", "Microsoft Windows Server 2012 R2 Standard", "9600", "", "2012 R2"},
		{"server 2008 with trademark signs", "Microsoft® Windows Server® 2008 Standard ", "6003", "", "2008"},
		{"server 2008 with (R)", "Windows Server (R) 2008 Standard", "6003", "", "2008"},
		{"server 23H2 annual channel", "Windows Server 23H2 Datacenter", "25398", "23H2", "23H2"},
		{"semi-annual server with display version", "Windows Server Datacenter", "19042", "20H2", "20H2"},
		{"semi-annual server before display version", "Windows Server Datacenter", "18363", "", "1909"},
		{"windows 10 with display version", "Windows 10 Pro", "19045", "22H2", "22H2"},
		{"windows 10 before display version", "Windows 10 Pro", "17763", "", "1809"},
		{"LTSB year is not the release", "Windows 10 Enterprise 2016 LTSB", "14393", "", "1607"},
		{"windows 11 without display version", "Microsoft Windows 11 Pro", "26100", "", ""},
		{"windows 8.1", "Windows 8.1 Pro", "9600", "", ""},
		{"windows 7", "Microsoft Windows 7 Professional", "7601", "", ""},
		{"server title without a release", "Windows Server Datacenter", "99999", "", ""},
		{"title without a product version", "Windows", "26100", "24H2", "24H2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pf := &inventory.Platform{Name: "windows", Title: tt.title, Version: tt.version}
			if tt.displayVersion != "" {
				pf.Labels = map[string]string{"windows.mondoo.com/display-version": tt.displayVersion}
			}
			assert.Equal(t, tt.want, windowsReleaseName(pf))
		})
	}

	// Synthetic: a platform that is not Windows, and a missing platform.
	assert.Empty(t, windowsReleaseName(&inventory.Platform{Name: "macos", Version: "17763"}))
	assert.Empty(t, windowsReleaseName(nil))
}

func TestWindowsReleaseEdition(t *testing.T) {
	// Synthetic: title shapes that no recording in the repository covers.
	tests := map[string]string{
		"Microsoft Windows Server 2012 R2 Standard":               "Standard",
		"Microsoft® Windows Server® 2008 Standard ":               "Standard",
		"Microsoft Windows Server 2022 Datacenter: Azure Edition": "Datacenter Azure Edition",
		"Microsoft Windows Server 2016 Standard Evaluation":       "Standard Evaluation",
		"Windows Server 23H2 Datacenter":                          "Datacenter",
		"Windows Server Datacenter":                               "Datacenter",
		"Windows 10 Pro":                                          "Pro",
		"Windows 11 Enterprise multi-session":                     "Enterprise multi-session",
		"Windows 8.1 Pro":                                         "Pro",
		"Windows Server 2022":                                     "",
		"Windows Server 2012 R2":                                  "",
		"Windows 11":                                              "",
		"Windows":                                                 "",
	}
	for title, want := range tests {
		t.Run(title, func(t *testing.T) {
			assert.Equal(t, want, windowsReleaseEdition(&inventory.Platform{Name: "windows", Title: title}))
		})
	}

	// Synthetic: a platform that is not Windows, and a missing platform.
	assert.Empty(t, windowsReleaseEdition(&inventory.Platform{Name: "macos", Title: "Windows 11 Pro"}))
	assert.Empty(t, windowsReleaseEdition(nil))
}
