// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package detector

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func TestUbuntuProDetection(t *testing.T) {
	// Synthetic: the content follows what ubuntu-pro-client writes on attach;
	// only the file name matters to the detector. ubuntu-pro-client uses
	// one-line .list files up to jammy and deb822 .sources files from noble on
	// (SERIES_NOT_USING_DEB822 in uaclient/apt.py).
	const esmInfraSources = `# Written by ubuntu-pro-client
Types: deb
URIs: https://esm.ubuntu.com/infra/ubuntu
Suites: noble-infra-security noble-infra-updates
Components: main
Signed-By: /usr/share/keyrings/ubuntu-pro-esm-infra.gpg
`
	const esmAppsSources = `# Written by ubuntu-pro-client
Types: deb
URIs: https://esm.ubuntu.com/apps/ubuntu
Suites: noble-apps-security noble-apps-updates
Components: main
Signed-By: /usr/share/keyrings/ubuntu-pro-esm-apps.gpg
`
	const esmInfraList = "deb https://esm.ubuntu.com/infra/ubuntu jammy-infra-security main\n"
	// Measured: the stock deb822 file on Ubuntu 24.04, 26.04 and 26.10
	// containers, 2026-12-04; present without Pro.
	const ubuntuSources = `Types: deb
URIs: http://ports.ubuntu.com/ubuntu-ports/
Suites: noble noble-updates noble-backports
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
`

	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			name:  "esm-infra deb822 (24.04+)",
			files: map[string]string{"/etc/apt/sources.list.d/ubuntu-esm-infra.sources": esmInfraSources},
			want:  "enabled",
		},
		{
			name:  "esm-apps deb822 (24.04+)",
			files: map[string]string{"/etc/apt/sources.list.d/ubuntu-esm-apps.sources": esmAppsSources},
			want:  "enabled",
		},
		{
			name:  "esm-infra one-line list (22.04)",
			files: map[string]string{"/etc/apt/sources.list.d/ubuntu-esm-infra.list": esmInfraList},
			want:  "enabled",
		},
		{
			name:  "stock sources only",
			files: map[string]string{"/etc/apt/sources.list.d/ubuntu.sources": ubuntuSources},
			want:  "disabled",
		},
		{
			name:  "no sources.list.d entries",
			files: map[string]string{},
			want:  "disabled",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := &mock.TomlData{Files: map[string]*mock.MockFileData{}}
			for p, c := range tc.files {
				data.Files[p] = &mock.MockFileData{Content: c}
			}
			conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(data))
			require.NoError(t, err)

			pf := &inventory.Platform{Name: "ubuntu", Metadata: map[string]string{}}
			ok, err := ubuntu.Detect(ubuntu, pf, conn)
			require.NoError(t, err)
			assert.True(t, ok)
			assert.Equal(t, tc.want, pf.Metadata["ubuntu/pro"])
		})
	}
}
