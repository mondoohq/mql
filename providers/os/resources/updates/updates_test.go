// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package updates

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func TestResolveSystemUpdateManager(t *testing.T) {
	// Synthetic: platform names and families as the detector reports them.
	tests := []struct {
		name   string
		family []string
		want   OperatingSystemUpdateManager
	}{
		{"sles", []string{"suse", "linux", "unix", "os"}, &SuseUpdateManager{}},
		{"opensuse-microos", nil, &SuseUpdateManager{}},
		{"opensuse-leap-micro", nil, &SuseUpdateManager{}},
		{"rocky", []string{"redhat", "linux", "unix", "os"}, &DnfUpdateManager{}},
		{"fedora", []string{"redhat", "linux", "unix", "os"}, &DnfUpdateManager{}},
		{"oraclelinux", []string{"redhat", "linux", "unix", "os"}, &DnfUpdateManager{}},
		{"openeuler", []string{"euler", "linux", "unix", "os"}, &DnfUpdateManager{}},
		{"amazonlinux", []string{"linux", "unix", "os"}, &DnfUpdateManager{}},
		{"ubuntu", []string{"debian", "linux", "unix", "os"}, &AptUpdateManager{}},
		{"pop", []string{"debian", "linux", "unix", "os"}, &AptUpdateManager{}},
		{"linuxmint", []string{"debian", "linux", "unix", "os"}, &AptUpdateManager{}},
		{"windows", []string{"windows", "os"}, &WindowsUpdateManager{}},
		{"macos", []string{"darwin", "bsd", "unix", "os"}, &MacosUpdateManager{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := mock.New(0, &inventory.Asset{
				Platform: &inventory.Platform{Name: tc.name, Family: tc.family},
			})
			require.NoError(t, err)
			um, err := ResolveSystemUpdateManager(conn)
			require.NoError(t, err)
			assert.IsType(t, tc.want, um)
		})
	}

	t.Run("unsupported", func(t *testing.T) {
		for _, pf := range []*inventory.Platform{
			{Name: "alpine", Family: []string{"linux", "unix", "os"}},
			{Name: "arch", Family: []string{"arch", "linux", "unix", "os"}},
		} {
			conn, err := mock.New(0, &inventory.Asset{Platform: pf})
			require.NoError(t, err)
			um, err := ResolveSystemUpdateManager(conn)
			assert.Nil(t, um, pf.Name)
			assert.EqualError(t, err, "your platform is not supported by os updates resource", pf.Name)
		}
	})
}
