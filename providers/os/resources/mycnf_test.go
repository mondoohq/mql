// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServerUnitCandidates(t *testing.T) {
	wants := "/etc/systemd/system/multi-user.target.wants/"
	for _, tc := range []struct {
		name    string
		enabled []string
		want    []string
	}{
		{
			// Synthetic: a container image, where nothing is enabled; no
			// target showed this.
			name: "nothing enabled",
			want: []string{"mariadb.service", "mysql.service", "mysqld.service"},
		},
		{
			// Measured: opensuse/leap:15.6 container with mariadb 10.11.15 after
			// linking mariadb@sweep2.service into multi-user.target.wants, the
			// link `systemctl enable mariadb@sweep2` creates, 2026-12-04.
			name:    "instance enabled, main service disabled",
			enabled: []string{"mariadb@sweep2.service"},
			want:    []string{"mariadb@sweep2.service", "mariadb.service", "mysql.service", "mysqld.service"},
		},
		{
			// Synthetic: both enabled, several instances, and units that
			// are no server instance; no target showed this.
			name:    "main service enabled",
			enabled: []string{"mysqld@b.service", "mariadb.service", "mariadb@a.service", "getty@tty1.service", "mariadb@.service", "mariadb-extra@a.socket"},
			want:    []string{"mariadb.service", "mariadb@a.service", "mysqld@b.service", "mysql.service", "mysqld.service"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := afero.NewMemMapFs()
			require.NoError(t, fs.MkdirAll(wants, 0o755))
			for _, unit := range tc.enabled {
				require.NoError(t, afero.WriteFile(fs, wants+unit, nil, 0o644))
			}
			assert.Equal(t, tc.want, serverUnitCandidates(&afero.Afero{Fs: fs}))
		})
	}
}

func TestIsServerInstanceUnit(t *testing.T) {
	// Synthetic: names around the template prefixes; no target showed this.
	for unit, want := range map[string]bool{
		"mariadb@sweep2.service": true,
		"mysql@x.service":        true,
		"mysqld@x.service":       true,
		"mariadb@.service":       false,
		"mariadb.service":        false,
		"mariadb@x.socket":       false,
		"postgresql@15.service":  false,
	} {
		assert.Equal(t, want, isServerInstanceUnit(unit), unit)
	}
}
