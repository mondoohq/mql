// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package selfupdate

import (
	"os"
	"path/filepath"
	"testing"

	homedir "github.com/mitchellh/go-homedir"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: directories and files created here with each mode.
func TestCheckPermissions(t *testing.T) {
	for name, test := range map[string]struct {
		dir, file os.FileMode
		want      string // part of the error, or empty if accepted
	}{
		"as an update creates them": {0o755, 0o755, ""},
		"only for the user":         {0o700, 0o700, ""},
		"directory for the group":   {0o775, 0o755, "bin is writable by"},
		"directory for everyone":    {0o1777, 0o755, "bin is writable by"},
		"file for the group":        {0o755, 0o775, "mql is writable by"},
		"file for others":           {0o755, 0o757, "mql is writable by"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "bin")
			file := filepath.Join(dir, "mql")
			require.NoError(t, os.Mkdir(dir, 0o755))
			require.NoError(t, os.WriteFile(file, nil, 0o755))
			// set explicitly, the umask applies to the modes above
			require.NoError(t, os.Chmod(file, test.file))
			require.NoError(t, os.Chmod(dir, test.dir))

			err := checkPermissions(dir, file)
			if test.want == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, test.want)
			}
		})
	}

	t.Run("nothing staged yet", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "bin")
		assert.NoError(t, checkPermissions(dir, filepath.Join(dir, "mql")))
	})

	t.Run("belongs to another user", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("only root can give a file to another user")
		}
		file := filepath.Join(t.TempDir(), "mql")
		require.NoError(t, os.WriteFile(file, nil, 0o755))
		require.NoError(t, os.Chown(file, 4242, 4242))

		t.Setenv("SUDO_UID", "")
		assert.ErrorContains(t, checkPermissions(file), "belongs to user id 4242")
		t.Setenv("SUDO_UID", "4242")
		assert.NoError(t, checkPermissions(file), "called with sudo by the owner")
	})
}

// Synthetic: user ids made up.
func TestAcceptedOwners(t *testing.T) {
	assert.Equal(t, []int{0, 1000}, acceptedOwners(1000, ""))
	assert.Equal(t, []int{0, 1000}, acceptedOwners(1000, "1001"), "SUDO_UID only counts for root")
	assert.Equal(t, []int{0, 0, 1001}, acceptedOwners(0, "1001"))
	assert.Equal(t, []int{0, 0}, acceptedOwners(0, "someone"))
}

// The staged binary is a script that leaves a file behind when it is run. It
// reports an old version, so that the test process is never replaced by it.
func TestCheckLocalAndUpdate_StagedBinaryPermissions(t *testing.T) {
	homedir.DisableCache = true
	t.Cleanup(func() { homedir.DisableCache = false })
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(EnvAutoUpdate, "")
	t.Setenv(EnvAutoUpdateEngine, "")

	binPath, err := getBinPath()
	require.NoError(t, err)
	require.Equal(t, filepath.Join(home, ".config", "mondoo", "bin"), binPath)
	require.NoError(t, os.MkdirAll(binPath, 0o755))
	ran := filepath.Join(home, "ran")
	staged := filepath.Join(binPath, "mql")
	require.NoError(t, os.WriteFile(staged, []byte("#!/bin/sh\n: > '"+ran+"'\necho mql 1.0.0\n"), 0o755))
	cfg := Config{Enabled: true, BinaryName: "mql", CurrentVersion: "2.0.0"}

	require.NoError(t, os.Chmod(binPath, 0o777))
	_, err = CheckLocalAndUpdate(cfg)
	assert.ErrorContains(t, err, "writable by its group or by others")
	assert.NoFileExists(t, ran)

	require.NoError(t, os.Chmod(binPath, 0o755))
	_, err = CheckLocalAndUpdate(cfg)
	assert.NoError(t, err)
	assert.FileExists(t, ran)
}
