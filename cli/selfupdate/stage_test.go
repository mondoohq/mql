// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mitchellh/go-homedir"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func script(version string) []byte {
	return []byte("#!/bin/sh\necho \"tool " + version + " (abc, now)\"\n")
}

// stageServer serves a manifest for version whose archive holds binary.
func stageServer(t *testing.T, version string, binary []byte) (Config, *int) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the staged binary is a shell script")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	homedir.DisableCache = true
	t.Cleanup(func() { homedir.DisableCache = false })
	t.Setenv(EnvAutoUpdate, "")
	t.Setenv(EnvAutoUpdateEngine, "")

	archive := tarGz(t, map[string][]byte{"tool": binary})
	sum := sha256.Sum256(archive)
	name := "tool_" + version + "_" + runtime.GOOS + "_" + runtime.GOARCH + ".tar.gz"
	downloads := 0
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/latest.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Release{Name: "tool", Version: version, Files: []ReleaseFile{
			{Filename: name, Url: srv.URL + "/" + name, Hash: hex.EncodeToString(sum[:])},
		}})
	})
	mux.HandleFunc("/"+name, func(w http.ResponseWriter, r *http.Request) {
		downloads++
		_, _ = w.Write(archive)
	})
	return Config{
		Enabled: true, ReleaseURL: srv.URL + "/latest.json",
		BinaryName: "tool", CurrentVersion: "1.0.0", SkipRegisteredVersion: true,
	}, &downloads
}

func stagedPath(t *testing.T) string {
	t.Helper()
	dir, err := getBinPath()
	require.NoError(t, err)
	return filepath.Join(dir, "tool")
}

func TestStageInstallsWithoutStarting(t *testing.T) {
	cfg, _ := stageServer(t, "1.1.0", script("1.1.0"))

	staged, err := Stage(context.Background(), cfg, nil)
	require.NoError(t, err)
	want := &Staged{Path: stagedPath(t), Version: "1.1.0"}
	assert.Equal(t, want, staged)
	assert.Equal(t, []string{"tool"}, dirNames(t, filepath.Dir(want.Path)), "the staging directory is removed")

	local, err := LocalUpdate(cfg)
	require.NoError(t, err)
	assert.Equal(t, want, local, "the next start finds it")

	cfg.CurrentVersion = "1.1.0"
	local, err = LocalUpdate(cfg)
	require.NoError(t, err)
	assert.Nil(t, local, "not newer than itself")
}

func TestStageLeavesNothingToDo(t *testing.T) {
	t.Run("already current", func(t *testing.T) {
		cfg, downloads := stageServer(t, "1.0.0", script("1.0.0"))
		staged, err := Stage(context.Background(), cfg, nil)
		require.NoError(t, err)
		assert.Nil(t, staged)
		assert.Zero(t, *downloads)
	})
	t.Run("skipped version", func(t *testing.T) {
		cfg, downloads := stageServer(t, "1.1.0", script("1.1.0"))
		staged, err := Stage(context.Background(), cfg, func(v string) bool { return v == "1.1.0" })
		require.NoError(t, err)
		assert.Nil(t, staged)
		assert.Zero(t, *downloads, "a skipped version is not downloaded")
	})
	t.Run("disabled", func(t *testing.T) {
		cfg, downloads := stageServer(t, "1.1.0", script("1.1.0"))
		t.Setenv(EnvAutoUpdate, "false")
		staged, err := Stage(context.Background(), cfg, nil)
		require.NoError(t, err)
		assert.Nil(t, staged)
		assert.Zero(t, *downloads)
	})
}

// A release that fails any check must leave the previous update in the bin path.
func TestStageKeepsThePreviousUpdate(t *testing.T) {
	for name, tc := range map[string]struct {
		version string
		binary  []byte
		want    string
	}{
		"does not run":                  {"1.2.0", []byte("#!/bin/sh\nexit 3\n"), "does not run"},
		"reports another version":       {"1.2.0", script("1.1.5"), "reports version"},
		"pre-release on stable channel": {"1.2.0-rc.1", script("1.2.0-rc.1"), "refusing pre-release"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := stageServer(t, tc.version, tc.binary)
			previous := stagedPath(t)
			require.NoError(t, os.MkdirAll(filepath.Dir(previous), 0o755))
			require.NoError(t, os.WriteFile(previous, script("1.1.0"), 0o755))

			staged, err := Stage(context.Background(), cfg, nil)
			require.ErrorContains(t, err, tc.want)
			assert.Nil(t, staged)

			local, err := LocalUpdate(cfg)
			require.NoError(t, err)
			assert.Equal(t, "1.1.0", local.Version)
			assert.Equal(t, []string{"tool"}, dirNames(t, filepath.Dir(previous)))
		})
	}
}

// Stage enforces the checksum whatever the caller or the environment says.
func TestStageRefusesAReleaseWithoutAChecksum(t *testing.T) {
	cfg, downloads := stageServer(t, "1.1.0", script("1.1.0"))
	t.Setenv(EnvAutoUpdateStrict, "false")
	name := "tool_1.1.0_" + runtime.GOOS + "_" + runtime.GOARCH + ".tar.gz"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Release{Name: "tool", Version: "1.1.0", Files: []ReleaseFile{
			{Filename: name, Url: strings.TrimSuffix(cfg.ReleaseURL, "latest.json") + name},
		}})
	}))
	defer srv.Close()
	unchecked := cfg
	unchecked.ReleaseURL = srv.URL

	staged, err := Stage(context.Background(), unchecked, nil)
	require.ErrorContains(t, err, "no checksum")
	assert.Nil(t, staged)
	assert.Zero(t, *downloads)
}
