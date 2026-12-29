// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckAndUpdate_EnvVarBehavior(t *testing.T) {
	t.Run("skips when MONDOO_AUTO_UPDATE is false", func(t *testing.T) {
		t.Setenv(EnvAutoUpdate, "false")
		t.Setenv(EnvAutoUpdateEngine, "")

		cfg := Config{
			Enabled:        true,
			CurrentVersion: "1.0.0",
		}

		updated, err := CheckAndUpdate(cfg)
		assert.NoError(t, err)
		assert.False(t, updated)
	})

	t.Run("skips when MONDOO_AUTO_UPDATE is 0", func(t *testing.T) {
		t.Setenv(EnvAutoUpdate, "0")
		t.Setenv(EnvAutoUpdateEngine, "")

		cfg := Config{
			Enabled:        true,
			CurrentVersion: "1.0.0",
		}

		updated, err := CheckAndUpdate(cfg)
		assert.NoError(t, err)
		assert.False(t, updated)
	})

	t.Run("skips when MONDOO_AUTO_UPDATE_ENGINE is false", func(t *testing.T) {
		t.Setenv(EnvAutoUpdate, "")
		t.Setenv(EnvAutoUpdateEngine, "false")

		cfg := Config{
			Enabled:        true,
			CurrentVersion: "1.0.0",
		}

		updated, err := CheckAndUpdate(cfg)
		assert.NoError(t, err)
		assert.False(t, updated)
	})

	t.Run("skips when MONDOO_AUTO_UPDATE_ENGINE is 0", func(t *testing.T) {
		t.Setenv(EnvAutoUpdate, "")
		t.Setenv(EnvAutoUpdateEngine, "0")

		cfg := Config{
			Enabled:        true,
			CurrentVersion: "1.0.0",
		}

		updated, err := CheckAndUpdate(cfg)
		assert.NoError(t, err)
		assert.False(t, updated)
	})

	t.Run("skips engine when MONDOO_AUTO_UPDATE is on but MONDOO_AUTO_UPDATE_ENGINE is off", func(t *testing.T) {
		t.Setenv(EnvAutoUpdate, "true")
		t.Setenv(EnvAutoUpdateEngine, "false")

		cfg := Config{
			Enabled:        true,
			CurrentVersion: "1.0.0",
		}

		updated, err := CheckAndUpdate(cfg)
		assert.NoError(t, err)
		assert.False(t, updated)
	})

	t.Run("MONDOO_AUTO_UPDATE off overrides MONDOO_AUTO_UPDATE_ENGINE on", func(t *testing.T) {
		t.Setenv(EnvAutoUpdate, "false")
		t.Setenv(EnvAutoUpdateEngine, "true")

		cfg := Config{
			Enabled:        true,
			CurrentVersion: "1.0.0",
		}

		updated, err := CheckAndUpdate(cfg)
		assert.NoError(t, err)
		assert.False(t, updated)
	})

	t.Run("does not skip when neither env var is set", func(t *testing.T) {
		t.Setenv(EnvAutoUpdate, "")
		t.Setenv(EnvAutoUpdateEngine, "")

		cfg := Config{
			Enabled:        true,
			CurrentVersion: "1.0.0-rolling", // Use rolling to skip network check
		}

		// Will return false due to rolling version, but won't skip due to env vars
		updated, err := CheckAndUpdate(cfg)
		assert.NoError(t, err)
		assert.False(t, updated)
	})

	t.Run("skips when config is disabled", func(t *testing.T) {
		t.Setenv(EnvAutoUpdate, "")
		t.Setenv(EnvAutoUpdateEngine, "")

		cfg := Config{
			Enabled:        false,
			CurrentVersion: "1.0.0",
		}

		updated, err := CheckAndUpdate(cfg)
		assert.NoError(t, err)
		assert.False(t, updated)
	})

	t.Run("skips for rolling version", func(t *testing.T) {
		t.Setenv(EnvAutoUpdate, "")
		t.Setenv(EnvAutoUpdateEngine, "")

		cfg := Config{
			Enabled:        true,
			CurrentVersion: "1.0.0-rolling",
		}

		updated, err := CheckAndUpdate(cfg)
		assert.NoError(t, err)
		assert.False(t, updated)
	})
}

// TestCheckLocalAndUpdate verifies the local-only entry point used by the
// "version" command (issue #7751): it shares CheckAndUpdate's guards but never
// performs a network request.
func TestCheckLocalAndUpdate(t *testing.T) {
	t.Run("skips when MONDOO_AUTO_UPDATE is false", func(t *testing.T) {
		t.Setenv(EnvAutoUpdate, "false")
		t.Setenv(EnvAutoUpdateEngine, "")

		updated, err := CheckLocalAndUpdate(Config{Enabled: true, CurrentVersion: "1.0.0"})
		assert.NoError(t, err)
		assert.False(t, updated)
	})

	t.Run("skips when MONDOO_AUTO_UPDATE_ENGINE is false", func(t *testing.T) {
		t.Setenv(EnvAutoUpdate, "")
		t.Setenv(EnvAutoUpdateEngine, "false")

		updated, err := CheckLocalAndUpdate(Config{Enabled: true, CurrentVersion: "1.0.0"})
		assert.NoError(t, err)
		assert.False(t, updated)
	})

	t.Run("skips when config is disabled", func(t *testing.T) {
		t.Setenv(EnvAutoUpdate, "")
		t.Setenv(EnvAutoUpdateEngine, "")

		updated, err := CheckLocalAndUpdate(Config{Enabled: false, CurrentVersion: "1.0.0"})
		assert.NoError(t, err)
		assert.False(t, updated)
	})

	t.Run("skips for rolling version", func(t *testing.T) {
		t.Setenv(EnvAutoUpdate, "")
		t.Setenv(EnvAutoUpdateEngine, "")

		updated, err := CheckLocalAndUpdate(Config{Enabled: true, CurrentVersion: "1.0.0-rolling"})
		assert.NoError(t, err)
		assert.False(t, updated)
	})

	t.Run("performs no network request", func(t *testing.T) {
		t.Setenv(EnvAutoUpdate, "")
		t.Setenv(EnvAutoUpdateEngine, "")

		// A binary name that cannot be staged locally makes execLocalIfNewer
		// return immediately, and the unroutable ReleaseURL would surface as an
		// error if the local-only path ever reached the network.
		updated, err := CheckLocalAndUpdate(Config{
			Enabled:        true,
			CurrentVersion: "999.999.999",
			ReleaseURL:     "https://invalid.invalid/should-never-be-called.json",
			BinaryName:     "mql-selfupdate-test-nonexistent",
		})
		assert.NoError(t, err)
		assert.False(t, updated)
	})
}

// TestEnvVarSeparation verifies that MONDOO_AUTO_UPDATE_ENGINE is separate from
// MONDOO_AUTO_UPDATE, ensuring that:
// 1. Engine binary auto-update can be disabled independently of provider auto-update
// 2. Provider auto-update (which reads MONDOO_AUTO_UPDATE via viper) is not affected
func TestEnvVarSeparation(t *testing.T) {
	t.Run("env vars are different", func(t *testing.T) {
		assert.NotEqual(t, EnvAutoUpdate, EnvAutoUpdateEngine)
		assert.Equal(t, "MONDOO_AUTO_UPDATE", EnvAutoUpdate)
		assert.Equal(t, "MONDOO_AUTO_UPDATE_ENGINE", EnvAutoUpdateEngine)
	})
}

func TestConfigRegisterVersion(t *testing.T) {
	var registered []string
	orig := updateRegisteredVersionFunc
	updateRegisteredVersionFunc = func(version string) error {
		registered = append(registered, version)
		return nil
	}
	t.Cleanup(func() { updateRegisteredVersionFunc = orig })

	t.Run("registers by default", func(t *testing.T) {
		registered = nil
		Config{BinaryName: "cnspec"}.registerVersion("14.8.0")
		assert.Equal(t, []string{"14.8.0"}, registered)
	})

	t.Run("skips when SkipRegisteredVersion is set", func(t *testing.T) {
		registered = nil
		Config{BinaryName: "example", SkipRegisteredVersion: true}.registerVersion("1.2.3")
		assert.Empty(t, registered)
	})
}

// releaseArchive packs content as the mql binary, in this platform's format.
func releaseArchive(t *testing.T, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	if runtime.GOOS == "windows" {
		w := zip.NewWriter(&buf)
		f, err := w.Create("mql.exe")
		require.NoError(t, err)
		_, err = f.Write([]byte(content))
		require.NoError(t, err)
		require.NoError(t, w.Close())
		return buf.Bytes()
	}
	gz := gzip.NewWriter(&buf)
	w := tar.NewWriter(gz)
	require.NoError(t, w.WriteHeader(&tar.Header{Name: "mql", Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(content))}))
	_, err := w.Write([]byte(content))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

// Synthetic: an archive made here, served by a local server.
func TestDownloadAndInstall_Archive(t *testing.T) {
	archive := releaseArchive(t, "the new binary")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archive)
	}))
	t.Cleanup(srv.Close)

	ext := "tar.gz"
	if runtime.GOOS == "windows" {
		ext = "zip"
	}
	sum := sha256.Sum256(archive)
	release := func(hash string) *Release {
		name := "mql_2.0.0_" + runtime.GOOS + "_" + runtime.GOARCH + "." + ext
		return &Release{Version: "2.0.0", Files: []ReleaseFile{{Filename: name, Url: srv.URL + "/" + name, Hash: hash}}}
	}
	size := int64(len(archive))

	for name, test := range map[string]struct {
		hash  string
		limit int64
		want  string // part of the error, or empty if installed
	}{
		"exactly at the limit":  {hex.EncodeToString(sum[:]), size, ""},
		"larger than the limit": {hex.EncodeToString(sum[:]), size - 1, "release archive exceeds"},
		"without a checksum":    {"", size, ""},
		"another checksum":      {strings.Repeat("0", 64), size, "checksum mismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			dest := t.TempDir()
			path, err := downloadAndInstallLimit(context.Background(), release(test.hash), dest, "mql", false, test.limit)
			if test.want != "" {
				require.ErrorContains(t, err, test.want)
				entries, err := os.ReadDir(dest)
				require.NoError(t, err)
				assert.Empty(t, entries)
				return
			}
			require.NoError(t, err)
			content, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, "the new binary", string(content))
		})
	}
}

// Synthetic: a valid manifest followed by more white space than is read.
func TestGetLatestRelease_ManifestSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(manifest))
		_, _ = w.Write(bytes.Repeat([]byte(" "), int(maxManifestSize)))
	}))
	t.Cleanup(srv.Close)

	_, err := getLatestRelease(context.Background(), srv.URL)
	assert.ErrorContains(t, err, "input exceeds")
}
