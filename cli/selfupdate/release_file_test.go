// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package selfupdate

import (
	"bytes"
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

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDownloadTarget pins which field the download is fetched from.
//
// filename is the plain artifact name in some manifests and the fully qualified
// URL in others, which is why url exists and is preferred. The fallback keeps
// working against manifests published before url did.
func TestDownloadTarget(t *testing.T) {
	const url = "https://releases.mondoo.com/cnspec/13.38.1/cnspec_13.38.1_darwin_arm64.tar.gz"

	t.Run("url wins when present", func(t *testing.T) {
		f := ReleaseFile{Filename: "cnspec_13.38.1_darwin_arm64.tar.gz", Url: url}
		assert.Equal(t, url, f.downloadTarget())
	})

	t.Run("falls back to filename when url is absent", func(t *testing.T) {
		// How every latest.json looked before the url field existed.
		f := ReleaseFile{Filename: url}
		assert.Equal(t, url, f.downloadTarget())
	})

	t.Run("url is preferred even when filename also holds a url", func(t *testing.T) {
		f := ReleaseFile{Filename: "https://mirror.example.com/old.tar.gz", Url: url}
		assert.Equal(t, url, f.downloadTarget())
	})
}

// TestGetPlatformFileSelection covers picking this platform's artifact out of a
// manifest, in each shape a manifest can arrive in.
func TestGetPlatformFileSelection(t *testing.T) {
	ext := "tar.gz"
	if runtime.GOOS == "windows" {
		ext = "zip"
	}
	name := "cnspec_13.38.1_" + runtime.GOOS + "_" + runtime.GOARCH + "." + ext
	const base = "https://releases.mondoo.com/cnspec/13.38.1/"

	t.Run("normalized manifest: plain filename plus url", func(t *testing.T) {
		// The shape the install service serves once filenames are normalized.
		// Selection must not depend on filename carrying the URL.
		rel := &Release{Version: "13.38.1", Files: []ReleaseFile{
			{Filename: "cnspec_13.38.1_other_arch.tar.gz", Url: base + "cnspec_13.38.1_other_arch.tar.gz"},
			{Filename: name, Url: base + name},
		}}
		got := getPlatformFile(rel, "cnspec")
		require.NotNil(t, got, "no entry selected for %s_%s", runtime.GOOS, runtime.GOARCH)
		assert.Equal(t, base+name, got.downloadTarget())
	})

	t.Run("legacy manifest: filename carries the url", func(t *testing.T) {
		rel := &Release{Version: "13.38.1", Files: []ReleaseFile{
			{Filename: base + "cnspec_13.38.1_other_arch.tar.gz"},
			{Filename: base + name},
		}}
		got := getPlatformFile(rel, "cnspec")
		require.NotNil(t, got)
		assert.Equal(t, base+name, got.downloadTarget())
	})

	t.Run("no entry for this platform", func(t *testing.T) {
		rel := &Release{Version: "13.38.1", Files: []ReleaseFile{
			{Filename: "cnspec_13.38.1_someos_somearch.tar.gz", Url: base + "cnspec_13.38.1_someos_somearch.tar.gz"},
		}}
		assert.Nil(t, getPlatformFile(rel, "cnspec"))
	})
}

// TestDownloadRejectsNonUrlTarget covers a manifest that carries only a plain
// filename and no url. There is no download target in that document, and the
// error has to say so: passing the bare name through fails later as a URL parse
// error, which points at the request rather than at the manifest.
func TestDownloadRejectsNonUrlTarget(t *testing.T) {
	ext := "tar.gz"
	if runtime.GOOS == "windows" {
		ext = "zip"
	}
	name := "cnspec_13.38.1_" + runtime.GOOS + "_" + runtime.GOARCH + "." + ext

	rel := &Release{Name: "cnspec", Version: "13.38.1", Files: []ReleaseFile{{Filename: name}}}

	// Selection still succeeds - a plain name satisfies the suffix match - so
	// the guard has to be at the download, not at selection.
	require.NotNil(t, getPlatformFile(rel, "cnspec"))

	_, err := downloadAndInstall(context.Background(), rel, t.TempDir(), "cnspec", false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no download url")
	assert.Contains(t, err.Error(), name)
}

// TestSelectionDoesNotConstrainTheDownloadUrl covers a manifest whose url is a
// service route rather than a path ending in the artifact name.
//
// Whoever serves the manifest decides where the bytes come from. Selection has
// to answer "which artifact is mine" from the filename, or that decision would
// be constrained by a naming rule the client happens to use for matching.
func TestSelectionDoesNotConstrainTheDownloadUrl(t *testing.T) {
	ext := "tar.gz"
	if runtime.GOOS == "windows" {
		ext = "zip"
	}
	name := "cnspec_13.38.1_" + runtime.GOOS + "_" + runtime.GOARCH + "." + ext
	serviceURL := "https://install.mondoo.com/package/cnspec/" + runtime.GOOS + "/" + runtime.GOARCH + "/" + ext + "/latest/download"

	rel := &Release{Name: "cnspec", Version: "13.38.1", Files: []ReleaseFile{
		{Filename: "cnspec_13.38.1_someos_somearch." + ext, Url: "https://install.mondoo.com/other/download"},
		{Filename: name, Url: serviceURL},
	}}

	got := getPlatformFile(rel, "cnspec")
	require.NotNil(t, got, "a url that does not end in the artifact name must not break selection")
	assert.Equal(t, name, got.Filename)
	assert.Equal(t, serviceURL, got.downloadTarget())
}

// TestDownloadVerifiesTheChecksum covers the only integrity check an update has
// beyond TLS. A strict install refuses a manifest entry without a hash.
func TestDownloadVerifiesTheChecksum(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the archive served here is a tar.gz")
	}
	archive := tarGz(t, map[string][]byte{"mql": []byte("new")})
	sum := sha256.Sum256(archive)
	good := hex.EncodeToString(sum[:])
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		_, _ = w.Write(archive)
	}))
	defer srv.Close()

	name := "mql_13.38.1_" + runtime.GOOS + "_" + runtime.GOARCH + ".tar.gz"
	install := func(t *testing.T, hash string, strict bool) (string, error) {
		dest := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dest, "mql"), []byte("old"), 0o755))
		_, err := downloadAndInstall(context.Background(), &Release{
			Version: "13.38.1",
			Files:   []ReleaseFile{{Filename: name, Url: srv.URL + "/" + name, Hash: hash}},
		}, dest, "mql", strict)
		content, readErr := os.ReadFile(filepath.Join(dest, "mql"))
		require.NoError(t, readErr)
		return string(content), err
	}

	t.Run("matching", func(t *testing.T) {
		content, err := install(t, good, true)
		require.NoError(t, err)
		assert.Equal(t, "new", content)
	})
	t.Run("matching, upper case", func(t *testing.T) {
		content, err := install(t, strings.ToUpper(good), true)
		require.NoError(t, err)
		assert.Equal(t, "new", content)
	})
	t.Run("different", func(t *testing.T) {
		for _, strict := range []bool{false, true} {
			content, err := install(t, strings.Repeat("0", 64), strict)
			require.ErrorContains(t, err, "checksum mismatch")
			assert.Equal(t, "old", content)
		}
	})
	t.Run("missing, installed with a warning by default", func(t *testing.T) {
		var logged bytes.Buffer
		logger := log.Logger
		log.Logger = zerolog.New(&logged)
		t.Cleanup(func() { log.Logger = logger })

		content, err := install(t, good, false)
		require.NoError(t, err)
		assert.Equal(t, "new", content)
		assert.NotContains(t, logged.String(), "no checksum")

		content, err = install(t, "", false)
		require.NoError(t, err)
		assert.Equal(t, "new", content)
		assert.Contains(t, logged.String(), `"level":"warn"`)
		assert.Contains(t, logged.String(), "no checksum")
	})
	t.Run("missing, refused before the download", func(t *testing.T) {
		before := requests
		content, err := install(t, "", true)
		require.ErrorContains(t, err, "no checksum")
		assert.Equal(t, "old", content)
		assert.Equal(t, before, requests)
	})
}

// Strict installs are opt-in: without the option or the variable, CheckAndUpdate
// goes on to download a release that has no checksum. The download fails here, so
// nothing is installed or started.
func TestCheckAndUpdateStrictInstallIsOptIn(t *testing.T) {
	for name, tc := range map[string]struct {
		option bool
		env    string
		want   string
	}{
		"default":          {false, "", "download failed with status"},
		"variable off":     {false, "false", "download failed with status"},
		"on by variable":   {false, "true", "no checksum"},
		"on by the option": {true, "", "no checksum"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := stageServer(t, "1.1.0", script("1.1.0"))
			t.Setenv(EnvAutoUpdateStrict, tc.env)
			file := "tool_1.1.0_" + runtime.GOOS + "_" + runtime.GOARCH + ".tar.gz"
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/latest.json" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				_ = json.NewEncoder(w).Encode(Release{Name: "tool", Version: "1.1.0", Files: []ReleaseFile{
					{Filename: file, Url: srv.URL + "/" + file},
				}})
			}))
			defer srv.Close()
			cfg.ReleaseURL, cfg.StrictInstall = srv.URL+"/latest.json", tc.option

			updated, err := CheckAndUpdate(cfg)
			require.ErrorContains(t, err, tc.want)
			assert.False(t, updated)
		})
	}
}
