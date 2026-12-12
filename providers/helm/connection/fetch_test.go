// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/chartutil"
)

// httpGetBytes must reject a response that exceeds maxChartDownloadSize rather
// than silently truncating it (io.LimitReader returns EOF at the cap with no
// error). A body at or under the cap is returned intact.
func TestHttpGetBytesSizeLimit(t *testing.T) {
	orig := maxChartDownloadSize
	maxChartDownloadSize = 64
	defer func() { maxChartDownloadSize = orig }()
	capN := int(maxChartDownloadSize)

	t.Run("oversized response errors", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(strings.Repeat("A", capN+10)))
		}))
		defer srv.Close()

		_, err := httpGetBytes(srv.URL, "", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "maximum allowed size")
	})

	t.Run("body within the cap is returned intact", func(t *testing.T) {
		body := strings.Repeat("B", capN)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(body))
		}))
		defer srv.Close()

		data, err := httpGetBytes(srv.URL, "", "")
		require.NoError(t, err)
		assert.Equal(t, body, string(data))
	})
}

// Synthetic: index entries in the orders and forms repositories publish;
// no target showed this. Selection follows helm's repo.IndexFile.Get.
func TestSelectRepoChartVersion(t *testing.T) {
	pick := func(t *testing.T, version string, versions ...string) (string, error) {
		t.Helper()
		var entries []repoChartVersion
		for _, v := range versions {
			entries = append(entries, repoChartVersion{Version: v})
		}
		got, err := selectRepoChartVersion(entries, version)
		return got.Version, err
	}

	t.Run("highest semver wins regardless of order", func(t *testing.T) {
		got, err := pick(t, "", "1.2.0", "1.10.0", "1.3.0")
		require.NoError(t, err)
		assert.Equal(t, "1.10.0", got)
	})
	t.Run("no version skips prereleases", func(t *testing.T) {
		got, err := pick(t, "", "1.9.0", "2.0.0-rc.1")
		require.NoError(t, err)
		assert.Equal(t, "1.9.0", got)
	})
	t.Run("non-semver entries are skipped", func(t *testing.T) {
		got, err := pick(t, "", "not-a-version", "0.1.0")
		require.NoError(t, err)
		assert.Equal(t, "0.1.0", got)
	})
	t.Run("caret constraint", func(t *testing.T) {
		got, err := pick(t, "^1.2", "1.2.0", "1.5.1", "2.0.0", "1.1.9")
		require.NoError(t, err)
		assert.Equal(t, "1.5.1", got)
	})
	t.Run("tilde constraint", func(t *testing.T) {
		got, err := pick(t, "~1.2.0", "1.2.0", "1.2.7", "1.3.0")
		require.NoError(t, err)
		assert.Equal(t, "1.2.7", got)
	})
	t.Run("exact match first, prerelease included", func(t *testing.T) {
		got, err := pick(t, "2.0.0-rc.1", "1.9.0", "2.0.0-rc.1")
		require.NoError(t, err)
		assert.Equal(t, "2.0.0-rc.1", got)
	})
	t.Run("exact match on a non-semver version", func(t *testing.T) {
		got, err := pick(t, "latest", "latest", "1.0.0")
		require.NoError(t, err)
		assert.Equal(t, "latest", got)
	})
	t.Run("nothing matches", func(t *testing.T) {
		_, err := pick(t, "^3", "1.0.0", "2.0.0")
		require.Error(t, err)
		_, err = pick(t, "", "latest", "stable")
		require.Error(t, err)
		_, err = pick(t, "")
		require.Error(t, err)
	})
}

// Synthetic: registry tag lists; no target showed this. Selection follows
// `helm pull` for an OCI chart.
func TestSelectOCITag(t *testing.T) {
	tags := []string{"1.9.0", "2.0.0-rc.1", "1.10.0", "1.2.3"}
	for version, want := range map[string]string{
		"":           "1.10.0",
		"^1.2":       "1.10.0",
		"~1.2.0":     "1.2.3",
		"1.9.0":      "1.9.0",
		"2.0.0-rc.1": "2.0.0-rc.1",
	} {
		got, err := selectOCITag(tags, version)
		require.NoError(t, err, version)
		assert.Equal(t, want, got, version)
	}
	_, err := selectOCITag(tags, "^3")
	require.Error(t, err)
	_, err = selectOCITag(nil, "")
	require.Error(t, err)
}

// Synthetic: archive URLs with and without a query; no target showed this.
func TestProvenanceURL(t *testing.T) {
	assert.Equal(t, "https://charts.example.com/app-1.0.0.tgz.prov", provenanceURL("https://charts.example.com/app-1.0.0.tgz"))
	assert.Equal(t, "https://charts.example.com/app-1.0.0.tgz.prov?token=abc", provenanceURL("https://charts.example.com/app-1.0.0.tgz?token=abc"))
}

// resolveChartInRepo maps a chart name (+ optional version) from a repository's
// index.yaml to a concrete archive URL: it selects the highest semver when no
// version is given, matches exactly when one is, resolves repo-relative URLs
// against the repository base, and errors clearly for missing chart/version.
func TestResolveChartInRepo(t *testing.T) {
	const index = `apiVersion: v1
entries:
  mychart:
    - version: 1.2.0
      urls:
        - charts/mychart-1.2.0.tgz
    - version: 1.10.0
      urls:
        - https://cdn.example.com/mychart-1.10.0.tgz
    - version: 1.3.0
      urls:
        - charts/mychart-1.3.0.tgz
`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/index.yaml" {
			_, _ = w.Write([]byte(index))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	t.Run("no version selects the highest semver (absolute URL passthrough)", func(t *testing.T) {
		url, err := resolveChartInRepo(srv.URL, "mychart", "", "", "")
		require.NoError(t, err)
		assert.Equal(t, "https://cdn.example.com/mychart-1.10.0.tgz", url)
	})

	t.Run("explicit version resolves a repo-relative URL against the base", func(t *testing.T) {
		url, err := resolveChartInRepo(srv.URL, "mychart", "1.2.0", "", "")
		require.NoError(t, err)
		assert.Equal(t, srv.URL+"/charts/mychart-1.2.0.tgz", url)
	})

	t.Run("unknown chart errors", func(t *testing.T) {
		_, err := resolveChartInRepo(srv.URL, "ghost", "", "", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not found in repository")
	})

	t.Run("unknown version errors", func(t *testing.T) {
		_, err := resolveChartInRepo(srv.URL, "mychart", "9.9.9", "", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "version")
	})
}

// A chart fetched from a repository records the repository, the archive URL
// the index resolved to, the requested version and the archive's sha256,
// with the credentials in the repository URL removed. The archive is
// packaged from testdata/mychart and served from a local test server.
func TestFetchedChartSource(t *testing.T) {
	c, err := loader.LoadDir("../testdata/mychart")
	require.NoError(t, err)
	archivePath, err := chartutil.Save(c, t.TempDir())
	require.NoError(t, err)
	archive, err := os.ReadFile(archivePath)
	require.NoError(t, err)
	sum := sha256.Sum256(archive)

	const index = `apiVersion: v1
entries:
  mychart:
    - version: 1.2.3
      urls:
        - charts/mychart-1.2.3.tgz
`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.yaml":
			_, _ = w.Write([]byte(index))
		case "/charts/mychart-1.2.3.tgz":
			_, _ = w.Write(archive)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	repoWithCreds := strings.Replace(srv.URL, "http://", "http://ci:s3cret@", 1)
	conn, err := NewHelmConnection(0, &inventory.Asset{Connections: []*inventory.Config{{
		Options: map[string]string{
			OptionPath:    "mychart",
			OptionRepo:    repoWithCreds,
			OptionVersion: "1.2.3",
		},
	}}}, nil)
	require.NoError(t, err)
	charts := conn.Charts()
	require.Len(t, charts, 1)
	assert.Equal(t, ChartSource{
		Type:             SourceRepository,
		RepositoryURL:    srv.URL,
		ArchiveURL:       srv.URL + "/charts/mychart-1.2.3.tgz",
		RequestedVersion: "1.2.3",
		ArchiveDigest:    "sha256:" + hex.EncodeToString(sum[:]),
	}, charts[0].Source)
}
