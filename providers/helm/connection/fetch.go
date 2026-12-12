// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	"github.com/rs/zerolog/log"
	"gopkg.in/yaml.v3"
	"helm.sh/helm/v3/pkg/registry"
)

// fetchedChart is the result of resolving a (possibly remote) chart
// reference to something loadCharts can read. For remote refs it also
// carries the chart's provenance (.prov) bytes when the source ships one,
// plus the sha256 of the fetched archive, so the resource layer can report
// helm.chart.provenance without re-fetching or contacting the registry.
type fetchedChart struct {
	localPath     string
	cleanup       func() // nil for local paths
	provData      []byte // raw .prov contents; nil when no provenance was found
	archiveSHA256 string // hex sha256 of the fetched archive; "" for local paths
	source        ChartSource
}

// resolveChartRef turns a possibly-remote chart reference into a local
// filesystem path that loadCharts can read:
//
//   - oci://registry/repo[:tag]   — pulled from the OCI registry
//   - http(s)://host/chart.tgz    — downloaded directly
//   - chartName with --repo URL   — resolved against the repo index, then pulled
//   - anything else               — treated as a local path (cleaned)
//
// For remote refs it downloads the chart archive into a temp directory and
// returns a cleanup func that removes it; loadCharts reads the archive fully
// into memory, so the caller can clean up immediately afterward. cleanup is
// nil for local paths. Remote refs also surface the chart's provenance (when
// the source ships a .prov) and the archive's sha256 on the returned struct.
//
// Fetching deliberately avoids helm's pkg/getter and pkg/repo, which pull in
// the kube/kubectl stack (incompatible with our pinned k8s.io/api and useless
// for static analysis). OCI uses pkg/registry directly; HTTP repositories and
// index resolution use net/http.
func resolveChartRef(rawPath string, opts map[string]string) (*fetchedChart, error) {
	version := opts[OptionVersion]
	username := opts[OptionUsername]
	password := opts[OptionPassword]
	repoURL := opts[OptionRepo]

	isOCI := strings.HasPrefix(rawPath, registry.OCIScheme+"://")
	isHTTP := strings.HasPrefix(rawPath, "http://") || strings.HasPrefix(rawPath, "https://")

	source := classifyChartSource(rawPath, opts)

	// Purely local chart: no fetching, no provenance.
	if !isOCI && !isHTTP && repoURL == "" {
		return &fetchedChart{localPath: filepath.Clean(rawPath), source: source}, nil
	}

	data, prov, archiveURL, err := fetchChartArchive(rawPath, repoURL, version, username, password, isOCI)
	if err != nil {
		return nil, err
	}

	dest, err := os.MkdirTemp("", "mql-helm-chart-*")
	if err != nil {
		return nil, err
	}
	cleanup := func() {
		if rmErr := os.RemoveAll(dest); rmErr != nil {
			log.Warn().Err(rmErr).Str("dir", dest).Msg("failed to clean up helm chart download dir")
		}
	}

	archive := filepath.Join(dest, "chart.tgz")
	if err := os.WriteFile(archive, data, 0o600); err != nil {
		cleanup()
		return nil, err
	}

	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if archiveURL != "" {
		source.ArchiveURL = RedactLocation(archiveURL)
	}
	source.ArchiveDigest = "sha256:" + digest
	return &fetchedChart{
		localPath:     archive,
		cleanup:       cleanup,
		provData:      prov,
		archiveSHA256: digest,
		source:        source,
	}, nil
}

// fetchChartArchive downloads the raw .tgz bytes of a remote chart, along
// with its provenance (.prov) bytes when the source provides one. A missing
// provenance is not an error — prov is simply nil. archiveURL is the HTTP URL
// the archive was downloaded from; it is empty for an OCI pull.
func fetchChartArchive(rawPath, repoURL, version, username, password string, isOCI bool) (archive, prov []byte, archiveURL string, err error) {
	if isOCI {
		var clientOpts []registry.ClientOption
		if username != "" || password != "" {
			clientOpts = append(clientOpts, registry.ClientOptBasicAuth(username, password))
		}
		client, err := registry.NewClient(clientOpts...)
		if err != nil {
			return nil, nil, "", err
		}
		ref := strings.TrimPrefix(rawPath, registry.OCIScheme+"://")
		// A ref that isn't pinned by tag or digest gets the tag that matches
		// --version (an exact tag or a semver constraint), or the highest
		// stable version without one, from the repository's tags, as
		// `helm pull` does.
		if !strings.ContainsAny(lastPathSegment(ref), ":@") {
			tags, err := client.Tags(ref)
			if err != nil {
				return nil, nil, "", fmt.Errorf("failed to list the tags of %q: %w", RedactLocation(rawPath), err)
			}
			tag, err := selectOCITag(tags, version)
			if err != nil {
				return nil, nil, "", fmt.Errorf("%q: %w", RedactLocation(rawPath), err)
			}
			ref += ":" + tag
		}
		result, err := client.Pull(ref,
			registry.PullOptWithChart(true),
			registry.PullOptWithProv(true),
			registry.PullOptIgnoreMissingProv(true),
		)
		if err != nil {
			return nil, nil, "", err
		}
		if result.Prov != nil {
			prov = result.Prov.Data
		}
		return result.Chart.Data, prov, "", nil
	}

	chartURL := rawPath
	if repoURL != "" {
		// Resolve "chartName" against the repository's index.yaml.
		resolved, err := resolveChartInRepo(repoURL, rawPath, version, username, password)
		if err != nil {
			return nil, nil, "", err
		}
		chartURL = resolved
	}

	archive, err = httpGetBytes(chartURL, username, password)
	if err != nil {
		return nil, nil, "", err
	}
	// Provenance lives next to the archive at "<url>.prov" by Helm
	// convention. Its absence is expected for unsigned charts, so a failed
	// fetch is swallowed rather than failing the whole connection.
	prov = fetchProvenanceHTTP(chartURL, username, password)
	return archive, prov, chartURL, nil
}

// fetchProvenanceHTTP best-effort downloads the provenance file that sits
// next to a chart archive at "<chartURL>.prov". It returns nil for any
// failure (missing file, network error, oversized response) because an
// unsigned chart simply has no provenance.
func fetchProvenanceHTTP(chartURL, username, password string) []byte {
	provURL := provenanceURL(chartURL)
	prov, err := httpGetBytes(provURL, username, password)
	if err != nil {
		log.Debug().Err(err).Str("url", RedactLocation(provURL)).Msg("no helm chart provenance found")
		return nil
	}
	return prov
}

// provenanceURL is the URL of the .prov next to a chart archive: ".prov"
// goes on the path, ahead of any query string (a signed download token).
func provenanceURL(chartURL string) string {
	u, err := url.Parse(chartURL)
	if err != nil || u.Scheme == "" {
		return chartURL + ".prov"
	}
	u.Path += ".prov"
	if u.RawPath != "" {
		u.RawPath += ".prov"
	}
	return u.String()
}

// selectOCITag picks the tag `helm pull` would pull from a repository's
// tags: the tag equal to version, else the highest tag that satisfies
// version as a semver constraint, else (no version) the highest stable
// version. Prereleases only match a constraint that names one.
func selectOCITag(tags []string, version string) (string, error) {
	sorted := sortVersionsDesc(tags, func(s string) string { return s })
	return registry.GetTagMatchingVersionOrConstraint(sorted, version)
}

// sortVersionsDesc orders items by their semver version, highest first; an
// item whose version doesn't parse sorts last.
func sortVersionsDesc[T any](items []T, version func(T) string) []T {
	out := slices.Clone(items)
	slices.SortStableFunc(out, func(a, b T) int {
		va, errA := semver.NewVersion(version(a))
		vb, errB := semver.NewVersion(version(b))
		switch {
		case errA != nil && errB != nil:
			return 0
		case errA != nil:
			return 1
		case errB != nil:
			return -1
		}
		return vb.Compare(va)
	})
	return out
}

// repoChartVersion is one published version of a chart in a repository
// index.yaml: its version string and the archive URL(s) that serve it.
type repoChartVersion struct {
	Version string   `yaml:"version"`
	URLs    []string `yaml:"urls"`
}

// repoIndex is the subset of a Helm repository index.yaml we need to map a
// chart name + version to a downloadable archive URL.
type repoIndex struct {
	Entries map[string][]repoChartVersion `yaml:"entries"`
}

// selectRepoChartVersion picks the index entry `helm pull --repo` would,
// as helm's repo.IndexFile.Get does: an entry whose version equals the
// requested one, else the highest entry that satisfies it as a semver
// constraint. With no version the constraint is "*", which skips
// prereleases.
func selectRepoChartVersion(versions []repoChartVersion, version string) (repoChartVersion, error) {
	constraintText := version
	if constraintText == "" {
		constraintText = "*"
	}
	if version != "" {
		for _, v := range versions {
			if v.Version == version {
				return v, nil
			}
		}
	}
	constraint, err := semver.NewConstraint(constraintText)
	if err != nil {
		return repoChartVersion{}, fmt.Errorf("invalid chart version %q: %w", version, err)
	}
	for _, v := range sortVersionsDesc(versions, func(v repoChartVersion) string { return v.Version }) {
		sv, err := semver.NewVersion(v.Version)
		if err != nil {
			continue
		}
		if constraint.Check(sv) {
			return v, nil
		}
	}
	return repoChartVersion{}, fmt.Errorf("no chart version matches %q", constraintText)
}

// resolveChartInRepo downloads <repoURL>/index.yaml and resolves a chart
// name (and optional version) to a concrete archive URL. With no version it
// picks the highest stable version.
func resolveChartInRepo(repoURL, chartName, version, username, password string) (string, error) {
	indexURL := strings.TrimSuffix(repoURL, "/") + "/index.yaml"
	data, err := httpGetBytes(indexURL, username, password)
	if err != nil {
		return "", fmt.Errorf("failed to fetch repository index %q: %w", indexURL, err)
	}

	var index repoIndex
	if err := yaml.Unmarshal(data, &index); err != nil {
		return "", fmt.Errorf("failed to parse repository index %q: %w", indexURL, err)
	}

	versions, ok := index.Entries[chartName]
	if !ok || len(versions) == 0 {
		return "", fmt.Errorf("chart %q not found in repository %q", chartName, repoURL)
	}

	chosen, err := selectRepoChartVersion(versions, version)
	if err != nil {
		return "", fmt.Errorf("chart %q version not found in repository %q: %w", chartName, RedactLocation(repoURL), err)
	}
	if len(chosen.URLs) == 0 {
		return "", fmt.Errorf("chart %q has no download URL in repository %q", chartName, repoURL)
	}

	// Chart URLs may be relative to the repository URL.
	chartURL := chosen.URLs[0]
	if !strings.Contains(chartURL, "://") {
		base, err := url.Parse(strings.TrimSuffix(repoURL, "/") + "/")
		if err != nil {
			return "", err
		}
		ref, err := url.Parse(chartURL)
		if err != nil {
			return "", err
		}
		chartURL = base.ResolveReference(ref).String()
	}
	return chartURL, nil
}

// chartHTTPClient bounds remote chart/index fetches so a slow or stalled
// repository can't hang the connection indefinitely.
var chartHTTPClient = &http.Client{Timeout: 60 * time.Second}

// maxChartDownloadSize caps a downloaded chart archive or repository index
// (128 MiB) so a misbehaving repo can't exhaust memory. It is a var (not a
// const) only so tests can lower it without downloading 128 MiB.
var maxChartDownloadSize int64 = 128 << 20

// httpGetBytes fetches a URL with optional basic auth, a request timeout,
// and a bounded read.
func httpGetBytes(rawURL, username, password string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if username != "" || password != "" {
		req.SetBasicAuth(username, password)
	}
	resp, err := chartHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch %q: status %d", rawURL, resp.StatusCode)
	}
	// Read up to one byte past the cap so we can tell "exactly at the limit"
	// from "exceeds the limit". io.LimitReader alone returns EOF at the cap
	// with no error, silently truncating an oversized archive/index.
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxChartDownloadSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxChartDownloadSize {
		return nil, fmt.Errorf("response from %q exceeds the maximum allowed size of %d bytes", rawURL, maxChartDownloadSize)
	}
	return data, nil
}

// lastPathSegment returns the final path segment of a registry reference,
// where a tag (":") or digest ("@") would appear.
func lastPathSegment(ref string) string {
	if _, after, ok := strings.CutLast(ref, "/"); ok {
		return after
	}
	return ref
}
