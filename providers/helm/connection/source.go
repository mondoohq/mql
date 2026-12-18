// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"strings"

	"helm.sh/helm/v3/pkg/registry"
)

// Source types reported by helm.chart.sourceType.
const (
	SourceLocal      = "local"      // a chart directory or archive on disk
	SourceGit        = "git"        // a chart directory in a cloned git repository
	SourceRepository = "repository" // a chart name resolved against a chart repository index
	SourceURL        = "url"        // a chart archive downloaded from a URL
	SourceOCI        = "oci"        // a chart pulled from an OCI registry
)

// optionGitURL is the option a git-discovered asset carries with the URL of
// the repository to clone.
const optionGitURL = "http-url"

// ChartSource records where a top-level chart came from. Every URL in it
// has its credentials, query string and fragment removed (RedactLocation).
type ChartSource struct {
	Type             string
	RepositoryURL    string // chart repository (repository) or git repository (git)
	ArchiveURL       string // URL the archive was downloaded from (repository, url)
	RequestedVersion string // --version for a repository or OCI chart
	OCIReference     string // oci:// reference as given (oci)
	ArchiveDigest    string // "sha256:<hex>" of the fetched archive; "" when nothing was fetched
}

// classifyChartSource decides, from the connection path and options alone,
// where the chart comes from. ArchiveURL and ArchiveDigest are only known
// after the fetch and are filled in by resolveChartRef.
func classifyChartSource(rawPath string, opts map[string]string) ChartSource {
	switch {
	case strings.HasPrefix(rawPath, registry.OCIScheme+"://"):
		return ChartSource{
			Type:             SourceOCI,
			OCIReference:     RedactLocation(rawPath),
			RequestedVersion: opts[OptionVersion],
		}
	case strings.HasPrefix(rawPath, "http://") || strings.HasPrefix(rawPath, "https://"):
		return ChartSource{Type: SourceURL}
	case opts[OptionRepo] != "":
		return ChartSource{
			Type:             SourceRepository,
			RepositoryURL:    RedactLocation(opts[OptionRepo]),
			RequestedVersion: opts[OptionVersion],
		}
	case opts[optionGitURL] != "":
		return ChartSource{Type: SourceGit, RepositoryURL: RedactLocation(opts[optionGitURL])}
	default:
		return ChartSource{Type: SourceLocal}
	}
}

// RemoteChartLocation names where a fetched chart comes from, for asset
// identity: the OCI reference, the archive URL, or the repository URL with
// the chart name, each without credentials, query string or fragment. It is
// "" for a chart on disk or in a git repository. The requested version is
// left out, so each version of a chart is the same asset.
func RemoteChartLocation(rawPath string, opts map[string]string) string {
	switch src := classifyChartSource(rawPath, opts); src.Type {
	case SourceOCI:
		return src.OCIReference
	case SourceURL:
		return RedactLocation(rawPath)
	case SourceRepository:
		return strings.TrimSuffix(src.RepositoryURL, "/") + "/" + rawPath
	default:
		return ""
	}
}
