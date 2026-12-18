// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package swift

import (
	"net/url"
	"strings"

	"github.com/package-url/packageurl-go"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/os/resources/cpe"
	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/sbom"
)

// NewSpmPackageUrl creates a Swift Package Manager package URL.
//
// The purl specification requires a namespace for swift: the host and owner of
// the repository the package is fetched from, so
// https://github.com/swiftlang/swift-cmark.git at 0.6.0 is
// pkg:swift/github.com/swiftlang/swift-cmark@0.6.0. A
// package's identity alone cannot give it. location is the pin's source URL,
// in either URL or scp-like (git@host:owner/repo.git) form; the result is ""
// when it names no remote repository, such as a local path.
//
// A pin that resolves a revision with no version (a `.revision(...)` or
// `.branch(...)` requirement) has no version to write, and none is invented:
// the commit goes into the vcs_url qualifier the purl specification defines
// for it, git+<repository URL>@<commit>.
func NewSpmPackageUrl(location, version, revision string) string {
	host, path, ok := spmSource(location)
	if !ok {
		return ""
	}
	namespace, name := host, path
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		namespace, name = host+"/"+path[:i], path[i+1:]
	}
	if name == "" {
		return ""
	}
	var qualifiers packageurl.Qualifiers
	if version == "" && revision != "" {
		if repo := languages.ScrubURL(location); repo != "" {
			if !strings.HasPrefix(repo, "git+") {
				repo = "git+" + repo
			}
			qualifiers = packageurl.QualifiersFromMap(map[string]string{"vcs_url": repo + "@" + revision})
		}
	}
	return packageurl.NewPackageURL(
		"swift",
		namespace,
		name,
		version,
		qualifiers,
		"").String()
}

// spmSource splits a remote source location into its host and its path
// without the leading slash and the .git suffix. Userinfo is never part of the
// result.
func spmSource(location string) (host, path string, ok bool) {
	location = strings.TrimSpace(location)
	if location == "" {
		return "", "", false
	}
	if u, err := url.Parse(location); err == nil && u.Scheme != "" && u.Host != "" {
		if u.Scheme == "file" {
			return "", "", false
		}
		host, path = u.Hostname(), u.Path
	} else if user, rest, found := strings.Cut(location, "@"); found && !strings.Contains(user, "/") {
		// scp-like: git@github.com:owner/repo.git
		h, p, found := strings.Cut(rest, ":")
		if !found || strings.Contains(h, "/") {
			return "", "", false
		}
		host, path = h, p
	} else {
		return "", "", false
	}
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	if host == "" || path == "" {
		return "", "", false
	}
	return host, path, true
}

// NewCocoapodsPackageUrl creates a CocoaPods package URL.
func NewCocoapodsPackageUrl(name string, version string) string {
	return packageurl.NewPackageURL(
		"cocoapods",
		"",
		name,
		version,
		nil,
		"").String()
}

// NewCpes creates CPE entries for a Swift package.
func NewCpes(name string, version string) []string {
	cpes := []string{}
	cpeEntries, err := cpe.NewPackage2Cpe(name, name, version, "", "")
	if err != nil {
		log.Warn().Str("name", name).Str("version", version).Err(err).Msg("failed to create cpe for Swift package")
	} else if len(cpeEntries) > 0 {
		cpes = append(cpes, cpeEntries...)
	}
	return cpes
}

// NewEvidenceList converts a list of file paths to evidence entries.
func NewEvidenceList(evidence []string) []*sbom.Evidence {
	evidenceList := make([]*sbom.Evidence, len(evidence))
	for i, e := range evidence {
		evidenceList[i] = &sbom.Evidence{
			Type:  sbom.EvidenceType_EVIDENCE_TYPE_FILE,
			Value: e,
		}
	}
	return evidenceList
}
