// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package pnpmlock

import (
	"sort"
	"strings"

	"github.com/package-url/packageurl-go"

	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/providers/os/resources/languages/javascript"
)

// scopeOf maps a pnpm lock entry to a languages package scope. pnpm marks a
// dev-only package with `dev: true` in the packages map (v5/v6); v9 does not
// carry the flag per entry. So a flag-less entry means "production" only when the
// lockfile version actually distinguishes dev (v5/v6); on v9 it means "unknown",
// and we return "" rather than mislabel a dev-only package as production.
func scopeOf(entry Package, lockfileVersion float64) string {
	if entry.Dev {
		return languages.PackageScopeDev
	}
	if lockfileVersion >= 7 {
		return ""
	}
	return languages.PackageScopeProd
}

// dependsOnRefs resolves a pnpm entry's `dependencies` (name→resolved-version)
// to the refs (purls) of the depended-on packages. pnpm's store is flat and
// keyed by name+version, so each dependency value is already a concrete version;
// the ref is built the same way Transitive() builds each package's own Purl, so
// an edge ref matches its target node's Purl. Returns sorted, deduped purls.
func dependsOnRefs(deps map[string]string) []string {
	if len(deps) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var refs []string
	for name, ver := range deps {
		ver = cleanVersionSuffix(ver)
		if name == "" || ver == "" {
			continue
		}
		ref := javascript.NewPackageUrl(name, ver)
		if !seen[ref] {
			seen[ref] = true
			refs = append(refs, ref)
		}
	}
	sort.Strings(refs)
	return refs
}

// pnpmLock is what the extractor read out of a pnpm-lock.yaml: the lockfile
// documents merged, plus the configuration dependencies of an environment
// document.
type pnpmLock struct {
	*Lockfile
	// configDeps are an environment document's configDependencies, name to
	// resolved version, with their resolution read from that document.
	configDeps map[string]pnpmConfigDep

	// evidence is a list of file paths where the pnpm-lock.yaml was found.
	evidence []string
}

type pnpmConfigDep struct {
	version   string
	integrity string
}

// ParsePackageKey extracts the package name and version from a key of a pnpm
// lockfile's packages or snapshots map. lockfileVersion is
// Lockfile.Version().
//
// The format depends on the lockfile version:
//
//	v5:  /name/version or /@scope/name/version
//	v6:  /name@version or /@scope/name@version
//	v9:  name@version or @scope/name@version
func ParsePackageKey(key string, lockfileVersion float64) (name, ver string, ok bool) {
	switch {
	case lockfileVersion >= 9:
		return parseAtSeparatedKey(key)
	case lockfileVersion >= 6:
		return parsePnpmV6Key(key)
	default:
		return parsePnpmV5Key(key)
	}
}

// parseAtSeparatedKey parses keys in the format name@version or
// @scope/name@version. Used for both v6 (after stripping leading /) and v9.
//
// The name ends at the first "@" after position 0: a scoped name starts with
// "@" and contains no other. Splitting at the last "@" instead broke every key
// whose resolution holds one, such as
// a@git+ssh://git@example.com:2222/org/a.git#<commit>, and turned the URL's
// user name and token into part of the package name.
//
// The version returned for a URL resolution is the URL itself; isURLResolution
// tells the caller to take the version from the entry instead.
func parseAtSeparatedKey(key string) (name, ver string, ok bool) {
	// Strip parenthesized peer-dep suffixes before splitting, since they
	// can contain @ characters (e.g. "react-dom@18.2.0(react@18.2.0)").
	if idx := strings.IndexByte(key, '('); idx > 0 {
		key = key[:idx]
	}

	idx := strings.IndexByte(key[min(1, len(key)):], '@')
	if idx < 0 {
		return "", "", false
	}
	idx++ // account for the skipped first byte
	name, ver = key[:idx], key[idx+1:]
	if !isURLResolution(ver) {
		ver = cleanVersionSuffix(ver)
	}
	if name == "" || ver == "" {
		return "", "", false
	}
	return name, ver, true
}

// isURLResolution reports whether what follows a key's name is a location
// rather than a version: a git or tarball URL, or a local path.
func isURLResolution(s string) bool {
	if strings.Contains(s, "://") {
		return true
	}
	for _, prefix := range []string{"file:", "link:", "git+", "github:", "https:", "http:"} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// sourceQualifiers says where a package that is not from the registry came
// from: vcs_url for a git resolution, download_url for a tarball. Every URL is
// scrubbed of credentials first, and one that cannot be scrubbed is left out.
// keyResolution is what followed the name in the package's key, used when the
// entry's resolution does not name the repository.
func sourceQualifiers(res Resolution, keyResolution string) packageurl.Qualifiers {
	if res.Type == "git" || res.Repo != "" || strings.HasPrefix(keyResolution, "git+") {
		repo, commit := res.Repo, res.Commit
		if repo == "" {
			repo, commit, _ = strings.Cut(keyResolution, "#")
		}
		repo = languages.ScrubURL(repo)
		if repo == "" {
			return nil
		}
		if !strings.HasPrefix(repo, "git+") {
			repo = "git+" + repo
		}
		if commit != "" {
			repo += "@" + commit
		}
		return packageurl.QualifiersFromMap(map[string]string{"vcs_url": repo})
	}
	tarball := res.Tarball
	if tarball == "" {
		tarball = keyResolution
	}
	if u := languages.ScrubURL(tarball); u != "" && !strings.HasPrefix(u, "file:") && !strings.HasPrefix(u, "link:") {
		return packageurl.QualifiersFromMap(map[string]string{"download_url": u})
	}
	return nil
}

// parsePnpmV6Key parses v6 keys: /name@version or /@scope/name@version.
func parsePnpmV6Key(key string) (name, ver string, ok bool) {
	key = strings.TrimPrefix(key, "/")
	if key == "" {
		return "", "", false
	}
	return parseAtSeparatedKey(key)
}

// parsePnpmV5Key parses v5 keys: /name/version or /@scope/name/version.
func parsePnpmV5Key(key string) (name, ver string, ok bool) {
	key = strings.TrimPrefix(key, "/")
	if key == "" {
		return "", "", false
	}

	if strings.HasPrefix(key, "@") {
		// @scope/name/version
		parts := strings.SplitN(key, "/", 3)
		if len(parts) < 3 {
			return "", "", false
		}
		name = parts[0] + "/" + parts[1]
		ver = parts[2]
	} else {
		// name/version
		parts := strings.SplitN(key, "/", 2)
		if len(parts) < 2 {
			return "", "", false
		}
		name = parts[0]
		ver = parts[1]
	}

	ver = cleanVersionSuffix(ver)
	if name == "" || ver == "" {
		return "", "", false
	}
	return name, ver, true
}

// cleanVersionSuffix strips peer dependency and parenthesized suffixes from version strings.
func cleanVersionSuffix(ver string) string {
	// Strip parenthesized suffixes first (e.g. "1.0.0(react@18.0.0)").
	if idx := strings.IndexByte(ver, '('); idx > 0 {
		ver = ver[:idx]
	}
	// Strip peer dependency suffix (e.g. "1.0.0_peer@2.0.0").
	if idx := strings.IndexByte(ver, '_'); idx > 0 {
		ver = ver[:idx]
	}
	return ver
}
