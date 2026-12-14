// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package javascript

import (
	"regexp"
	"strings"

	"github.com/Masterminds/semver"
)

// SpecifierKind is what a dependency specifier in a package.json names. Only
// SpecifierVersion names a version or a range of versions; every other kind
// names something else, and must never be written as a package version.
type SpecifierKind int

const (
	// SpecifierTag is a dist-tag ("latest", "next", "beta"): a name the
	// registry maps to a version that changes over time.
	SpecifierTag SpecifierKind = iota
	// SpecifierVersion is an exact version or a semver range ("1.2.3",
	// "^4.3.0", ">=1 <2", "1.x", "*").
	SpecifierVersion
	// SpecifierCatalog is a pnpm catalog reference ("catalog:",
	// "catalog:<name>"). The version is in pnpm-workspace.yaml.
	SpecifierCatalog
	// SpecifierWorkspace is a workspace protocol reference ("workspace:*",
	// "workspace:^1.0.0"): a package of the same repository.
	SpecifierWorkspace
	// SpecifierPath is a local directory or tarball ("file:../a",
	// "link:../a", "./a", "../a", "~/a", "/a").
	SpecifierPath
	// SpecifierURL is a remote location: a git URL, a tarball URL, a hosted
	// git shorthand ("github:owner/repo") or an "owner/repo" GitHub shorthand.
	SpecifierURL
	// SpecifierAlias is an npm alias ("npm:other@^1.0.0"): another package
	// installed under this name. ParseAlias returns what it stands for.
	SpecifierAlias
)

// String returns the kind's name, for logs and test output.
func (k SpecifierKind) String() string {
	switch k {
	case SpecifierVersion:
		return "version"
	case SpecifierCatalog:
		return "catalog"
	case SpecifierWorkspace:
		return "workspace"
	case SpecifierPath:
		return "path"
	case SpecifierURL:
		return "url"
	case SpecifierAlias:
		return "alias"
	default:
		return "tag"
	}
}

// githubShorthand matches npm's "owner/repo" form, optionally with a
// "#committish". npm resolves it from GitHub, never from the registry: a
// registry package name has at most one "/", and only after an "@scope".
var githubShorthand = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9._-]+(#.*)?$`)

// urlPrefixes are the specifier prefixes npm resolves from a remote location.
var urlPrefixes = []string{
	"git+", "git:", "http:", "https:",
	"github:", "gitlab:", "bitbucket:", "gist:",
}

// scpGit matches a git remote in scp form ("git@github.com:owner/repo.git"),
// which npm clones over ssh like a "git+ssh://" URL.
var scpGit = regexp.MustCompile(`^[^@/:\s]+@[^:./\s]+\.[^:\s]+:.+$`)

// pathPrefixes are the specifier prefixes npm and pnpm resolve from the local
// file system.
var pathPrefixes = []string{"file:", "link:", "portal:", "~/", "/", `\`}

// localPath matches what npm reads as a file system path without a prefix
// from pathPrefixes: anything starting with "." (".", "..", "./a", ".\a")
// and a Windows drive ("C:\a", "C:/a").
var localPath = regexp.MustCompile(`^(\.|[A-Za-z]:[\\/])`)

// ClassifySpecifier reports what a package.json dependency specifier names.
// It follows npm's own order: a protocol prefix decides first, then a path or
// a GitHub shorthand, then a semver range. Whatever is left is a dist-tag, the
// form npm falls back to as well.
//
// An empty specifier means any version, as npm treats it.
func ClassifySpecifier(spec string) SpecifierKind {
	spec = strings.TrimSpace(spec)
	switch {
	case spec == "":
		return SpecifierVersion
	case strings.HasPrefix(spec, "catalog:"):
		return SpecifierCatalog
	case strings.HasPrefix(spec, "workspace:"):
		return SpecifierWorkspace
	case strings.HasPrefix(spec, "npm:"):
		return SpecifierAlias
	}
	for _, p := range urlPrefixes {
		if strings.HasPrefix(spec, p) {
			return SpecifierURL
		}
	}
	if scpGit.MatchString(spec) {
		return SpecifierURL
	}
	for _, p := range pathPrefixes {
		if strings.HasPrefix(spec, p) {
			return SpecifierPath
		}
	}
	if localPath.MatchString(spec) {
		return SpecifierPath
	}
	if IsVersionRange(spec) {
		return SpecifierVersion
	}
	if githubShorthand.MatchString(spec) {
		return SpecifierURL
	}
	return SpecifierTag
}

// IsVersionRange reports whether spec is an exact version or a semver range,
// in npm's syntax. npm joins the comparators of one range with a space
// (">=1.2.0 <2"), where the semver library expects a comma, so the spaces are
// rewritten first; a hyphen range ("1.2.3 - 2.0.0") is left as it is.
func IsVersionRange(spec string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return false
	}
	_, err := semver.NewConstraint(npmRangeToConstraint(spec))
	return err == nil
}

// operatorSpace matches a comparison operator followed by spaces, as in
// ">= 2.1.2", so the operator can be joined to its version.
var operatorSpace = regexp.MustCompile(`(>=|<=|>|<|=|~|\^)\s+`)

// npmRangeToConstraint rewrites an npm range into the syntax of
// github.com/Masterminds/semver: comparators joined by commas within each
// "||" alternative.
func npmRangeToConstraint(spec string) string {
	alternatives := strings.Split(spec, "||")
	for i, alt := range alternatives {
		alt = strings.TrimSpace(alt)
		if !strings.Contains(alt, " - ") {
			alt = operatorSpace.ReplaceAllString(alt, "$1")
			alt = strings.Join(strings.Fields(alt), ", ")
		}
		alternatives[i] = alt
	}
	return strings.Join(alternatives, " || ")
}

// ParseAlias splits an npm alias into the package it installs and that
// package's specifier: "npm:@typescript/typescript6@6.0.2" is
// "@typescript/typescript6" at "6.0.2". A bare "npm:name" has an empty
// specifier, which means any version. ok is false for anything that is not an
// alias.
func ParseAlias(spec string) (name, target string, ok bool) {
	rest, found := strings.CutPrefix(strings.TrimSpace(spec), "npm:")
	if !found || rest == "" {
		return "", "", false
	}
	// A scoped name starts with "@"; its version separator is the next one.
	name, target = rest, ""
	if idx := strings.IndexByte(rest[1:], '@'); idx >= 0 {
		name, target = rest[:idx+1], rest[idx+2:]
	}
	if !validAliasName(name) {
		return "", "", false
	}
	return name, target, true
}

// validAliasName reports whether name has the shape of a registry package
// name: "name" or "@scope/name", with no empty part, no white space and no
// leading "." or "_".
func validAliasName(name string) bool {
	if name == "" || strings.ContainsAny(name, " \t\r\n") {
		return false
	}
	if scope, pkg, scoped := strings.Cut(name, "/"); scoped {
		return len(scope) > 1 && scope[0] == '@' && pkg != "" && !strings.Contains(pkg, "/") &&
			!strings.HasPrefix(pkg, ".") && !strings.HasPrefix(pkg, "_")
	}
	return name[0] != '@' && name[0] != '.' && name[0] != '_'
}
