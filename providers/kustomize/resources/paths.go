// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"path/filepath"
	"regexp"
	"strings"
)

// resolveContainedPath resolves rel against baseDir and returns the path to
// read, refusing anything that lands outside baseDir. It is shared by every
// place a kustomization names a sibling file to read (patches, replacements),
// so a malicious or mistaken reference such as "../../etc/passwd" — or a
// symlink inside the directory whose target escapes it — can't reach past the
// scan root.
//
// Both the base and the candidate are symlink-resolved before the containment
// check so a symlinked scan root (e.g. /tmp on macOS, which resolves to
// /private/tmp) doesn't cause false rejections. When symlink resolution fails
// for any reason other than a resolvable escape — a broken or unresolvable
// component in baseDir itself, or a candidate that simply doesn't exist yet —
// it falls back to a lexical containment check so a perfectly readable file
// isn't silently dropped.
func resolveContainedPath(baseDir, rel string) (string, bool) {
	full := filepath.Join(baseDir, rel)
	base, target := filepath.Clean(baseDir), filepath.Clean(full)
	if rb, err := filepath.EvalSymlinks(baseDir); err == nil {
		if rt, err := filepath.EvalSymlinks(full); err == nil {
			base, target = rb, rt
		}
	}

	relPath, err := filepath.Rel(base, target)
	if err != nil {
		return "", false
	}
	if relPath == ".." || strings.HasPrefix(relPath, ".."+string(filepath.Separator)) {
		return "", false
	}
	return target, true
}

// isRemoteFile reports whether a file reference is a URL. krusty downloads
// http and https URLs; any other scheme is no local path either.
func isRemoteFile(ref string) bool {
	return strings.Contains(ref, "://")
}

// scpUserPrefix matches the user part of an SCP-style git URL such as
// git@example.com:org/repo, as krusty's git URL parser does.
var scpUserPrefix = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]*@`)

// isRemoteRoot reports whether a resource or component reference is one
// krusty may treat as a git repository to clone. It covers every form
// krusty's git URL parser can accept: a URL scheme, the "git::" prefix, an
// SCP-style user@host, or a github.com host without a scheme. Kustomize tries
// this parse before it looks for a local directory, so a local path in one of
// these forms is cloned too.
func isRemoteRoot(ref string) bool {
	if isRemoteFile(ref) {
		return true
	}
	lower := strings.ToLower(ref)
	return strings.HasPrefix(lower, "git::") ||
		strings.HasPrefix(lower, "github.com/") ||
		strings.HasPrefix(lower, "github.com:") ||
		scpUserPrefix.MatchString(ref)
}
