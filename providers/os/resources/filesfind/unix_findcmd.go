// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package filesfind

import (
	"fmt"
	"strconv"
	"strings"
)

var findTypes = map[string]string{
	"file":      "f",
	"directory": "d",
	"character": "c",
	"block":     "b",
	"socket":    "s",
	"link":      "l",
}

func Octal2string(o int64) string {
	return fmt.Sprintf("%o", o)
}

// shellSingleQuote wraps s in single quotes so the shell passes it to the
// command verbatim, with no glob, variable, or command-substitution expansion.
// Any single quote in s is escaped by closing, inserting an escaped quote, then reopening.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// globEscape escapes the characters find's -path treats as a pattern, so
// the start path matches only itself.
func globEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\', '*', '?', '[':
			b.WriteRune('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// FindFlavor says what the target's find supports.
type FindFlavor struct {
	// GNU is GNU findutils, which has -xtype.
	GNU bool
	// NoMaxDepth is a find without -maxdepth (AIX, Solaris), which rejects the option
	// and prints nothing; the depth is then kept by pruning every path below
	// it, which POSIX find supports.
	NoMaxDepth bool
}

// BuildFilesFindCmd builds the find command of a files.find search. The paths
// in prune are neither reported nor entered; files.find's localOnly passes the
// mount points of remote and pseudo filesystems. They are absolute paths below
// from, which must then be a clean path so that find prints them unchanged.
func BuildFilesFindCmd(from string, xdev bool, fileType string, regex string, permission int64, search string, depth *int64, flavor FindFlavor, prune []string) string {
	hasGNUFind, noMaxDepth := flavor.GNU, flavor.NoMaxDepth
	var call strings.Builder
	// find has no "--": a start path with a leading dash would be read as an
	// option. Absolute paths never have one; a relative one is anchored.
	if strings.HasPrefix(from, "-") {
		from = "./" + from
	}

	// Symlinks are matched by their target, like the native walk in fsutil and
	// like `find -L`: a symlink to a regular file is a "file", and -type and
	// -perm test the target, not the link (a symlink's own mode is always
	// 0777). authselect's /etc/pam.d/system-auth is such a symlink; without -L,
	// pam.conf never parsed it (mql#8467). A link search matches every
	// symlink. The walk never descends through a link below the start path,
	// so a search stays below from: plain -L walks into every symlinked
	// directory, which is slow, can hang on a stale mount, and with a link to
	// an ancestor turns a scoped search into a walk of the whole filesystem.
	//
	// Under -L, `-xtype l` is still true for a symlink, so GNU find prunes on
	// it: the tests see the target, but the walk never descends through a
	// link. -prune suppresses the implicit -print, so the command ends with
	// one. The start path is exempt from the prune: on a usr-merged host /bin,
	// /sbin and /lib are themselves symlinks, and pruning them found nothing.
	//
	// BSD and BusyBox find have no -xtype, and no other test that tells a
	// link apart under -L. They walk with -H, which follows only the start
	// path; see buildPOSIXFindCmd.
	if !hasGNUFind {
		return buildPOSIXFindCmd(from, xdev, fileType, regex, permission, search, depth, noMaxDepth, prune)
	}

	call.WriteString("find -L ")
	call.WriteString(shellSingleQuote(from))

	if !xdev {
		call.WriteString(" -xdev")
	}

	call.WriteString(" \\( -path ")
	call.WriteString(shellSingleQuote(globEscape(from)))
	call.WriteString(" -o -xtype l -prune -o -true \\)")
	call.WriteString(prunePaths(prune))

	pruneDepth := depth != nil && noMaxDepth
	if pruneDepth {
		call.WriteString(" -path ")
		call.WriteString(shellSingleQuote(depthPrunePattern(from, *depth)))
		call.WriteString(" -prune -o")
	}

	if fileType != "" {
		t, ok := findTypes[fileType]
		if ok {
			if t == "l" {
				call.WriteString(" -xtype " + t)
			} else {
				call.WriteString(" -type " + t)
			}
		}
	}

	if regex != "" {
		call.WriteString(" -regex ")
		call.WriteString(shellSingleQuote(regex))
	}

	if permission != 0o777 {
		call.WriteString(" -perm -")
		call.WriteString(Octal2string(permission))
	}

	if search != "" {
		call.WriteString(" -name ")
		// Single-quote the pattern so the shell passes it to find verbatim,
		// with no glob, variable, or command-substitution expansion.
		call.WriteString(shellSingleQuote(search))
	}

	if depth != nil && !noMaxDepth {
		call.WriteString(" -maxdepth ")
		// -maxdepth takes a decimal level count, not an octal value.
		call.WriteString(strconv.FormatInt(*depth, 10))
	}

	// -prune suppresses find's implicit -print.
	call.WriteString(" -print")
	return call.String()
}

// buildPOSIXFindCmd builds the search for a find without -xtype (BusyBox,
// BSD, AIX, Solaris), with the semantics of the GNU command: a symlink is
// tested by its target and never descended into, except the start path.
//
// The walk uses -H, so it follows only the start path. Everything that is not
// a symlink is tested where it is found. When the type or permission filter
// depends on what a symlink points at, a second walk hands the symlinks that
// passed the path tests to `find -L <links> -prune`, which tests each target
// without descending into it; `-exec ... {} +` runs it once per batch of
// links, not once per link. The two walks run one after the other, so their
// output lines never interleave.
func buildPOSIXFindCmd(from string, xdev bool, fileType string, regex string, permission int64, search string, depth *int64, noMaxDepth bool, prune []string) string {
	typ := ""
	if fileType != "" {
		typ = findTypes[fileType]
	}

	// the tests on the path, which are the same for a link and its target
	var walk strings.Builder
	walk.WriteString("find -H ")
	walk.WriteString(shellSingleQuote(from))
	if !xdev {
		walk.WriteString(" -xdev")
	}
	walk.WriteString(prunePaths(prune))
	if depth != nil && noMaxDepth {
		walk.WriteString(" -path ")
		walk.WriteString(shellSingleQuote(depthPrunePattern(from, *depth)))
		walk.WriteString(" -prune -o")
	}
	if regex != "" {
		walk.WriteString(" -regex ")
		walk.WriteString(shellSingleQuote(regex))
	}
	if search != "" {
		walk.WriteString(" -name ")
		// Single-quote the pattern so the shell passes it to find verbatim,
		// with no glob, variable, or command-substitution expansion.
		walk.WriteString(shellSingleQuote(search))
	}
	if depth != nil && !noMaxDepth {
		walk.WriteString(" -maxdepth ")
		// -maxdepth takes a decimal level count, not an octal value.
		walk.WriteString(strconv.FormatInt(*depth, 10))
	}

	// the tests on the file itself
	var tests strings.Builder
	if typ != "" {
		tests.WriteString(" -type " + typ)
	}
	if permission != 0o777 {
		tests.WriteString(" -perm -")
		tests.WriteString(Octal2string(permission))
	}

	// A link search tests the links themselves. Without a type or permission
	// filter, a link matches whatever it points at.
	testsTarget := typ != "l" && (typ != "" || (permission != 0o777 && permission != 0))
	if !testsTarget {
		// -prune suppresses find's implicit -print.
		return walk.String() + tests.String() + " -print"
	}

	return walk.String() + " ! -type l" + tests.String() + " -print; " +
		walk.String() + " -type l -exec sh -c 'find -L \"$@\" -prune" + tests.String() + " -print' sh {} +"
}

// prunePaths returns the find expression that skips the given paths: neither
// printed nor descended into. -path matches a glob, so each path is escaped to
// match only itself. The parentheses are a single shell word each, which
// every find supports.
func prunePaths(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(" \\(")
	for i, p := range paths {
		if i > 0 {
			b.WriteString(" -o")
		}
		b.WriteString(" -path ")
		b.WriteString(shellSingleQuote(globEscape(p)))
	}
	b.WriteString(" \\) -prune -o")
	return b.String()
}

// depthPrunePattern returns the -path pattern of the paths more than depth
// levels below from: from/?*/?* for depth 1. Glob characters in from are
// escaped, so they match themselves.
func depthPrunePattern(from string, depth int64) string {
	base := strings.TrimRight(from, "/")
	var escaped strings.Builder
	for _, r := range base {
		if strings.ContainsRune(`*?[]\`, r) {
			escaped.WriteRune('\\')
		}
		escaped.WriteRune(r)
	}
	if depth < 0 {
		depth = 0
	}
	// ?* rather than *: a component is never empty, and /* would match the
	// root itself
	return escaped.String() + strings.Repeat("/?*", int(depth)+1)
}
