// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package repoid

import (
	"net/url"
	"strings"
)

// RedactedSegment replaces a path segment RedactGitRemoteURL takes for a
// credential.
const RedactedSegment = "REDACTED"

// RedactGitRemoteURL returns a git remote that is safe to display and to
// upload. Scheme, host, port and path stay as they are written. Exactly this
// is removed:
//
//  1. The user-info, in every form: the user name and the password or token
//     before the "@" of a URL (https://user:token@host/...), and the user of
//     the scp-like form (git@host:owner/repo becomes host:owner/repo). A
//     percent-encoded "@" (%40) ends the user-info as well, so that a remote
//     pasted with the separator encoded does not keep its token.
//  2. The query and the fragment, whole, from the first "?" or "#".
//  3. A path segment that reads as a credential, replaced by
//     RedactedSegment. Percent-decoded and cut at ":", "=", ";", "@", "," and
//     "&", a segment reads as a credential when one of its parts starts with
//     a token prefix a forge issues (ghp_, gho_, ghu_, ghs_, ghr_,
//     github_pat_, glpat-, gldt-, glrt-, glcbt-, glptt-, ATBB, ATATT) and
//     has 16 or more characters after it, is 32
//     or more hexadecimal digits, or is 40 or more characters of the base64
//     alphabets with an upper-case letter, a lower-case letter and a digit;
//     or when the segment assigns a value to a name that holds "token",
//     "secret", "password", "passwd", "pwd", "key", "auth", "credential" or
//     "sig". A 40-digit commit hash in a path is removed by the same rule.
//
// A local path is returned unchanged. A string with control characters is not
// a remote and comes back empty. The result of a remote with an "@" in its
// path (not in its host part) can be shortened further than rule 1 says; it
// never keeps more.
func RedactGitRemoteURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if hasControl(raw) {
		return ""
	}

	prefix, rest := "", raw
	if i := strings.Index(raw, "://"); i >= 0 {
		prefix, rest = raw[:i+3], raw[i+3:]
	} else if before, _, ok := strings.Cut(raw, ":"); !ok || strings.Contains(before, "/") {
		// A local path: no host, so no user-info and no query.
		return raw
	}

	// The user-info ends at the last "@" before the path starts.
	authorityEnd := strings.IndexAny(rest, "/?#")
	if authorityEnd < 0 {
		authorityEnd = len(rest)
	}
	if prefix == "" {
		// scp-like: the path starts at the first ":", unless a password with
		// a ":" was put in front of the host.
		if colon := strings.Index(rest, ":"); strings.Contains(rest[:colon], "@") {
			authorityEnd = colon
		}
	}
	rest = rest[lastAt(rest[:authorityEnd]):]

	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}

	// What is left is host[:port] and the path. The first element is the host
	// (for the scp-like form, host:first-segment) and is kept.
	segments := strings.Split(rest, "/")
	for i := 1; i < len(segments); i++ {
		if isCredentialSegment(segments[i]) {
			segments[i] = RedactedSegment
		}
	}
	if prefix == "" {
		if host, first, ok := strings.Cut(segments[0], ":"); ok && isCredentialSegment(first) {
			segments[0] = host + ":" + RedactedSegment
		}
	}
	return prefix + strings.Join(segments, "/")
}

// lastAt is the index after the last "@" or "%40" in s, 0 when it has none.
func lastAt(s string) int {
	end := strings.LastIndex(s, "@") + 1
	if i := strings.LastIndex(strings.ToLower(s), "%40"); i >= 0 && i+3 > end {
		end = i + 3
	}
	return end
}

var tokenPrefixes = []string{
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
	"glpat-", "gldt-", "glrt-", "glcbt-", "glptt-",
	"ATBB", "ATATT",
}

var secretNames = []string{"token", "secret", "password", "passwd", "pwd", "key", "auth", "credential", "sig"}

func isCredentialSegment(segment string) bool {
	if decoded, err := url.PathUnescape(segment); err == nil {
		segment = decoded
	}
	if name, value, ok := strings.Cut(segment, "="); ok && value != "" {
		name = strings.ToLower(name)
		for _, n := range secretNames {
			if strings.Contains(name, n) {
				return true
			}
		}
	}
	for _, part := range strings.FieldsFunc(segment, func(r rune) bool {
		return strings.ContainsRune(":=;@,&", r)
	}) {
		if isCredential(part) {
			return true
		}
	}
	return false
}

func isCredential(s string) bool {
	for _, p := range tokenPrefixes {
		if strings.HasPrefix(s, p) && len(s) >= len(p)+16 {
			return true
		}
	}
	var upper, lower, digit bool
	hexOnly, base64Only := true, true
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case r >= 'a' && r <= 'z':
			lower = true
			hexOnly = hexOnly && r <= 'f'
		case r >= 'A' && r <= 'Z':
			upper = true
			hexOnly = hexOnly && r <= 'F'
		case r == '+' || r == '/' || r == '-' || r == '_':
			hexOnly = false
		default:
			hexOnly, base64Only = false, false
		}
	}
	if hexOnly && len(s) >= 32 {
		return true
	}
	return base64Only && len(s) >= 40 && upper && lower && digit
}
