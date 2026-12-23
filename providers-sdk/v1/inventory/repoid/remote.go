// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package repoid turns a git remote into the platform id of the repository it
// names, so that every scanner that identifies a repository builds the same
// string. It imports the standard library only.
package repoid

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ErrMalformedRemote is returned for a string that cannot be the remote of a
// repository on a host: a local path, a remote without a host, without an
// owner or without a name, with a path traversal, or with control characters.
var ErrMalformedRemote = errors.New("malformed git remote URL")

// GitRemote is a parsed git remote. It never holds the user name, password or
// token of the remote, nor its query or fragment.
type GitRemote struct {
	// Scheme is the lower-cased URL scheme: "https", "http", "ssh", "git",
	// "git+ssh", "ssh+git", "ftp" or "ftps". The scp-like form
	// (git@host:owner/repo) is "ssh".
	Scheme string
	// SCPLike is true for the scp-like form, whose path is taken as written.
	// The path of a URL form is percent-decoded.
	SCPLike bool
	// Host is the host name as the remote spells it, letter case included,
	// without the port. An IPv6 address keeps its brackets.
	Host string
	// Port is the port of the remote, empty when it names none.
	Port string
	// Segments are the path segments of the repository, at least two, none
	// empty. A ".git" suffix of the last one is removed.
	Segments []string
}

// remoteSchemes are the URL schemes git fetches from a host with.
var remoteSchemes = map[string]bool{
	"https": true, "http": true, "ssh": true, "git": true,
	"git+ssh": true, "ssh+git": true, "ftp": true, "ftps": true,
}

// ParseGitRemote parses a git remote in any spelling git accepts for a
// repository on a host:
//
//	https://host/owner/repo.git        http://host:8080/owner/repo
//	https://user:token@host/owner/repo ssh://git@host:2222/owner/repo.git
//	git://host/owner/repo.git          git@host:owner/repo.git
//	git@host:group/subgroup/repo.git   host:2222:owner/repo (go-git's port form)
//
// Surrounding white space, a query, a fragment, trailing slashes and one
// ".git" suffix are dropped. It returns ErrMalformedRemote for everything
// else, including local paths, file:// URLs and a single-letter scp-like host
// (a Windows drive, as in C:/src/repo).
func ParseGitRemote(raw string) (GitRemote, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || hasControl(raw) {
		return GitRemote{}, ErrMalformedRemote
	}

	var r GitRemote
	var path string
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			// The parse error quotes the input, credentials included.
			return GitRemote{}, ErrMalformedRemote
		}
		r.Scheme = strings.ToLower(u.Scheme)
		if !remoteSchemes[r.Scheme] {
			return GitRemote{}, fmt.Errorf("%w: scheme %q names no host", ErrMalformedRemote, r.Scheme)
		}
		r.Host, r.Port = u.Hostname(), u.Port()
		if strings.Contains(r.Host, ":") {
			r.Host = "[" + r.Host + "]"
		}
		path = u.EscapedPath()
	} else {
		authority, rest, ok := strings.Cut(raw, ":")
		if !ok || strings.Contains(authority, "/") || strings.HasPrefix(rest, `\`) {
			return GitRemote{}, ErrMalformedRemote
		}
		if i := strings.LastIndex(authority, "@"); i >= 0 {
			authority = authority[i+1:]
		}
		if len(authority) == 1 {
			return GitRemote{}, ErrMalformedRemote
		}
		r.Scheme, r.SCPLike, r.Host = "ssh", true, authority
		if port, after, ok := strings.Cut(rest, ":"); ok && isPort(port) {
			r.Port, rest = port, after
		}
		path, _, _ = strings.Cut(rest, "?")
	}
	if !validRemoteHost(r.Host) {
		return GitRemote{}, ErrMalformedRemote
	}

	segments := strings.Split(strings.Trim(path, "/"), "/")
	if len(segments) < 2 {
		return GitRemote{}, ErrMalformedRemote
	}
	for i, s := range segments {
		if !r.SCPLike {
			decoded, err := url.PathUnescape(s)
			if err != nil {
				return GitRemote{}, ErrMalformedRemote
			}
			s = decoded
		}
		if i == len(segments)-1 {
			s = strings.TrimSuffix(s, ".git")
		}
		if !validSegment(s) {
			return GitRemote{}, ErrMalformedRemote
		}
		segments[i] = s
	}
	r.Segments = segments
	return r, nil
}

// valid reports whether r is what ParseGitRemote returns. A GitRemote built
// by hand goes through the same checks before it becomes part of an id.
func (r GitRemote) valid() bool {
	if !validRemoteHost(r.Host) || len(r.Segments) < 2 {
		return false
	}
	for _, s := range r.Segments {
		if !validSegment(s) {
			return false
		}
	}
	return true
}

// validSegment rejects an empty segment, "." and "..", a slash or backslash
// (possible only percent-encoded) and control characters.
func validSegment(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, `/\`) && !hasControl(s)
}

// validRemoteHost rejects an empty host and one with white space, control
// characters or a character that ends a host in a URL.
func validRemoteHost(host string) bool {
	return host != "" && !strings.ContainsAny(host, " /\\@?#%") && !hasControl(host)
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	})
}

func isPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
}
