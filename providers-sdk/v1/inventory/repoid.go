// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package inventory

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// platformIDPrefix starts every platform id Mondoo Platform mints.
const platformIDPrefix = "//platformid.api.mondoo.app/"

// RepositoryPlatformID maps a git source URL to the platform id of the
// repository asset it names. It accepts https and ssh URLs, scp-like remotes
// (git@host:owner/repo), with or without credentials, a port, a trailing slash
// or a ".git" suffix. ok is false when the URL names no owner and repository.
//
// The id depends on the host:
//
//   - github.com:    runtime/github/owner/<owner>/repository/<repo>
//   - gitlab.com:    runtime/gitlab/group/<group path>/project/<project path>
//   - dev.azure.com: runtime/azuredevops/organization/<org>/project/<project>/repository/<repo>,
//     each segment lower-cased and path-escaped, from any of the three Azure
//     DevOps Services URL shapes (dev.azure.com, <org>.visualstudio.com, ssh v3)
//   - any other:     runtime/git/<host>/<owner>/<repo>
//
// The host is lower-cased, and the documented SSH-over-443 endpoints
// (ssh.github.com, altssh.gitlab.com) are the same host as github.com and
// gitlab.com. Owner and repository keep the case they are written in, except
// on Azure DevOps, whose names are case-insensitive: GitHub and GitLab names
// are case-insensitive too, but the ids their providers mint carry the case
// the API returns, and folding here would make an id no other producer mints.
//
// GitHub Enterprise and self-managed GitLab hosts get the generic git id. This
// is what code scanners send today; it is not the id the GitHub provider mints
// for a GitHub Enterprise connection, which carries the host in its own shape
// (runtime/github/host/<host>/owner/<owner>/repository/<repo>).
func RepositoryPlatformID(sourceURL string) (id string, ok bool) {
	host, owner, repo := ParseGitRemote(sourceURL)
	if owner == "" || repo == "" || strings.Contains(repo, "/") {
		return "", false
	}
	switch host {
	case "github.com":
		if strings.Contains(owner, "/") {
			return "", false
		}
		return platformIDPrefix + "runtime/github/owner/" + owner + "/repository/" + repo, true
	case "gitlab.com":
		// A GitLab group may be nested, so the owner keeps its '/'.
		return platformIDPrefix + "runtime/gitlab/group/" + owner + "/project/" + repo, true
	case azdoHost:
		org, project, found := strings.Cut(owner, "/")
		if !found || org == "" || project == "" || strings.Contains(project, "/") ||
			strings.EqualFold(org, azdoGitSegment) || strings.EqualFold(project, azdoGitSegment) {
			// "_git" is the path word of an unfolded URL with no project,
			// never a project name.
			return "", false
		}
		seg := func(s string) string { return url.PathEscape(strings.ToLower(s)) }
		return platformIDPrefix + "runtime/azuredevops/organization/" + seg(org) +
			"/project/" + seg(project) + "/repository/" + seg(repo), true
	}
	if host == "" {
		host = "git"
	}
	return platformIDPrefix + "runtime/git/" + host + "/" + owner + "/" + repo, true
}

// ParseGitRemote splits a git remote URL into host, owner and repository. It
// handles scp-style (git@github.com:owner/repo.git), https and ssh URLs, a
// trailing ".git" and nested GitLab groups (the owner is the full namespace
// path before the last segment). The host is lower-cased, without a port, and
// mapped onto its canonical name. An Azure DevOps Services remote folds onto
// host dev.azure.com, owner "<organization>/<project>" (the organization
// lower-cased) and the repository name. A part it cannot determine is "".
func ParseGitRemote(remote string) (host, owner, repo string) {
	rawHost, owner, repo := splitGitRemote(remote)
	host = canonicalGitHost(rawHost)
	if h, o, r, ok := foldAzureDevOpsRemote(remote, rawHost, owner, repo); ok {
		return h, o, r
	}
	return host, owner, repo
}

// gitHostAliases maps a git provider's alternate endpoints onto its canonical
// host. Only endpoints the provider documents as the same service belong here:
// an alias to the wrong host would attach findings to a different repository.
var gitHostAliases = map[string]string{
	"ssh.github.com":    "github.com", // GitHub SSH over port 443
	"altssh.gitlab.com": "gitlab.com", // GitLab SSH over port 443
}

// canonicalGitHost lower-cases a host and maps an alternate endpoint onto the
// host the platform knows the repository by.
func canonicalGitHost(host string) string {
	host = strings.ToLower(host)
	if canon, ok := gitHostAliases[host]; ok {
		return canon
	}
	return host
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// splitGitRemote is the provider-agnostic split behind ParseGitRemote. The
// host is returned as written, with any :port dropped.
func splitGitRemote(remote string) (host, owner, repo string) {
	s := strings.TrimSpace(remote)
	if s == "" {
		return "", "", ""
	}
	// Strip a scheme, remembering it so a URL's :port isn't mistaken for an
	// scp host:path separator below.
	scheme := false
	if i := strings.Index(s, "://"); i >= 0 {
		s, scheme = s[i+3:], true
	}
	// Strip userinfo. It lives in the authority, which ends at the first '/',
	// so an '@' in the path is never its separator. In a URL the last '@' of
	// the authority separates (a password may hold one); scp syntax has no
	// password, so there it is the first.
	authEnd := len(s)
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		authEnd = slash
	}
	at := strings.IndexByte(s[:authEnd], '@')
	if scheme {
		at = strings.LastIndexByte(s[:authEnd], '@')
	}
	if at >= 0 {
		s = s[at+1:]
	}
	// Separate the host from the path. A URL authority ends at the first '/';
	// scp syntax uses host:path and a bare remote host/path, so for non-URLs
	// the first ':' or '/' delimits the host.
	end := strings.IndexByte(s, ']')
	switch {
	case strings.HasPrefix(s, "[") && end > 0:
		// An IPv6 literal: its colons are neither a port nor the scp separator.
		host, s = s[1:end], s[end+1:]
		if !scheme {
			s = strings.TrimPrefix(s, ":")
		} else if slash := strings.IndexByte(s, '/'); slash >= 0 {
			s = s[slash+1:]
		} else {
			s = ""
		}
	case scheme:
		if slash := strings.IndexByte(s, '/'); slash >= 0 {
			host, s = s[:slash], s[slash+1:]
		} else {
			host, s = s, ""
		}
		host, _, _ = strings.Cut(host, ":") // drop :port
	default:
		colon := strings.IndexByte(s, ':')
		slash := strings.IndexByte(s, '/')
		switch {
		case colon >= 0 && (slash < 0 || colon < slash):
			host, s = s[:colon], s[colon+1:]
		case slash >= 0:
			host, s = s[:slash], s[slash+1:]
		}
	}
	// A trailing slash may follow the ".git" suffix (repo.git/), so the
	// slashes go first; the second trim covers a worktree's "repo/.git".
	s = strings.TrimPrefix(s, "/")
	s = strings.TrimRight(s, "/")
	s = strings.TrimSuffix(s, ".git")
	s = strings.TrimRight(s, "/")
	if s == "" {
		return host, "", ""
	}
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		owner, repo = s[:i], s[i+1:]
	} else {
		repo = s
	}
	return host, owner, repo
}

// Azure DevOps Services hosts. A repository is reachable at all three:
//
//	https://dev.azure.com/<org>/<project>/_git/<repo>
//	https://<org>.visualstudio.com/[DefaultCollection/]<project>/_git/<repo>
//	git@ssh.dev.azure.com:v3/<org>/<project>/<repo>
const (
	azdoHost        = "dev.azure.com"
	azdoSSHHost     = "ssh.dev.azure.com"
	azdoLegacyHost  = ".visualstudio.com"
	azdoGitSegment  = "_git"
	azdoSSHVersion  = "v3"
	azdoDefaultColl = "DefaultCollection"
)

// isAzureDevOpsHost reports whether host is an Azure DevOps Services git
// endpoint. A host with a non-ASCII byte never is: strings.ToLower would turn
// a look-alike such as org.vİsualstudio.com into a real one.
func isAzureDevOpsHost(host string) bool {
	if !isASCII(host) {
		return false
	}
	h := strings.ToLower(host)
	return h == azdoHost || h == azdoSSHHost ||
		(strings.HasSuffix(h, azdoLegacyHost) && len(h) > len(azdoLegacyHost))
}

// foldAzureDevOpsRemote folds an Azure DevOps Services remote onto one
// identity and reports ok=false for any other remote. rawHost is the host as
// written: a non-ASCII host never folds. A URL copied from the web UI carries
// a query or fragment, which may hold a '/', so it is split again without
// them and retried.
func foldAzureDevOpsRemote(remote, rawHost, owner, repo string) (string, string, string, bool) {
	if !isASCII(rawHost) {
		return "", "", "", false
	}
	host := strings.ToLower(rawHost)
	if h, o, r, ok := foldAzureDevOps(host, owner, repo); ok {
		return h, o, r, true
	}
	if i := strings.IndexAny(remote, "?#"); i >= 0 && isAzureDevOpsHost(rawHost) {
		_, o, r := splitGitRemote(remote[:i])
		return foldAzureDevOps(host, o, r)
	}
	return "", "", "", false
}

// foldAzureDevOps rewrites the generic split of an Azure DevOps Services
// remote into host dev.azure.com, owner "<organization>/<project>" and the
// repository. Names are percent-decoded and the organization is lower-cased
// (the visualstudio.com form can only carry it in the lower-cased host).
// Anything that is not exactly one of the three shapes is ok=false.
func foldAzureDevOps(host, owner, repo string) (string, string, string, bool) {
	if repo == "" {
		return "", "", "", false
	}
	segs := strings.Split(owner, "/")
	var org, proj string
	switch {
	case host == azdoHost:
		// <org>/<project>/_git, repo
		if len(segs) != 3 || !strings.EqualFold(segs[2], azdoGitSegment) {
			return "", "", "", false
		}
		org, proj = segs[0], segs[1]
	case host == azdoSSHHost:
		// v3/<org>/<project>, repo
		if len(segs) != 3 || !strings.EqualFold(segs[0], azdoSSHVersion) {
			return "", "", "", false
		}
		org, proj = segs[1], segs[2]
	case strings.HasSuffix(host, azdoLegacyHost):
		org = strings.TrimSuffix(host, azdoLegacyHost)
		if org == "" || strings.Contains(org, ".") {
			return "", "", "", false
		}
		switch {
		case len(segs) == 2 && strings.EqualFold(segs[1], azdoGitSegment) && !strings.EqualFold(segs[0], azdoDefaultColl):
			proj = segs[0]
		case len(segs) == 3 && strings.EqualFold(segs[0], azdoDefaultColl) && strings.EqualFold(segs[2], azdoGitSegment):
			proj = segs[1]
		default:
			return "", "", "", false
		}
	default:
		return "", "", "", false
	}
	org, okOrg := azdoName(org)
	proj, okProj := azdoName(proj)
	repo, okRepo := azdoName(repo)
	if !okOrg || !okProj || !okRepo {
		return "", "", "", false
	}
	return azdoHost, strings.ToLower(org) + "/" + proj, repo, true
}

// azdoName percent-decodes one URL segment into the name Azure DevOps shows.
// A name Azure DevOps cannot have (undecodable, blank, padded with spaces,
// holding a '/', a forbidden character, or a control or invisible formatting
// character) is rejected rather than guessed at.
func azdoName(segment string) (string, bool) {
	name, err := url.PathUnescape(segment)
	if err != nil || name == "." || name == ".." || strings.TrimSpace(name) != name || name == "" ||
		strings.Contains(name, "/") || strings.ContainsAny(name, azdoForbiddenChars) ||
		strings.ContainsFunc(name, isControlOrFormatRune) {
		return "", false
	}
	return name, true
}

// azdoForbiddenChars are the characters Azure DevOps refuses in project and
// repository names.
const azdoForbiddenChars = `\:*?"<>|;#$,+={}[]`

func isControlOrFormatRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
}
