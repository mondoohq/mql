// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/transport"
	inventory "go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// Asset labels that name the commit a scanned checkout was at. The repository
// itself goes into the GitUrlOptionKey label.
const (
	GitBranchLabelKey = "git-branch"
	GitCommitLabelKey = "git-commit"
)

// GitCheckout describes the git checkout a scanned path lies in: the
// repository its remote names, where in the repository the path is, and what
// is checked out. It is read from the .git directory on disk only, without
// network access and without running git.
type GitCheckout struct {
	// Host, Org and Repo identify the repository the remote names. All three
	// are empty when the checkout has no remote or the remote names no
	// repository (a local path).
	Host string
	Org  string
	Repo string
	// RelPath is the scanned path relative to the repository root, with
	// forward slashes. Empty for the root itself.
	RelPath string
	// Branch is the checked-out branch, empty when HEAD is detached.
	Branch string
	// Commit is the hash of the commit HEAD points at, empty in a repository
	// without commits.
	Commit string
	// HTTPURL is the remote as an http(s) URL a browser or git can open,
	// without credentials and without a ".git" suffix. Empty when there is no
	// usable remote.
	HTTPURL string
}

// ReadGitCheckout finds the git checkout path lies in, walking up from path,
// and reads its origin remote (the first remote when there is no origin) and
// HEAD. It reports false when path does not exist, lies outside any checkout,
// or the repository is bare.
func ReadGitCheckout(path string) (GitCheckout, bool) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return GitCheckout{}, false
	}
	// go-git walks up from a path that does not exist as well, so a remote
	// reference such as oci://... would otherwise pick up the repository
	// around the working directory.
	if _, err := os.Stat(absPath); err != nil {
		return GitCheckout{}, false
	}

	repo, err := git.PlainOpenWithOptions(absPath, &git.PlainOpenOptions{
		DetectDotGit:          true,
		EnableDotGitCommonDir: true,
	})
	if err != nil {
		return GitCheckout{}, false
	}
	wt, err := repo.Worktree()
	if err != nil {
		return GitCheckout{}, false
	}
	rel, ok := relativeTo(wt.Filesystem.Root(), absPath)
	if !ok {
		// The worktree root may be spelled differently from absPath (macOS
		// /var vs /private/var), so both sides are resolved and compared
		// again.
		rel, ok = relativeTo(resolveSymlinks(wt.Filesystem.Root()), resolveSymlinks(absPath))
		if !ok {
			return GitCheckout{}, false
		}
	}

	gc := GitCheckout{RelPath: rel}
	gc.Branch, gc.Commit = readGitHead(repo)

	if remoteURL := gitRemoteURL(repo); remoteURL != "" {
		if host, org, name, err := ParseGitRemote(remoteURL); err == nil {
			gc.Host, gc.Org, gc.Repo = host, org, name
		}
		gc.HTTPURL = GitRemoteHTTPURL(remoteURL)
	}
	return gc, true
}

// relativeTo is path relative to root with forward slashes, "" for root
// itself. It reports false for a path outside root.
func relativeTo(root, path string) (string, bool) {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	if rel == "." {
		return "", true
	}
	return filepath.ToSlash(rel), true
}

func resolveSymlinks(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}

// readGitHead names the checked-out branch and the commit HEAD resolves to. A
// branch without commits yet still has its name.
func readGitHead(repo *git.Repository) (branch, commit string) {
	head, err := repo.Reference(plumbing.HEAD, false)
	if err != nil {
		return "", ""
	}
	if head.Type() == plumbing.SymbolicReference {
		if head.Target().IsBranch() {
			branch = head.Target().Short()
		}
		resolved, err := repo.Reference(plumbing.HEAD, true)
		if err != nil {
			return branch, ""
		}
		return branch, resolved.Hash().String()
	}
	return "", head.Hash().String()
}

// gitRemoteURL is the first URL of the origin remote, or of the first remote
// when there is no origin.
func gitRemoteURL(repo *git.Repository) string {
	remote, err := repo.Remote(git.DefaultRemoteName)
	if err != nil {
		remotes, err := repo.Remotes()
		if err != nil || len(remotes) == 0 {
			return ""
		}
		remote = remotes[0]
	}
	urls := remote.Config().URLs
	if len(urls) == 0 {
		return ""
	}
	return urls[0]
}

// HasRepository reports whether the remote named a repository, which is what
// a platform ID and an asset name are built from.
func (g GitCheckout) HasRepository() bool {
	return g.Host != "" && g.Org != "" && g.Repo != ""
}

// PlatformID is the repository identity that providers derive for a whole
// repository discovered by a git integration (the ssh-url connection option),
// with the scanned path appended so that two folders or files of one
// repository stay two assets. The root of the repository is written without a
// path segment. runtime is the platform ID's runtime segment, such as
// "terraform" or "helm". The id is an opaque key: nothing parses the path
// back out of it.
func (g GitCheckout) PlatformID(runtime string) string {
	id := "//platformid.api.mondoo.app/runtime/" + runtime + "/domain/" + g.Host + "/org/" + g.Org + "/repo/" + g.Repo
	if g.RelPath != "" {
		id += "/path/" + g.RelPath
	}
	return id
}

// Name is an asset name's variable part: org/repo, plus the path in the
// repository.
func (g GitCheckout) Name() string {
	n := g.Org + "/" + g.Repo
	if g.RelPath != "" {
		n += "/" + g.RelPath
	}
	return n
}

// SetLabels puts the repository URL, branch and commit on the asset as the
// GitUrlOptionKey, GitBranchLabelKey and GitCommitLabelKey labels. A label
// the asset already carries, set by the user or a CI integration, is kept,
// and a value that is not known is not written.
func (g GitCheckout) SetLabels(asset *inventory.Asset) {
	if asset == nil {
		return
	}
	for key, value := range map[string]string{
		GitUrlOptionKey:   g.HTTPURL,
		GitBranchLabelKey: g.Branch,
		GitCommitLabelKey: g.Commit,
	} {
		if value == "" {
			continue
		}
		if _, set := asset.Labels[key]; set {
			continue
		}
		if asset.Labels == nil {
			asset.Labels = map[string]string{}
		}
		asset.Labels[key] = value
	}
}

var errMalformedGitRemote = errors.New("malformed git remote URL")

// ParseGitRemote reads domain, org and repo out of a git remote URL. go-git's
// endpoint parser accepts every spelling git does (https://, ssh://, git://
// and the scp-like git@host:path) and keeps credentials embedded in the URL
// (a CI token) out of Host and Path; a local path comes back without a host
// and is not a repository identity here.
//
// Org and repo are the first and the last path segment, the cut
// urlx.ParseGitSshUrl makes for the ssh-url connection option, so a
// repository has one identity whichever way it was scanned, a checkout on
// disk or a git integration's clone. Segments in between (GitLab subgroups,
// an Azure DevOps project) are not part of the identity, at the price the
// ssh-url option already pays: two repositories that differ only in a middle
// segment share an id.
func ParseGitRemote(raw string) (domain, org, repo string, err error) {
	ep, err := transport.NewEndpoint(strings.TrimSpace(raw))
	if err != nil || ep.Host == "" {
		return "", "", "", errMalformedGitRemote
	}
	segments := strings.Split(remotePath(ep), "/")
	if len(segments) < 2 {
		return "", "", "", errMalformedGitRemote
	}
	org = segments[0]
	repo = segments[len(segments)-1]
	if org == "" || repo == "" {
		return "", "", "", errMalformedGitRemote
	}
	return ep.Host, org, repo, nil
}

// remotePath is the repository path of an endpoint without surrounding
// slashes, a query, or a ".git" suffix.
func remotePath(ep *transport.Endpoint) string {
	path, _, _ := strings.Cut(ep.Path, "?")
	path = strings.Trim(path, "/")
	return strings.TrimSuffix(path, ".git")
}

// GitRemoteHTTPURL turns a git remote URL in any spelling git accepts into the
// http(s) URL of the repository, the one a browser opens. User name, password
// or token in the remote are dropped, as is a ".git" suffix. An ssh remote
// becomes https on the same host, without the ssh port. It returns "" for a
// remote that names no host (a local path) or that does not parse.
func GitRemoteHTTPURL(raw string) string {
	ep, err := transport.NewEndpoint(strings.TrimSpace(raw))
	if err != nil || ep.Host == "" {
		return ""
	}
	path := remotePath(ep)
	if path == "" {
		return ""
	}

	u := url.URL{Scheme: "https", Host: ep.Host}
	switch ep.Protocol {
	case "http", "https":
		u.Scheme = ep.Protocol
		if ep.Port != 0 {
			u.Host += ":" + strconv.Itoa(ep.Port)
		}
	default:
		// Azure DevOps serves ssh under a different host and path layout:
		// git@ssh.dev.azure.com:v3/org/project/repo is
		// https://dev.azure.com/org/project/_git/repo.
		if ep.Host == "ssh.dev.azure.com" {
			if parts := strings.Split(path, "/"); len(parts) == 4 && parts[0] == "v3" {
				u.Host = "dev.azure.com"
				path = parts[1] + "/" + parts[2] + "/_git/" + parts[3]
			}
		}
	}
	u.Path = "/" + path
	return u.String()
}
