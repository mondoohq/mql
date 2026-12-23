// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package repoid

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ForgeKind names the software that serves a repository.
type ForgeKind string

const (
	// ForgeUnknown is a host that is not a well-known forge and is not in
	// the caller's mapping.
	ForgeUnknown     ForgeKind = ""
	ForgeGitHub      ForgeKind = "github"
	ForgeGitLab      ForgeKind = "gitlab"
	ForgeBitbucket   ForgeKind = "bitbucket"
	ForgeAzureDevOps ForgeKind = "azuredevops"
)

// ErrNoRepositoryForm is returned when the forge of a remote has no platform
// id form of its own and the caller named no runtime for the generic form.
var ErrNoRepositoryForm = errors.New("no repository platform id form for this host")

const platformIDPrefix = "//platformid.api.mondoo.app/runtime/"

// Options control how RepositoryPlatformID reads a remote.
type Options struct {
	// ForgeHosts maps a host name (without port, any letter case) to the
	// forge it runs, for hosts whose name does not say: GitHub Enterprise
	// Server, a self-managed GitLab, Bitbucket Data Center. The well-known
	// hosts DetectForge lists cannot be remapped.
	ForgeHosts map[string]ForgeKind
	// GenericRuntime is the runtime segment of the generic form, which is
	// returned for a remote whose forge has no form of its own. See
	// GenericRepositoryPlatformID. Empty means such a remote is an
	// ErrNoRepositoryForm.
	GenericRuntime string
}

// DetectForge names the forge that serves a remote. These hosts are known:
//
//   - GitHub: github.com, ssh.github.com, api.github.com and every
//     <name>.ghe.com (GitHub Enterprise Cloud with data residency)
//   - GitLab: gitlab.com, altssh.gitlab.com
//   - Bitbucket: bitbucket.org, altssh.bitbucket.org
//   - Azure DevOps: dev.azure.com, ssh.dev.azure.com, vs-ssh.visualstudio.com
//     and every <organization>.visualstudio.com
//
// Any other host is looked up in hosts and is ForgeUnknown when it is not
// there. A host name alone never makes a host a forge: gitlab.example.com is
// unknown until the caller maps it.
func DetectForge(r GitRemote, hosts map[string]ForgeKind) ForgeKind {
	host := strings.ToLower(r.Host)
	switch {
	case host == "github.com", host == "ssh.github.com", host == "api.github.com", strings.HasSuffix(host, ".ghe.com"):
		return ForgeGitHub
	case host == "gitlab.com", host == "altssh.gitlab.com":
		return ForgeGitLab
	case host == "bitbucket.org", host == "altssh.bitbucket.org":
		return ForgeBitbucket
	case host == "dev.azure.com", host == "ssh.dev.azure.com", strings.HasSuffix(host, ".visualstudio.com"):
		return ForgeAzureDevOps
	}
	for h, kind := range hosts {
		if strings.ToLower(h) == host {
			return kind
		}
	}
	return ForgeUnknown
}

// RepositoryPlatformID returns the platform id of the repository a remote
// names, and the forge that serves it. The id is the string the provider of
// that forge gives the repository asset:
//
//   - GitHub on github.com: runtime/github/owner/<owner>/repository/<repo>
//   - GitHub on another host:
//     runtime/github/host/<host>/owner/<owner>/repository/<repo>, the host
//     in lower case, without the port and, on <name>.ghe.com, without a
//     leading "api." label
//   - GitLab: runtime/gitlab/group/<group path>/project/<project>, the group
//     path with its subgroups. This form carries no host, as in the GitLab
//     provider, so the same path on two GitLab hosts is one id.
//   - Azure DevOps Services:
//     runtime/azuredevops/organization/<org>/project/<project>/repository/<repo>,
//     every name lower-cased and path-escaped
//
// Owner, repository, group and project names of GitHub and GitLab go into the
// id in the letter case of the remote. The providers write the case the API
// reports, so a remote spelled in another case gives another id.
//
// Bitbucket, Azure DevOps on a host other than the ones DetectForge lists,
// and an unknown forge have no form of their own. For them the result is the
// generic form with opts.GenericRuntime (see GenericRepositoryPlatformID), or
// ErrNoRepositoryForm when that is empty. The kind is returned with either.
//
// A GitHub remote that does not have exactly an owner and a repository, or
// whose host is not a plain DNS name, is an ErrMalformedRemote. The GitHub
// provider writes the github.com form for such a host. That is not done
// here, where the host comes from a remote rather than from the user's
// configuration, because it would give a repository on that host the id of
// the github.com repository of the same name.
func RepositoryPlatformID(r GitRemote, opts Options) (string, ForgeKind, error) {
	if !r.valid() {
		return "", ForgeUnknown, ErrMalformedRemote
	}
	kind := DetectForge(r, opts.ForgeHosts)
	switch kind {
	case ForgeGitHub:
		id, err := githubID(r)
		return id, kind, err
	case ForgeGitLab:
		n := len(r.Segments) - 1
		return platformIDPrefix + "gitlab/group/" + strings.Join(r.Segments[:n], "/") + "/project/" + r.Segments[n], kind, nil
	case ForgeAzureDevOps:
		if org, project, repo, ok := azureDevOpsNames(r); ok {
			return platformIDPrefix + "azuredevops/organization/" + adoSegment(org) +
				"/project/" + adoSegment(project) + "/repository/" + adoSegment(repo), kind, nil
		}
		if isAzureDevOpsServices(strings.ToLower(r.Host)) {
			return "", kind, fmt.Errorf("%w: not an Azure DevOps repository path", ErrMalformedRemote)
		}
	}
	if opts.GenericRuntime == "" {
		return "", kind, ErrNoRepositoryForm
	}
	id, err := GenericRepositoryPlatformID(r, opts.GenericRuntime)
	return id, kind, err
}

// GenericRepositoryPlatformID is the id form the forge-agnostic detectors
// build from a git remote (plugin.GitCheckout.PlatformID for the repository
// root, and the ssh-url connection option of the terraform, dockerfile,
// cloudformation, bicep and kustomize connections):
//
//	runtime/<runtime>/domain/<host>/org/<first segment>/repo/<last segment>
//
// There is not one generic id for a repository: each detector writes its own
// runtime segment ("terraform", "dockerfile", "helm", ...), because the id
// names that tool's content in the repository, not the repository. The caller
// therefore names the runtime. The host is written as the remote spells it,
// without the port. Segments between the first and the last (GitLab
// subgroups, an Azure DevOps project) are not part of the id, so two
// repositories that differ only there share one.
func GenericRepositoryPlatformID(r GitRemote, runtime string) (string, error) {
	if !r.valid() {
		return "", ErrMalformedRemote
	}
	if runtime == "" || strings.ContainsFunc(runtime, func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-'
	}) {
		return "", fmt.Errorf("invalid platform id runtime %q", runtime)
	}
	return platformIDPrefix + runtime + "/domain/" + r.Host + "/org/" + r.Segments[0] + "/repo/" + r.Segments[len(r.Segments)-1], nil
}

func githubID(r GitRemote) (string, error) {
	if len(r.Segments) != 2 {
		return "", fmt.Errorf("%w: a GitHub repository is owner/name", ErrMalformedRemote)
	}
	host := strings.ToLower(r.Host)
	if strings.HasSuffix(host, ".ghe.com") {
		host = strings.TrimPrefix(host, "api.")
	}
	switch {
	case host == "github.com", host == "ssh.github.com", host == "api.github.com":
		return platformIDPrefix + "github/owner/" + r.Segments[0] + "/repository/" + r.Segments[1], nil
	case !plainHost(host):
		return "", fmt.Errorf("%w: host is not a DNS name", ErrMalformedRemote)
	}
	return platformIDPrefix + "github/host/" + host + "/owner/" + r.Segments[0] + "/repository/" + r.Segments[1], nil
}

// plainHost reports whether host has only a-z, 0-9, '-' and '.', does not
// start or end with '.' or '-', and has no "..".
func plainHost(host string) bool {
	if host == "" || strings.Contains(host, "..") || strings.Trim(host, ".-") != host {
		return false
	}
	return !strings.ContainsFunc(host, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '.'
	})
}

func isAzureDevOpsServices(host string) bool {
	return host == "dev.azure.com" || host == "ssh.dev.azure.com" || strings.HasSuffix(host, ".visualstudio.com")
}

// azureDevOpsNames reads organization, project and repository out of the
// remotes Azure DevOps Services hands out:
//
//	https://dev.azure.com/<org>/<project>/_git/<repo>
//	https://dev.azure.com/<org>/_git/<repo>            (project named like the repository)
//	git@ssh.dev.azure.com:v3/<org>/<project>/<repo>
//	https://<org>.visualstudio.com/[DefaultCollection/]<project>/_git/<repo>
//	https://<org>.visualstudio.com/[DefaultCollection/]_git/<repo>
//	<org>@vs-ssh.visualstudio.com:v3/<org>/<project>/<repo>
func azureDevOpsNames(r GitRemote) (org, project, repo string, ok bool) {
	host := strings.ToLower(r.Host)
	if !isAzureDevOpsServices(host) {
		return "", "", "", false
	}
	s := r.Segments
	if r.SCPLike {
		// The scp-like path is not percent-decoded by the parser, and Azure
		// DevOps writes a space in a project name as %20 there too.
		s = make([]string, len(r.Segments))
		for i, seg := range r.Segments {
			decoded, err := url.PathUnescape(seg)
			if err != nil || !validSegment(decoded) {
				return "", "", "", false
			}
			s[i] = decoded
		}
	}
	switch host {
	case "ssh.dev.azure.com", "vs-ssh.visualstudio.com":
		if len(s) == 4 && s[0] == "v3" {
			return s[1], s[2], s[3], true
		}
		return "", "", "", false
	case "dev.azure.com":
		org, s = s[0], s[1:]
	default:
		org = strings.TrimSuffix(host, ".visualstudio.com")
		if len(s) > 2 && strings.EqualFold(s[0], "DefaultCollection") {
			s = s[1:]
		}
	}
	switch {
	case len(s) == 3 && s[1] == "_git":
		return org, s[0], s[2], true
	case len(s) == 2 && s[0] == "_git":
		return org, s[1], s[1], true
	}
	return "", "", "", false
}

// adoSegment is one name in an Azure DevOps id: lower-cased, because the
// names are case-insensitive, and escaped, because a project name may hold
// spaces.
func adoSegment(name string) string {
	return url.PathEscape(strings.ToLower(name))
}
