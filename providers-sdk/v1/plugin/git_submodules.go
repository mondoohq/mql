// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"strings"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/pkg/errors"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql"
)

// submoduleFetcher fetches the submodules of a clone, which go-git would
// otherwise do on its own from whatever address .gitmodules names.
type submoduleFetcher struct {
	// auth is the Auth of the clone itself; see gitServerAuth.
	auth transport.AuthMethod
	// host is the host of the cloned repository. It is only set to limit the
	// submodules to it.
	host      string
	limitHost bool
}

// fetchSubmodules fetches the submodules of repo, cloned from gitUrl, and the
// submodules of these. It leaves out the ones that skipSubmodule names.
func fetchSubmodules(repo *git.Repository, gitUrl string, auth transport.AuthMethod) error {
	f := &submoduleFetcher{auth: auth, limitHost: FeatureActive(mql.GitSubmodulesOwnHost)}
	if f.limitHost {
		endpoint, err := transport.NewEndpoint(gitUrl)
		if err != nil {
			return err
		}
		f.host = endpoint.Host
	}
	return f.fetch(repo, git.DefaultSubmoduleRecursionDepth)
}

func (f *submoduleFetcher) fetch(repo *git.Repository, depth git.SubmoduleRescursivity) error {
	worktree, err := repo.Worktree()
	if err != nil {
		return err
	}
	submodules, err := worktree.Submodules()
	if err != nil {
		return err
	}
	for _, submodule := range submodules {
		// Up to Repository this only writes to the clone. It sets the remote
		// that Update fetches from, with a relative URL already resolved.
		if err := submodule.Init(); err != nil {
			return err
		}
		subRepo, err := submodule.Repository()
		if err != nil {
			return err
		}
		remote, err := subRepo.Remote(git.DefaultRemoteName)
		if err != nil {
			return err
		}
		reason, host, err := f.skipSubmodule(remote.Config().URLs[0])
		if err != nil {
			return errors.New("failed to parse the url of submodule " + submodule.Config().Path)
		}
		if reason != "" {
			log.Warn().
				Str("submodule", submodule.Config().Path).
				Str("host", host).
				Msg("skipping git submodule, its files are not scanned: " + reason)
			continue
		}

		if err := submodule.Update(&git.SubmoduleUpdateOptions{Auth: f.auth}); err != nil {
			return err
		}
		if depth == git.NoRecurseSubmodules {
			continue
		}
		if err := f.fetch(subRepo, depth-1); err != nil {
			return err
		}
	}
	return nil
}

// skipSubmodule says why the submodule at remoteUrl is not fetched, or returns
// "" if it is, and the host it is on.
func (f *submoduleFetcher) skipSubmodule(remoteUrl string) (reason string, host string, err error) {
	// The same default as git's own protocol.file.allow: a path in .gitmodules
	// is one on the machine that clones, not one of the repository.
	const local = "it is a path on the local machine"
	// go-git writes a path on Windows as file://C:\dir, which does not parse.
	if strings.HasPrefix(strings.ToLower(remoteUrl), "file:") {
		return local, "", nil
	}
	endpoint, err := transport.NewEndpoint(remoteUrl)
	if err != nil {
		return "", "", err
	}
	if endpoint.Protocol == "file" {
		return local, "", nil
	}
	if f.limitHost && !strings.EqualFold(endpoint.Host, f.host) {
		return "it is on another host than the repository", endpoint.Host, nil
	}
	return "", endpoint.Host, nil
}
