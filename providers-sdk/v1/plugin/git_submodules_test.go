// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
)

// All cases are synthetic: repositories built in memory and served locally.

// submoduleServer serves one repository per name, at /org/<name>. It listens
// on 127.0.0.1, which the tests also call localhost to have a second host.
type submoduleServer struct {
	*httptest.Server
	repos map[string]*fakeGitServer
	heads map[string]plumbing.Hash
}

func newSubmoduleServer(t *testing.T) *submoduleServer {
	t.Helper()
	s := &submoduleServer{repos: map[string]*fakeGitServer{}, heads: map[string]plumbing.Hash{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/org/"), "/")
		if repo := s.repos[name]; repo != nil {
			repo.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

// add adds a repository with the file <name>.tf and one submodule per entry of
// submodules, a directory name and its URL.
func (s *submoduleServer) add(t *testing.T, name string, submodules map[string]string) {
	t.Helper()
	files := map[string]string{name + ".tf": fixtureMainTF}
	links := map[string]plumbing.Hash{}
	var modules strings.Builder
	for dir, u := range submodules {
		modules.WriteString("[submodule \"" + dir + "\"]\n\tpath = " + dir + "\n\turl = " + u + "\n")
		links[dir] = s.heads[u[strings.LastIndex(u, "/")+1:]]
	}
	if len(submodules) != 0 {
		files[".gitmodules"] = modules.String()
	}
	storage, head := newStorage(t, files, links)
	s.repos[name] = &fakeGitServer{storage: storage}
	s.heads[name] = head
}

func (s *submoduleServer) url(host, name string) string {
	u, _ := url.Parse(s.URL)
	return "http://" + host + ":" + u.Port() + "/org/" + name
}

// clone clones the repository app and returns the .tf files in the clone.
func (s *submoduleServer) clone(t *testing.T) []string {
	t.Helper()
	dir, closer, err := gitClone(s.url("localhost", "app"))
	require.NoError(t, err)
	defer closer()

	files := []string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
		if err == nil && filepath.Ext(path) == ".tf" {
			rel, _ := filepath.Rel(dir, path)
			files = append(files, filepath.ToSlash(rel))
		}
		return err
	}))
	return files
}

func ownHostOnly(t *testing.T, on bool) {
	t.Helper()
	t.Cleanup(func() { features.Store(nil) })
	set := mql.Features{byte(mql.ResourceContext)}
	if on {
		set = append(set, byte(mql.GitSubmodulesOwnHost))
	}
	ReadFeatures(set)
}

func TestGitCloneSubmodules(t *testing.T) {
	s := newSubmoduleServer(t)
	s.add(t, "lib", nil)
	s.add(t, "nested", map[string]string{"near": s.url("localhost", "lib"), "far": s.url("127.0.0.1", "lib")})
	s.add(t, "app", map[string]string{
		"relative": "../lib",
		"same":     s.url("LOCALHOST", "lib"),
		"other":    s.url("127.0.0.1", "lib"),
		"nested":   s.url("localhost", "nested"),
	})

	t.Run("by default from every host", func(t *testing.T) {
		ownHostOnly(t, false)
		assert.ElementsMatch(t, []string{
			"app.tf", "relative/lib.tf", "same/lib.tf", "other/lib.tf",
			"nested/nested.tf", "nested/near/lib.tf", "nested/far/lib.tf",
		}, s.clone(t))
	})
	t.Run("GitSubmodulesOwnHost", func(t *testing.T) {
		ownHostOnly(t, true)
		assert.ElementsMatch(t, []string{
			"app.tf", "relative/lib.tf", "same/lib.tf",
			"nested/nested.tf", "nested/near/lib.tf",
		}, s.clone(t))
	})
}

// A submodule URL that is a path is never fetched, with the feature or without.
func TestGitCloneSkipsLocalSubmodules(t *testing.T) {
	local := filepath.Join(t.TempDir(), "local")
	repo, err := git.PlainInit(local, false)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(local, "local.tf"), []byte(fixtureMainTF), 0o600))
	worktree, err := repo.Worktree()
	require.NoError(t, err)
	_, err = worktree.Add("local.tf")
	require.NoError(t, err)
	head, err := worktree.Commit("fixture", &git.CommitOptions{Author: &object.Signature{Name: "Fixture Author"}})
	require.NoError(t, err)

	slashed := filepath.ToSlash(local)
	fileURL := (&url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(slashed, "/")}).String()

	s := newSubmoduleServer(t)
	s.heads["local"] = head
	s.add(t, "lib", nil)
	s.add(t, "nested", map[string]string{"deep": slashed})
	s.add(t, "app", map[string]string{
		"path":   slashed,
		"file":   fileURL,
		"nested": "../nested",
		"lib":    "../lib",
	})

	for name, on := range map[string]bool{"feature off": false, "feature on": true} {
		t.Run(name, func(t *testing.T) {
			ownHostOnly(t, on)
			// The other submodules are still there.
			assert.ElementsMatch(t, []string{"app.tf", "nested/nested.tf", "lib/lib.tf"}, s.clone(t))
		})
	}
}

// A submodule that should be there but cannot be fetched fails the clone.
func TestGitCloneMissingSubmoduleIsAnError(t *testing.T) {
	s := newSubmoduleServer(t)
	s.heads["gone"] = plumbing.NewHash("1111111111111111111111111111111111111111")
	s.add(t, "app", map[string]string{"gone": "../gone"})

	dir, closer, err := gitClone(s.url("localhost", "app"))
	require.Error(t, err)
	assert.Empty(t, dir)
	assert.Nil(t, closer)
}

func TestSkipSubmodule(t *testing.T) {
	const local = "it is a path on the local machine"
	const other = "it is on another host than the repository"
	for remote, want := range map[string]struct{ always, ownHost string }{
		// Synthetic: what go-git makes of a path on Windows, from its code.
		`file://C:\Users\RUNNER~1\local`: {local, local},
		// Synthetic: other ways to write a path or an address.
		"file:///srv/local":             {local, local},
		"/srv/local":                    {local, local},
		"https://git.example/org/lib":   {"", ""},
		"git@GIT.example:org/lib":       {"", ""},
		"https://other.example/org/lib": {"", other},
		"ssh://git@other.example/a.git": {"", other},
	} {
		for limit, want := range map[bool]string{false: want.always, true: want.ownHost} {
			f := &submoduleFetcher{host: "git.example", limitHost: limit}
			reason, _, err := f.skipSubmodule(remote)
			require.NoError(t, err, remote)
			assert.Equal(t, want, reason, "%s, own host only: %v", remote, limit)
		}
	}

	_, _, err := (&submoduleFetcher{}).skipSubmodule("https://git.example:port/org/lib")
	assert.Error(t, err)
}
