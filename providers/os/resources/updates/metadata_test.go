// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package updates

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

// Measured: Rocky Linux 9.9, dnf 4, `TZ=UTC dnf -q -C repolist -v` (excerpt), 2026-12-15.
const rocky9RepolistV = `Repo-id            : appstream
Repo-name          : Rocky Linux 9 - AppStream
Repo-revision      : 1797379597
Repo-updated       : Tue Dec 15 00:06:37 2026
Repo-pkgs          : 6,281
Repo-expire        : 21600 second(s) (last: Tue Dec 15 18:51:18 2026)
Repo-filename      : /etc/yum.repos.d/rocky.repo

Repo-id            : baseos
Repo-updated       : Tue Dec 15 00:07:49 2026
Repo-expire        : 21600 second(s) (last: Tue Dec 15 18:51:18 2026)

Repo-id            : extras
Repo-updated       : Fri Dec 11 20:08:53 2026
Repo-expire        : 21600 second(s) (last: Tue Dec 15 18:51:18 2026)
`

// Measured: Amazon Linux 2, yum 3, `TZ=UTC yum -q -C repolist -v` (excerpt), 2026-12-15.
// The two repositories were refreshed at different times.
const al2RepolistV = `Repo-id      : amzn2-core/2/x86_64
Repo-updated : Thu Dec 10 23:28:09 2026
Repo-expire  : 300 second(s) (last: Tue Dec 15 18:41:26 2026)
Repo-id      : amzn2extra-docker/2/x86_64
Repo-updated : Mon Dec  7 22:28:35 2026
Repo-expire  : 21600 second(s) (last: Tue Dec 15 18:29:41 2026)
`

func TestParseDnfRepolistRefreshed(t *testing.T) {
	got, err := ParseDnfRepolistRefreshed(strings.NewReader(rocky9RepolistV))
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2026, 12, 15, 18, 51, 18, 0, time.UTC), *got)

	// the oldest refresh wins, and Repo-updated (the server's build time) is not it
	got, err = ParseDnfRepolistRefreshed(strings.NewReader(al2RepolistV))
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2026, 12, 15, 18, 29, 41, 0, time.UTC), *got)

	// Synthetic: no repository reports a refresh.
	got, err = ParseDnfRepolistRefreshed(strings.NewReader("Repo-id : x\n"))
	require.NoError(t, err)
	assert.Nil(t, got)

	// Synthetic: a localized or unexpected date is an error, not a silent skip.
	_, err = ParseDnfRepolistRefreshed(strings.NewReader("Repo-expire : 1 second(s) (last: 15.12.2026)\n"))
	assert.Error(t, err)
}

func TestParseTdnfEnabledRepos(t *testing.T) {
	// Measured: Photon OS 5.0, `tdnf -C -j repolist`, 2026-12-15.
	repos, err := ParseTdnfEnabledRepos([]byte(`[{"Repo":"photon-updates","RepoName":"VMware Photon Linux 5.0 (aarch64) Updates","Enabled":true}]`))
	require.NoError(t, err)
	assert.Equal(t, []string{"photon-updates"}, repos)

	// Synthetic: disabled repositories are left out.
	repos, err = ParseTdnfEnabledRepos([]byte(`[{"Repo":"photon","Enabled":false},{"Repo":"photon-updates","Enabled":true}]`))
	require.NoError(t, err)
	assert.Equal(t, []string{"photon-updates"}, repos)
}

func TestTdnfMetadataRefreshed(t *testing.T) {
	photon := &inventory.Asset{Platform: &inventory.Platform{Name: "photon", Version: "5.0", Family: []string{"linux", "unix"}}}
	refreshed := time.Unix(1797360860, 0).UTC() // 2026-12-15 18:54:20 UTC
	newConn := func(stat *mock.Command) *mock.Connection {
		conn, err := mock.New(0, photon, mock.WithData(&mock.TomlData{
			Commands: map[string]*mock.Command{
				tdnfRepolistCmd: {Stdout: `[{"Repo":"photon-updates","RepoName":"VMware Photon Linux 5.0 (aarch64) Updates","Enabled":true}]`},
				tdnfLastrefreshCmd(tdnfDefaultCachedir, "photon-updates"): stat,
			},
		}))
		require.NoError(t, err)
		return conn
	}

	// Measured: Photon OS 5.0, tdnf 3.6.5 keeps the repository cache in
	// /var/cache/tdnf/photon-updates-1c9d35bc and touches lastrefresh in it;
	// stat prints its time and fails on the tdnf 2 layout.
	conn := newConn(&mock.Command{Stdout: "1797360860\n", ExitStatus: 1})
	got, err := MetadataRefreshed(conn)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.True(t, refreshed.Equal(*got), got.String())

	// Synthetic: an enabled repository with no cache is an error, not a fresh cache.
	_, err = MetadataRefreshed(newConn(&mock.Command{ExitStatus: 1}))
	assert.Error(t, err)

	// Synthetic: with every repository disabled there is no metadata to age,
	// so the result is nil and no lastrefresh file is read.
	noRepos, err := mock.New(0, photon, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			tdnfRepolistCmd: {Stdout: `[{"Repo":"photon","Enabled":false},{"Repo":"photon-updates","Enabled":false}]`},
		},
	}))
	require.NoError(t, err)
	got, err = MetadataRefreshed(noRepos)
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestTdnfLastrefreshCmd(t *testing.T) {
	assert.Equal(t, "stat -c %Y /var/cache/tdnf/photon-updates-*/lastrefresh /var/cache/tdnf/photon-updates/lastrefresh 2>/dev/null",
		tdnfLastrefreshCmd(tdnfDefaultCachedir, "photon-updates"))
	// Synthetic: a repository id with shell metacharacters stays quoted, the glob does not.
	assert.Contains(t, tdnfLastrefreshCmd(tdnfDefaultCachedir, "a b"), `'/var/cache/tdnf/a b'-*/lastrefresh`)
}
