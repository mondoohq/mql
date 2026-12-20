// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package updates

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// MetadataRefreshed reports when the repository metadata that List reads was
// last refreshed: the oldest refresh of the enabled repositories, since the
// list is only as current as its stalest repository. It returns nil where the
// package manager does not record it (dnf5, zypper, apt, Windows, macOS).
func MetadataRefreshed(conn shared.Connection) (*time.Time, error) {
	um, err := ResolveSystemUpdateManager(conn)
	if err != nil {
		// a platform os.base.updates does not support has no metadata to age
		return nil, nil
	}
	switch um.(type) {
	case *DnfUpdateManager:
		return dnfMetadataRefreshed(conn)
	case *TdnfUpdateManager:
		return tdnfMetadataRefreshed(conn)
	}
	return nil, nil
}

// dnfRepolistCommands print each enabled repository with the time dnf 4 or
// yum 3 last refreshed its metadata, in UTC, without refreshing it.
var dnfRepolistCommands = map[rpmUpdateTool]string{
	toolDnf4: cLocaleEnv + "TZ=UTC dnf -q -C repolist -v",
	toolYum:  cLocaleEnv + "TZ=UTC yum -q -C repolist -v",
}

func dnfMetadataRefreshed(conn shared.Connection) (*time.Time, error) {
	probe, err := conn.RunCommand(rpmUpdateToolProbe)
	if err != nil {
		return nil, fmt.Errorf("could not find dnf or yum: %w", err)
	}
	out, _ := io.ReadAll(probe.Stdout)
	command, ok := dnfRepolistCommands[rpmUpdateTool(strings.TrimSpace(string(out)))]
	if probe.ExitStatus != 0 || !ok {
		// dnf5 does not print when it refreshed a repository
		return nil, nil
	}
	cmd, err := conn.RunCommand(command)
	if err != nil {
		return nil, fmt.Errorf("could not list repositories: %w", err)
	}
	if cmd.ExitStatus != 0 {
		return nil, fmt.Errorf("could not list repositories: exit status %d: %s", cmd.ExitStatus, readStderr(cmd))
	}
	return ParseDnfRepolistRefreshed(cmd.Stdout)
}

// reRepoExpireLast matches the time in dnf's and yum's
//
//	Repo-expire        : 21600 second(s) (last: Tue Dec 15 18:51:18 2026)
var reRepoExpireLast = regexp.MustCompile(`^Repo-expire\s*:.*\(last:\s*(.+)\)\s*$`)

// ParseDnfRepolistRefreshed reads `dnf repolist -v` (dnf 4) or `yum repolist
// -v` (yum 3), run with TZ=UTC, and returns the oldest time a repository's
// metadata was refreshed. Nil when no repository reports one.
func ParseDnfRepolistRefreshed(input io.Reader) (*time.Time, error) {
	var oldest *time.Time
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		m := reRepoExpireLast.FindStringSubmatch(strings.TrimSpace(scanner.Text()))
		if m == nil {
			continue
		}
		t, err := time.ParseInLocation(time.ANSIC, strings.TrimSpace(m[1]), time.UTC)
		if err != nil {
			return nil, fmt.Errorf("could not parse the repository refresh time %q: %w", m[1], err)
		}
		if oldest == nil || t.Before(*oldest) {
			oldest = &t
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return oldest, nil
}

// tdnfRepolistCmd lists tdnf's repositories as JSON.
const tdnfRepolistCmd = cLocaleEnv + "tdnf -C -j repolist"

type tdnfRepo struct {
	Repo    string `json:"Repo"`
	Enabled bool   `json:"Enabled"`
}

// ParseTdnfEnabledRepos reads `tdnf -j repolist` and returns the ids of the
// enabled repositories.
func ParseTdnfEnabledRepos(data []byte) ([]string, error) {
	var repos []tdnfRepo
	if err := json.Unmarshal(data, &repos); err != nil {
		return nil, fmt.Errorf("could not parse the tdnf repository list: %w", err)
	}
	var res []string
	for _, r := range repos {
		if r.Enabled && r.Repo != "" {
			res = append(res, r.Repo)
		}
	}
	return res, nil
}

// reTdnfCachedir matches the cachedir setting of /etc/tdnf/tdnf.conf.
var reTdnfCachedir = regexp.MustCompile(`(?m)^\s*cachedir\s*=\s*(\S+)\s*$`)

const tdnfDefaultCachedir = "/var/cache/tdnf"

// tdnfMetadataRefreshed reads the modification time of the lastrefresh file
// tdnf touches in a repository's cache directory each time it refreshes the
// metadata. tdnf 3 names that directory <repo>-<hash>, tdnf 2 <repo>.
func tdnfMetadataRefreshed(conn shared.Connection) (*time.Time, error) {
	cmd, err := conn.RunCommand(tdnfRepolistCmd)
	if err != nil {
		return nil, fmt.Errorf("could not list repositories: %w", err)
	}
	if cmd.ExitStatus != 0 {
		return nil, fmt.Errorf("could not list repositories: exit status %d: %s", cmd.ExitStatus, readStderr(cmd))
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil, err
	}
	repos, err := ParseTdnfEnabledRepos(out)
	if err != nil {
		return nil, err
	}

	cachedir := tdnfDefaultCachedir
	if conf, err := afero.ReadFile(conn.FileSystem(), "/etc/tdnf/tdnf.conf"); err == nil {
		if m := reTdnfCachedir.FindSubmatch(conf); m != nil {
			cachedir = string(m[1])
		}
	}

	// With no enabled repository there is no metadata to age: oldest stays
	// nil and the field reads null, not a fresh cache.
	var oldest *time.Time
	for _, repo := range repos {
		t, err := tdnfRepoRefreshed(conn, cachedir, repo)
		if err != nil {
			return nil, err
		}
		if oldest == nil || t.Before(*oldest) {
			oldest = &t
		}
	}
	return oldest, nil
}

// tdnfLastrefreshCmd prints the modification time, in seconds since the
// epoch, of a repository's lastrefresh file in either directory layout.
func tdnfLastrefreshCmd(cachedir, repo string) string {
	// The path is on the target, which is Linux: join with "/", not the
	// separator of the machine running mql.
	base := shared.ShellEscape(path.Join(cachedir, repo))
	return "stat -c %Y " + base + "-*/lastrefresh " + base + "/lastrefresh 2>/dev/null"
}

func tdnfRepoRefreshed(conn shared.Connection, cachedir, repo string) (time.Time, error) {
	cmd, err := conn.RunCommand(tdnfLastrefreshCmd(cachedir, repo))
	if err != nil {
		return time.Time{}, err
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return time.Time{}, err
	}
	// stat fails on the layout that does not exist, so its exit status says
	// nothing; the times it printed do.
	var newest int64
	for _, line := range strings.Fields(string(out)) {
		sec, err := strconv.ParseInt(line, 10, 64)
		if err == nil && sec > newest {
			newest = sec
		}
	}
	if newest == 0 {
		return time.Time{}, errors.New("tdnf has no repository metadata cached for " + repo + " (run `tdnf makecache` as root)")
	}
	return time.Unix(newest, 0).UTC(), nil
}
