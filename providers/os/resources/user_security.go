// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// joinHome joins a home directory with a relative path using forward slashes,
// which the connection filesystem accepts on every platform (including Windows).
func joinHome(home, rel string) string {
	return strings.TrimRight(home, `/\`) + "/" + rel
}

// --- user.knownHosts ---

func (u *mqlUser) knownHosts(home string) (*mqlKnownhosts, error) {
	path := joinHome(home, ".ssh/known_hosts")
	kh, err := CreateResource(u.MqlRuntime, "knownhosts", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, err
	}
	return kh.(*mqlKnownhosts), nil
}

func initKnownhosts(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if _, ok := args["path"]; !ok {
		// standalone default: the system-wide known_hosts
		args["path"] = llx.StringData("/etc/ssh/ssh_known_hosts")
	}
	return args, nil, nil
}

func (x *mqlKnownhosts) id() (string, error)     { return "knownhosts:" + x.Path.Data, nil }
func (x *mqlKnownhosts) file() (*mqlFile, error) { return networkDBFile(x.MqlRuntime, x.Path.Data) }
func (x *mqlKnownhosts) content() (string, error) {
	content, _, err := readNetworkDB(x.MqlRuntime, x.Path.Data)
	return content, err
}

func (x *mqlKnownhosts) list() ([]any, error) {
	res := []any{}
	content, exists, err := readNetworkDB(x.MqlRuntime, x.Path.Data)
	if err != nil || !exists {
		return res, err
	}
	for i, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		idx := 0
		// optional marker: @cert-authority / @revoked
		if strings.HasPrefix(fields[0], "@") {
			idx = 1
		}
		if len(fields) < idx+3 {
			continue
		}
		host := fields[idx]
		entry, err := CreateResource(x.MqlRuntime, "knownhosts.entry", map[string]*llx.RawData{
			// the id carries the source file: every user has its own
			// ~/.ssh/known_hosts, so line+host alone collides across users
			"__id":     llx.StringData("knownhosts.entry/" + x.Path.Data + ":" + strconv.Itoa(i+1) + "/" + host),
			"line":     llx.IntData(int64(i + 1)),
			"host":     llx.StringData(host),
			"isHashed": llx.BoolData(strings.HasPrefix(host, "|1|")),
			"type":     llx.StringData(fields[idx+1]),
			"key":      llx.StringData(fields[idx+2]),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, entry)
	}
	return res, nil
}
