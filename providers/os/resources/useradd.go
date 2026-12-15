// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

const (
	linuxUseraddDefaultsPath   = "/etc/default/useradd"
	solarisUseraddDefaultsPath = "/usr/sadm/defadduser"
)

type mqlUseraddDefaultsInternal struct {
	loadOnce sync.Once
	loadErr  error
	solaris  bool
	path     string
	// values is what the file or command sets.
	values map[string]string
}

func (u *mqlUseradd) id() (string, error) {
	return "useradd", nil
}

func (u *mqlUseraddDefaults) id() (string, error) {
	return "useradd.defaults", nil
}

// load reads the defaults once: `useradd -D` on Oracle Solaris, which prints
// every default including those the file leaves out, and
// /etc/default/useradd on Linux, read through the connection's file system
// so that images can be scanned.
func (u *mqlUseraddDefaults) load() error {
	u.loadOnce.Do(func() {
		conn := u.MqlRuntime.Connection.(shared.Connection)
		pf := conn.Asset().GetPlatform()
		switch {
		case pf != nil && pf.Name == "solaris":
			u.solaris = true
			u.path = solarisUseraddDefaultsPath
			out, err := runSolarisCommand(u.MqlRuntime, "useradd -D")
			if err != nil {
				u.loadErr = err
				return
			}
			u.values = parseSolarisUseraddDefaults(out)
		case pf != nil && pf.IsFamily("linux"):
			u.path = linuxUseraddDefaultsPath
			f, err := CreateResource(u.MqlRuntime, "file", map[string]*llx.RawData{
				"path": llx.StringData(linuxUseraddDefaultsPath),
			})
			if err != nil {
				u.loadErr = err
				return
			}
			file := f.(*mqlFile)
			exists := file.GetExists()
			if exists.Error != nil {
				u.loadErr = exists.Error
				return
			}
			if !exists.Data {
				installed, err := useraddInstalled(u.MqlRuntime)
				if err != nil {
					u.loadErr = err
					return
				}
				if !installed {
					u.loadErr = llx.NotApplicable(errors.New("useradd is not installed"))
					return
				}
				u.values = map[string]string{}
				return
			}
			content := file.GetContent()
			if content.Error != nil {
				u.loadErr = content.Error
				return
			}
			u.values = parseLinuxUseraddDefaults(content.Data)
		default:
			u.loadErr = llx.NotApplicable(errors.New("useradd.defaults is only available on Linux and Oracle Solaris"))
		}
	})
	return u.loadErr
}

// useraddInstalled reports whether the shadow-utils useradd binary exists.
// Without /etc/default/useradd the built-in defaults apply only where
// useradd is installed: busybox-based images such as Alpine have adduser
// instead.
func useraddInstalled(runtime *plugin.Runtime) (bool, error) {
	for _, path := range []string{"/usr/sbin/useradd", "/sbin/useradd"} {
		f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
			"path": llx.StringData(path),
		})
		if err != nil {
			return false, err
		}
		exists := f.(*mqlFile).GetExists()
		if exists.Error != nil {
			return false, exists.Error
		}
		if exists.Data {
			return true, nil
		}
	}
	return false, nil
}

// value returns the effective value of a setting: on Linux the file's value
// or else the built-in default, on Solaris what useradd -D prints.
func (u *mqlUseraddDefaults) value(linuxKey, solarisKey string) (string, bool, error) {
	if err := u.load(); err != nil {
		return "", false, err
	}
	if u.solaris {
		v, ok := u.values[solarisKey]
		return v, ok, nil
	}
	if v, ok := u.values[linuxKey]; ok {
		return v, true, nil
	}
	v, ok := linuxUseraddBuiltinDefaults[linuxKey]
	return v, ok, nil
}

func (u *mqlUseraddDefaults) str(tv *plugin.TValue[string], linuxKey, solarisKey string) (string, error) {
	v, ok, err := u.value(linuxKey, solarisKey)
	if err != nil {
		return "", err
	}
	if !ok || v == "" {
		tv.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return v, nil
}

func (u *mqlUseraddDefaults) file() (*mqlFile, error) {
	if err := u.load(); err != nil {
		return nil, err
	}
	f, err := CreateResource(u.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(u.path),
	})
	if err != nil {
		return nil, err
	}
	file := f.(*mqlFile)
	exists := file.GetExists()
	if exists.Error != nil {
		return nil, exists.Error
	}
	if !exists.Data {
		u.File.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return file, nil
}

func (u *mqlUseraddDefaults) settings() (map[string]any, error) {
	if err := u.load(); err != nil {
		return nil, err
	}
	res := make(map[string]any, len(u.values))
	for k, v := range u.values {
		res[k] = v
	}
	return res, nil
}

func (u *mqlUseraddDefaults) inactive() (int64, error) {
	v, ok, err := u.value("INACTIVE", "inactive")
	if err != nil {
		return 0, err
	}
	if !ok || v == "" {
		u.Inactive.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, llx.MalformedData(fmt.Errorf("useradd inactive value %q is not a number", v))
	}
	return n, nil
}

func (u *mqlUseraddDefaults) expire() (string, error) {
	return u.str(&u.Expire, "EXPIRE", "expire")
}

func (u *mqlUseraddDefaults) shell() (string, error) {
	return u.str(&u.Shell, "SHELL", "shell")
}

func (u *mqlUseraddDefaults) skel() (string, error) {
	return u.str(&u.Skel, "SKEL", "skel")
}

func (u *mqlUseraddDefaults) baseDirectory() (string, error) {
	return u.str(&u.BaseDirectory, "HOME", "basedir")
}

func (u *mqlUseraddDefaults) group() (*mqlGroup, error) {
	v, ok, err := u.value("GROUP", "group")
	if err != nil {
		return nil, err
	}
	id := v
	if u.solaris {
		name, gid := solarisUseraddGroup(v)
		id = gid
		if id == "" {
			id = name
		}
	}
	if !ok || id == "" {
		u.Group.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	raw, err := CreateResource(u.MqlRuntime, "groups", nil)
	if err != nil {
		return nil, err
	}
	groups := raw.(*mqlGroups)
	if err := groups.refreshCache(nil); err != nil {
		return nil, err
	}
	g, found := groups.findByIdArg(id, false)
	if !found {
		u.Group.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return g, nil
}

// parseLinuxUseraddDefaults reads /etc/default/useradd as shadow-utils'
// useradd does: KEY=value lines, lines starting with # ignored, the last
// line for a key winning.
func parseLinuxUseraddDefaults(content string) map[string]string {
	res := map[string]string{}
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" {
			continue
		}
		res[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return res
}

// parseSolarisUseraddDefaults reads `useradd -D` output on Oracle Solaris:
// key=value items separated by white space over several lines. A key that
// appears twice keeps its first value: useradd -D prints project=<name>,<id>
// for the default project first and the empty project user attribute later.
// An item without "=" continues the value before it.
func parseSolarisUseraddDefaults(out string) map[string]string {
	res := map[string]string{}
	seen := map[string]bool{}
	last := ""
	for _, item := range strings.Fields(out) {
		k, v, ok := strings.Cut(item, "=")
		if !ok || k == "" {
			if last != "" {
				res[last] += " " + item
			}
			continue
		}
		if seen[k] {
			last = ""
			continue
		}
		seen[k] = true
		res[k] = v
		last = k
	}
	return res
}

// linuxUseraddBuiltinDefaults are the values useradd applies when
// /etc/default/useradd does not set a key, where every shadow-utils build
// measured agrees: Debian 12 and Ubuntu 24.04 (4.13), RHEL 9 (4.9), Fedora 41
// (4.15.1) and Alpine 3.20. GROUP, SHELL and CREATE_MAIL_SPOOL differ between
// these builds and have no default here.
var linuxUseraddBuiltinDefaults = map[string]string{
	"HOME":     "/home",
	"INACTIVE": "-1",
	"EXPIRE":   "",
	"SKEL":     "/etc/skel",
}

// solarisUseraddGroup splits the group item of Solaris `useradd -D`,
// <name>,<gid>, into its name and gid.
func solarisUseraddGroup(v string) (string, string) {
	name, gid, _ := strings.Cut(v, ",")
	return name, gid
}
