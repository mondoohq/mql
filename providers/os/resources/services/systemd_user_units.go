// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/fsutil"
)

// SystemdUserUnit is a service or timer a user's systemd instance
// (`systemctl --user`) loads, read from its unit file.
type SystemdUserUnit struct {
	// Name is the unit name with its type, such as agent.service
	Name string
	// Path is the unit file: the link itself for a linked or masked unit,
	// and the file of the template for an instance
	Path string
	// Enabled is whether a link in the scope's configuration starts the unit
	Enabled bool
	Masked  bool
	// dirs are the directories that can hold drop-ins of the unit, in the
	// order they take precedence
	dirs []string
}

// systemdGlobalUserUnitPaths is where systemd looks for units every user's
// instance loads (systemd.unit(5), "Load path when running in user mode").
// Runtime directories are left out, as in systemdUnitSearchPath. The first
// one is the administrator's configuration, where `systemctl --global enable`
// puts its links.
var systemdGlobalUserUnitPaths = []string{
	"/etc/systemd/user",
	"/usr/local/share/systemd/user",
	"/usr/share/systemd/user",
	"/usr/local/lib/systemd/user",
	"/usr/lib/systemd/user",
	"/lib/systemd/user",
}

// systemdHomeUnitPaths are the unit directories of one user, relative to the
// home, at the default XDG locations. The first two are configuration.
var systemdHomeUnitPaths = []string{
	".config/systemd/user.control",
	".config/systemd/user",
	".local/share/systemd/user",
}

// ReadGlobalSystemdUserUnits returns the units installed for every user, and
// the directories that could not be listed.
func ReadGlobalSystemdUserUnits(fsys afero.Fs) ([]*SystemdUserUnit, []string) {
	return readSystemdUserScope(fsys, systemdGlobalUserUnitPaths, systemdGlobalUserUnitPaths[:1], "", nil)
}

// ReadHomeSystemdUserUnits returns the units of the user with the given home:
// those with a unit file in the home, and those of global the user enabled.
func ReadHomeSystemdUserUnits(fsys afero.Fs, home string, global []*SystemdUserUnit) ([]*SystemdUserUnit, []string) {
	dirs := make([]string, 0, len(systemdHomeUnitPaths))
	for _, p := range systemdHomeUnitPaths {
		dirs = append(dirs, path.Join(home, p))
	}
	return readSystemdUserScope(fsys, dirs, dirs[:2], home, global)
}

func isSystemdUserUnitName(name string) bool {
	for _, suffix := range []string{".service", ".timer"} {
		if strings.HasSuffix(name, suffix) && len(name) > len(suffix) {
			return true
		}
	}
	return false
}

// readSystemdUserScope reads the units of one scope. Enablement links count
// only in configDirs, as in systemdConfigUnitPaths. home is empty for the
// units installed for every user.
func readSystemdUserScope(fsys afero.Fs, dirs, configDirs []string, home string, global []*SystemdUserUnit) (units []*SystemdUserUnit, unreadable []string) {
	denied := fsutil.DeniedDirs{Fs: fsys}
	list := func(dir string) []os.FileInfo {
		entries, err := afero.ReadDir(fsys, dir)
		absent := errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
		switch {
		case err != nil && !absent:
			unreadable = append(unreadable, dir)
		case len(entries) == 0 && home != "" && denied.Hides(home, path.Join(dir, "unit")):
			unreadable = append(unreadable, dir)
		}
		return entries
	}

	dropInDirs := dirs
	globalByName := map[string]*SystemdUserUnit{}
	if global != nil {
		dropInDirs = slices.Concat(dirs, systemdGlobalUserUnitPaths)
		for _, u := range global {
			globalByName[u.Name] = u
		}
	}

	byName := map[string]*SystemdUserUnit{}
	// links to a unit of another name, and the names in listing order
	type alias struct {
		unit   *SystemdUserUnit
		target string
	}
	aliases := map[string]alias{}
	var aliasNames []string
	// units a .wants, .requires or .upholds directory links
	wanted := map[string]bool{}
	for _, dir := range dirs {
		for _, e := range list(dir) {
			name, p := e.Name(), path.Join(dir, e.Name())
			if e.IsDir() {
				if !slices.Contains(configDirs, dir) || !isSystemdDependencyDir(name) {
					continue
				}
				for _, w := range list(p) {
					if isSystemdUserUnitName(w.Name()) {
						wanted[w.Name()] = true
					}
				}
				continue
			}
			if !isSystemdUserUnitName(name) || byName[name] != nil || aliases[name].unit != nil {
				continue
			}
			u := &SystemdUserUnit{Name: name, Path: p, dirs: dropInDirs}
			target, isLink := readUnitLink(fsys, p, e.Mode()&fs.ModeSymlink != 0)
			switch {
			case isLink && target == "/dev/null":
				u.Masked = true
			case isLink && path.Base(target) != name && isSystemdUserUnitName(path.Base(target)):
				aliases[name] = alias{u, path.Base(target)}
				aliasNames = append(aliasNames, name)
				continue
			case !isLink && e.Size() == 0 && e.Mode().IsRegular():
				// an empty unit file masks the unit as well
				u.Masked = true
			}
			byName[name] = u
			units = append(units, u)
		}
	}
	// `systemctl enable` also links the names a unit's Alias= declares
	for _, name := range aliasNames {
		a := aliases[name]
		if byName[a.target] != nil || globalByName[a.target] != nil {
			wanted[a.target] = true
			delete(wanted, name)
			continue
		}
		// a file outside the search path linked under a name of its own
		if _, err := fsys.Stat(a.unit.Path); err == nil {
			byName[name] = a.unit
			units = append(units, a.unit)
		}
	}

	names := make([]string, 0, len(wanted))
	for name := range wanted {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		u := byName[name]
		if u == nil {
			// a unit enabled here whose file is elsewhere: installed for
			// every user, or the instance of a template
			source := globalByName[name]
			if source == nil && isSystemdInstanceUnit(name) {
				template := systemdTemplateOf(name)
				if source = byName[template]; source == nil {
					source = globalByName[template]
				}
			}
			if source == nil {
				// the link points at a unit that is not installed
				continue
			}
			u = &SystemdUserUnit{Name: name, Path: source.Path, Masked: source.Masked, dirs: dropInDirs}
			byName[name] = u
			units = append(units, u)
		}
		u.Enabled = !u.Masked
	}
	return units, unreadable
}

func isSystemdDependencyDir(name string) bool {
	return strings.HasSuffix(name, ".wants") || strings.HasSuffix(name, ".requires") || strings.HasSuffix(name, ".upholds")
}

// SystemdUserUnitSettings is what the unit's files say about it.
type SystemdUserUnitSettings struct {
	Description string
	// OnCalendar holds a timer's calendar expressions, joined with a newline
	OnCalendar string
	// Activates is the unit a timer starts
	Activates string
}

// Files returns the unit file and its drop-ins, in the order systemd applies
// them. Of several drop-ins with one name, the first directory wins.
func (u *SystemdUserUnit) Files(fsys afero.Fs) ([]string, error) {
	if u.Masked {
		return nil, nil
	}
	names := []string{u.Name + ".d"}
	if isSystemdInstanceUnit(u.Name) {
		names = append(names, systemdTemplateOf(u.Name)+".d")
	}
	dropIns := map[string]string{}
	for _, name := range names {
		for _, dir := range u.dirs {
			entries, err := afero.ReadDir(fsys, path.Join(dir, name))
			if err != nil {
				if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
					continue
				}
				return nil, fmt.Errorf("cannot list the drop-ins of %s: %w", u.Name, err)
			}
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") || dropIns[e.Name()] != "" {
					continue
				}
				dropIns[e.Name()] = path.Join(dir, name, e.Name())
			}
		}
	}
	confs := make([]string, 0, len(dropIns))
	for name := range dropIns {
		confs = append(confs, name)
	}
	slices.Sort(confs)
	files := []string{u.Path}
	for _, name := range confs {
		files = append(files, dropIns[name])
	}
	return files, nil
}

// Settings reads the unit's files.
func (u *SystemdUserUnit) Settings(fsys afero.Fs) (*SystemdUserUnitSettings, error) {
	res := &SystemdUserUnitSettings{}
	files, err := u.Files(fsys)
	if err != nil {
		return nil, err
	}
	var calendar []string
	for _, file := range files {
		opts, err := readSystemdUnitOptions(fsys, file)
		if err != nil {
			return nil, err
		}
		for _, o := range opts {
			switch o.Section + "." + o.Name {
			case "Unit.Description":
				res.Description = unitDescription(u.Name, o.Value)
			case "Timer.OnCalendar":
				if o.Value == "" {
					calendar = nil
					continue
				}
				calendar = append(calendar, o.Value)
			case "Timer.Unit":
				res.Activates = o.Value
			}
		}
	}
	res.OnCalendar = strings.Join(calendar, "\n")
	if name, ok := strings.CutSuffix(u.Name, ".timer"); ok {
		if !u.Masked && res.Activates == "" {
			res.Activates = name + ".service"
		}
	}
	return res, nil
}
