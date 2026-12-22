// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"path"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/services"
)

type mqlSystemdUserUnitsInternal struct {
	loadOnce   sync.Once
	units      []systemdOwnedUnit
	unreadable []string
	loadErr    error
}

// systemdOwnedUnit is a user unit and the home it belongs to, which is empty
// for a unit installed for every user.
type systemdOwnedUnit struct {
	*services.SystemdUserUnit
	owner targetUser
}

func (x *mqlSystemdUserUnits) id() (string, error) {
	return "systemd.userUnits", nil
}

func (x *mqlSystemdUserUnits) load() error {
	x.loadOnce.Do(func() {
		conn, ok := x.MqlRuntime.Connection.(shared.Connection)
		if !ok || conn.FileSystem() == nil {
			x.loadErr = llx.NotApplicable(errors.New("systemd.userUnits needs a filesystem"))
			return
		}
		homes, err := targetUserHomes(x.MqlRuntime)
		if err != nil {
			x.loadErr = err
			return
		}
		fsys := conn.FileSystem()
		global, unreadable := services.ReadGlobalSystemdUserUnits(fsys)
		x.unreadable = unreadable
		for _, u := range global {
			x.units = append(x.units, systemdOwnedUnit{SystemdUserUnit: u})
		}
		for _, h := range homes {
			units, unreadable := services.ReadHomeSystemdUserUnits(fsys, h.home, global)
			x.unreadable = append(x.unreadable, unreadable...)
			for _, u := range units {
				x.units = append(x.units, systemdOwnedUnit{SystemdUserUnit: u, owner: h})
			}
		}
	})
	return x.loadErr
}

func (x *mqlSystemdUserUnits) list() ([]any, error) {
	if err := x.load(); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(x.units))
	for _, u := range x.units {
		scope := "user"
		if u.owner.home == "" {
			scope = "global"
		}
		r, err := CreateResource(x.MqlRuntime, "systemd.userUnit", map[string]*llx.RawData{
			"__id":    llx.StringData("systemd.userUnit/" + u.owner.home + "/" + u.Name),
			"name":    llx.StringData(u.Name),
			"type":    llx.StringData(strings.TrimPrefix(path.Ext(u.Name), ".")),
			"scope":   llx.StringData(scope),
			"path":    llx.StringData(u.Path),
			"enabled": llx.BoolData(u.Enabled),
			"masked":  llx.BoolData(u.Masked),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlSystemdUserUnit).unit = u
		res = append(res, r)
	}
	return res, nil
}

func (x *mqlSystemdUserUnits) unreadableDirectories() ([]any, error) {
	if err := x.load(); err != nil {
		return nil, err
	}
	return llx.TArr2Raw(x.unreadable), nil
}

type mqlSystemdUserUnitInternal struct {
	unit systemdOwnedUnit

	settingsOnce sync.Once
	settings     *services.SystemdUserUnitSettings
	settingsErr  error
}

func (u *mqlSystemdUserUnit) loadSettings() (*services.SystemdUserUnitSettings, error) {
	u.settingsOnce.Do(func() {
		if u.unit.SystemdUserUnit == nil {
			u.settingsErr = errors.New("systemd.userUnit was not created from systemd.userUnits")
			return
		}
		fsys := u.MqlRuntime.Connection.(shared.Connection).FileSystem()
		u.settings, u.settingsErr = u.unit.Settings(fsys)
		if errors.Is(u.settingsErr, services.ErrSystemdUnitMalformed) {
			u.settingsErr = llx.MalformedData(u.settingsErr)
		} else {
			u.settingsErr = classifyFsError(u.settingsErr)
		}
	})
	return u.settings, u.settingsErr
}

func (u *mqlSystemdUserUnit) description() (string, error) {
	s, err := u.loadSettings()
	if err != nil {
		return "", err
	}
	return stringOrNull(&u.Description, s.Description), nil
}

func (u *mqlSystemdUserUnit) onCalendar() (string, error) {
	s, err := u.loadSettings()
	if err != nil {
		return "", err
	}
	return stringOrNull(&u.OnCalendar, s.OnCalendar), nil
}

func (u *mqlSystemdUserUnit) activates() (string, error) {
	s, err := u.loadSettings()
	if err != nil {
		return "", err
	}
	return stringOrNull(&u.Activates, s.Activates), nil
}

func (u *mqlSystemdUserUnit) user() (*mqlUser, error) {
	return targetUserAccount(u.MqlRuntime, u.unit.owner, &u.User)
}

// activatedUnit finds the unit a timer starts among the listed ones: one of
// the timer's own user first, then one installed for every user.
func (u *mqlSystemdUserUnit) activatedUnit() (*mqlSystemdUserUnit, error) {
	name := u.GetActivates()
	if name.Error != nil {
		return nil, name.Error
	}
	var found *mqlSystemdUserUnit
	if name.Data != "" {
		raw, err := CreateResource(u.MqlRuntime, "systemd.userUnits", nil)
		if err != nil {
			return nil, err
		}
		list := raw.(*mqlSystemdUserUnits).GetList()
		if list.Error != nil {
			return nil, list.Error
		}
		for _, entry := range list.Data {
			other := entry.(*mqlSystemdUserUnit)
			if other.Name.Data != name.Data {
				continue
			}
			if other.unit.owner.home == u.unit.owner.home {
				found = other
				break
			}
			if other.unit.owner.home == "" {
				found = other
			}
		}
	}
	if found == nil {
		u.ActivatedUnit.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return found, nil
}

// execFiles returns the files a service's Exec settings execute, with "%h"
// replaced by the home of the user the unit belongs to.
func (u *mqlSystemdUserUnit) execFiles() ([]any, error) {
	if u.unit.SystemdUserUnit == nil {
		return nil, errors.New("systemd.userUnit was not created from systemd.userUnits")
	}
	fsys := u.MqlRuntime.Connection.(shared.Connection).FileSystem()
	files, err := u.unit.Files(fsys)
	if err != nil {
		return nil, classifyFsError(err)
	}
	paths, err := systemdExecFilesFrom(fsys, files, u.unit.owner.home)
	if err != nil {
		return nil, err
	}
	return fileResources(u.MqlRuntime, paths)
}

// expandSystemdHome replaces the "%h" specifier of a word with home. A word
// with any other variable or specifier stays one that is not known.
func expandSystemdHome(w services.SystemdExecWord, home string) services.SystemdExecWord {
	if w.Literal || home == "" {
		return w
	}
	text := strings.ReplaceAll(w.Text, "%h", home)
	if strings.ContainsAny(text, "%$") {
		return w
	}
	return services.SystemdExecWord{Text: text, Literal: true}
}
