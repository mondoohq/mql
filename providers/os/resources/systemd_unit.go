// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/services"
	"go.mondoo.com/mql/types"
)

func (u *mqlSystemdUnit) id() (string, error) {
	return "systemd.unit:" + u.Name.Data, nil
}

func initSystemdUnit(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) != 1 {
		return args, nil, nil
	}

	x, ok := args["name"]
	if !ok {
		return nil, nil, errors.New("cannot initialize systemd.unit, need at least a name")
	}

	name, ok := x.Value.(string)
	if !ok || name == "" {
		return nil, nil, errors.New("cannot look for a systemd unit with an empty name")
	}

	conn, ok := runtime.Connection.(shared.Connection)
	if !ok {
		return nil, nil, errors.New("systemd.unit is not supported on this connection")
	}

	mgr := services.ResolveSystemdUnitManager(conn)
	unit, err := mgr.Get(name)
	if err != nil {
		if errors.Is(err, services.ErrServiceNotFound) {
			res, err := createSystemdUnitResource(runtime, &services.SystemdUnit{Name: name})
			if err != nil {
				return nil, nil, err
			}
			return nil, res, nil
		}
		return nil, nil, err
	}

	res, err := createSystemdUnitResource(runtime, unit)
	if err != nil {
		return nil, nil, err
	}

	return nil, res, nil
}

// createSystemdUnitResource builds the resource from a unit. A unit that was not
// found is passed in zero-valued apart from its name, which reports every
// setting as explicitly off rather than as null, so an assertion over several of
// them fails on a miss instead of passing vacuously.
func createSystemdUnitResource(runtime *plugin.Runtime, unit *services.SystemdUnit) (plugin.Resource, error) {
	// a setting the running systemd does not have is null: it neither
	// applies nor is off by choice
	supported := func(property string, value *llx.RawData) *llx.RawData {
		if !unit.Supports(property) {
			return llx.NilData
		}
		return value
	}
	res, err := CreateResource(runtime, "systemd.unit", map[string]*llx.RawData{
		"__id":          llx.StringData("systemd.unit:" + unit.Name),
		"name":          llx.StringData(unit.Name),
		"description":   llx.StringData(unit.Description),
		"installed":     llx.BoolData(unit.Installed),
		"fragmentPath":  llx.StringData(unit.FragmentPath),
		"loadState":     llx.StringData(unit.LoadState),
		"activeState":   llx.StringData(unit.ActiveState),
		"unitFileState": llx.StringData(unit.UnitFileState),
		"type":          llx.StringData(unit.Type),
		"execStart":     llx.StringData(unit.ExecStart),

		"user":        llx.StringData(unit.User),
		"group":       llx.StringData(unit.Group),
		"dynamicUser": supported("DynamicUser", llx.BoolData(unit.DynamicUser)),
		"umask":       supported("UMask", llx.StringData(unit.UMask)),

		"noNewPrivileges":         supported("NoNewPrivileges", llx.BoolData(unit.NoNewPrivileges)),
		"protectSystem":           supported("ProtectSystem", llx.StringData(unit.ProtectSystem)),
		"protectHome":             supported("ProtectHome", llx.StringData(unit.ProtectHome)),
		"privateTmp":              supported("PrivateTmp", llx.BoolData(unit.PrivateTmp)),
		"privateDevices":          supported("PrivateDevices", llx.BoolData(unit.PrivateDevices)),
		"privateNetwork":          supported("PrivateNetwork", llx.BoolData(unit.PrivateNetwork)),
		"privateUsers":            supported("PrivateUsers", llx.BoolData(unit.PrivateUsers)),
		"protectKernelTunables":   supported("ProtectKernelTunables", llx.BoolData(unit.ProtectKernelTunables)),
		"protectKernelModules":    supported("ProtectKernelModules", llx.BoolData(unit.ProtectKernelModules)),
		"protectKernelLogs":       supported("ProtectKernelLogs", llx.BoolData(unit.ProtectKernelLogs)),
		"protectControlGroups":    supported("ProtectControlGroups", llx.StringData(unit.ProtectControlGroups)),
		"protectClock":            supported("ProtectClock", llx.BoolData(unit.ProtectClock)),
		"protectHostname":         supported("ProtectHostname", llx.BoolData(unit.ProtectHostname)),
		"protectProc":             supported("ProtectProc", llx.StringData(unit.ProtectProc)),
		"procSubset":              supported("ProcSubset", llx.StringData(unit.ProcSubset)),
		"restrictSUIDSGID":        supported("RestrictSUIDSGID", llx.BoolData(unit.RestrictSUIDSGID)),
		"restrictRealtime":        supported("RestrictRealtime", llx.BoolData(unit.RestrictRealtime)),
		"restrictNamespaces":      supported("RestrictNamespaces", llx.StringData(unit.RestrictNamespaces)),
		"restrictAddressFamilies": supported("RestrictAddressFamilies", restrictAddressFamiliesData(unit)),
		"lockPersonality":         supported("LockPersonality", llx.BoolData(unit.LockPersonality)),
		"memoryDenyWriteExecute":  supported("MemoryDenyWriteExecute", llx.BoolData(unit.MemoryDenyWriteExecute)),
		"removeIPC":               supported("RemoveIPC", llx.BoolData(unit.RemoveIPC)),
		"keyringMode":             supported("KeyringMode", llx.StringData(unit.KeyringMode)),

		"capabilityBoundingSet":      supported("CapabilityBoundingSet", llx.ArrayData(convert.SliceAnyToInterface(unit.CapabilityBoundingSet), types.String)),
		"ambientCapabilities":        supported("AmbientCapabilities", llx.ArrayData(convert.SliceAnyToInterface(unit.AmbientCapabilities), types.String)),
		"systemCallFilter":           supported("SystemCallFilter", llx.ArrayData(convert.SliceAnyToInterface(unit.SystemCallFilter), types.String)),
		"systemCallFilterIsDenylist": supported("SystemCallFilter", llx.BoolData(unit.SystemCallFilterIsDenylist)),
		"systemCallArchitectures":    supported("SystemCallArchitectures", llx.StringData(unit.SystemCallArchitectures)),
		"readWritePaths":             supported("ReadWritePaths", llx.ArrayData(convert.SliceAnyToInterface(unit.ReadWritePaths), types.String)),
		"readOnlyPaths":              supported("ReadOnlyPaths", llx.ArrayData(convert.SliceAnyToInterface(unit.ReadOnlyPaths), types.String)),
		"inaccessiblePaths":          supported("InaccessiblePaths", llx.ArrayData(convert.SliceAnyToInterface(unit.InaccessiblePaths), types.String)),
	})
	if err != nil {
		return nil, err
	}
	if u, ok := res.(*mqlSystemdUnit); ok {
		u.setSources(unit)
	}
	return res, nil
}

// restrictAddressFamiliesData is null when the setting could not be read, so
// it does not read as a unit without any restriction.
func restrictAddressFamiliesData(unit *services.SystemdUnit) *llx.RawData {
	if unit.RestrictAddressFamiliesUnknown {
		return llx.NilData
	}
	return llx.StringData(unit.RestrictAddressFamilies)
}

func (u *mqlSystemdUnits) id() (string, error) {
	return "systemd.units", nil
}

func (u *mqlSystemdUnits) list() ([]any, error) {
	conn, ok := u.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("systemd.units is not supported on this connection")
	}

	mgr := services.ResolveSystemdUnitManager(conn)
	units, err := mgr.List()
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(units))
	for _, unit := range units {
		resource, err := createSystemdUnitResource(u.MqlRuntime, unit)
		if err != nil {
			return nil, err
		}
		res = append(res, resource)
	}

	return res, nil
}

// mqlSystemdUnitInternal holds the files systemd loaded the unit from, which
// execFiles reads.
type mqlSystemdUnitInternal struct {
	// sourcesKnown is set once dropInPaths and dropInErr hold the unit's
	// drop-in files, or the error reading them.
	sourcesKnown bool
	dropInPaths  []string
	dropInErr    error
}

// systemdExecSearchPath is where systemd looks up a program given by a bare
// name (systemd.service(5), "Command lines"): the compiled-in default PATH,
// with /sbin and /bin for a split-/usr system.
var systemdExecSearchPath = []string{
	"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin",
}

// execFiles returns the files the unit's Exec settings execute, read from
// the unit file and the drop-ins systemd applies to it.
func (u *mqlSystemdUnit) execFiles() ([]any, error) {
	conn, ok := u.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, llx.NotApplicable(errors.New("systemd.unit.execFiles is not supported on this connection"))
	}
	fsys := conn.FileSystem()
	if fsys == nil {
		return nil, llx.NotApplicable(errors.New("systemd.unit.execFiles needs a filesystem"))
	}
	// a masked unit is never started, and a unit that is not installed
	// starts nothing
	if !u.Installed.Data || u.LoadState.Data == "masked" {
		return []any{}, nil
	}

	if !u.sourcesKnown {
		// the resource was not built from a unit record: ask for its drop-ins
		unit, err := services.ResolveSystemdUnitManager(conn).Get(u.Name.Data)
		if err != nil {
			return nil, err
		}
		u.setSources(unit)
	}
	if u.dropInErr != nil {
		return nil, classifyFsError(u.dropInErr)
	}

	paths, err := systemdExecFiles(fsys, u.FragmentPath.Data, u.dropInPaths)
	if err != nil {
		return nil, err
	}
	return fileResources(u.MqlRuntime, paths)
}

func (u *mqlSystemdUnit) setSources(unit *services.SystemdUnit) {
	u.dropInPaths, u.dropInErr, u.sourcesKnown = unit.DropInPaths, unit.DropInError, true
}

// systemdExecFiles returns the files the Exec settings of a unit execute,
// from its unit file and drop-ins in the order systemd applies them.
func systemdExecFiles(fsys afero.Fs, fragment string, dropIns []string) ([]string, error) {
	var files []string
	if fragment != "" && fragment != "/dev/null" {
		files = append(files, fragment)
	}
	return systemdExecFilesFrom(fsys, append(files, dropIns...), "")
}

// systemdExecFilesFrom is systemdExecFiles for the unit's files in the order
// systemd applies them. home is what the "%h" specifier stands for, empty
// when that is not known.
func systemdExecFilesFrom(fsys afero.Fs, files []string, home string) ([]string, error) {
	exec, err := services.ReadSystemdExec(fsys, files)
	if err != nil {
		if errors.Is(err, services.ErrSystemdUnitMalformed) {
			return nil, llx.MalformedData(err)
		}
		return nil, classifyFsError(err)
	}

	commands := make([][]execWord, 0, len(exec.Commands))
	for _, c := range exec.Commands {
		words := make([]execWord, 0, len(c))
		for _, w := range c {
			w = expandSystemdHome(w, home)
			words = append(words, execWord{text: w.Text, literal: w.Literal})
		}
		commands = append(commands, words)
	}
	searchPath := systemdExecSearchPath
	if exec.SearchPath != nil {
		searchPath = exec.SearchPath
	}
	r := execResolver{lookup: executableLookup(fsys)}
	return r.argvFiles(commands, execContext{path: searchPath})
}
