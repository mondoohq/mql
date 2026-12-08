// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/services"
	"go.mondoo.com/mql/providers/os/resources/systemd"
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
	return CreateResource(runtime, "systemd.unit", map[string]*llx.RawData{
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

// execFiles returns the programs the unit starts, from its unit file and
// drop-ins.
func (u *mqlSystemdUnit) execFiles() ([]any, error) {
	conn, ok := u.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("systemd.unit.execFiles is not supported on this connection")
	}
	fsys := conn.FileSystem()
	if fsys == nil {
		return nil, errors.New("filesystem not available")
	}
	// a masked unit is never started, and a unit that is not installed
	// starts nothing
	if !u.Installed.Data || u.LoadState.Data == "masked" {
		return []any{}, nil
	}

	afs := &afero.Afero{Fs: fsys}
	files, err := systemdUnitSources(afs, u.Name.Data, u.FragmentPath.Data, systemdDropInDirs(u.MqlRuntime, afs))
	if err != nil {
		return nil, err
	}
	contents := make([]string, 0, len(files))
	for _, f := range files {
		data, err := afs.ReadFile(f)
		if err != nil {
			return nil, classifyFsError(fmt.Errorf("cannot read %s: %w", f, err))
		}
		contents = append(contents, string(data))
	}

	programs, err := systemdExecPrograms(executableLookup(fsys), contents...)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(programs))
	for _, p := range programs {
		f, err := CreateResource(u.MqlRuntime, "file", map[string]*llx.RawData{
			"path": llx.StringData(p),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, f)
	}
	return res, nil
}

// systemdUnitSources returns the files a unit's settings come from, in the
// order systemd applies them: the unit file, then its drop-ins (an instance's
// include its template's). fragment is the unit file systemd reported; when
// it is empty the unit file is looked up in systemdUnitDirs, by the unit's
// name and then, for an instance, its template's. No unit file gives none.
func systemdUnitSources(afs *afero.Afero, name string, fragment string, dirs systemd.DropInDirs) ([]string, error) {
	template, isInstance := systemdTemplateOf(name)
	if fragment == "" || fragment == "/dev/null" {
		candidates := []string{name}
		if isInstance {
			candidates = append(candidates, template)
		}
		found := ""
		for _, c := range candidates {
			for _, dir := range systemdUnitDirs {
				p := path.Join(dir, c)
				ok, err := afs.Exists(p)
				if err != nil {
					return nil, classifyFsError(fmt.Errorf("cannot look up %s: %w", p, err))
				}
				if ok {
					found = p
					break
				}
			}
			if found != "" {
				break
			}
		}
		if found == "" {
			return nil, nil
		}
		fragment = found
	}

	var aliases []string
	if isInstance {
		aliases = append(aliases, template)
	}
	return append([]string{fragment}, systemd.FindDropIns(afs, name, dirs, aliases...)...), nil
}

// systemdTemplateOf returns the template of an instance unit, foo@.service
// for foo@bar.service, and false for any other name, a template included.
func systemdTemplateOf(name string) (string, bool) {
	dot := strings.LastIndexByte(name, '.')
	if dot < 0 {
		return "", false
	}
	at := strings.IndexByte(name[:dot], '@')
	if at <= 0 || at == dot-1 {
		return "", false
	}
	return name[:at+1] + name[dot:], true
}

// systemdExecSettings are the settings that start a program, in the order a
// unit runs them. ExecStopPre exists on socket units only.
var systemdExecSettings = []string{
	"ExecCondition", "ExecStartPre", "ExecStart", "ExecStartPost",
	"ExecReload", "ExecStopPre", "ExecStop", "ExecStopPost",
}

// systemdExecSections are the unit file sections that carry Exec settings.
var systemdExecSections = map[string]bool{"Service": true, "Socket": true}

// systemdExecSearchPath is where systemd looks up a program given by a bare
// name (systemd.service(5), "Command lines"): the compiled-in default PATH,
// with /sbin and /bin for a split-/usr system.
var systemdExecSearchPath = []string{
	"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin",
}

// systemdExecPrograms returns the programs the Exec settings of a unit start,
// once each, in the order of systemdExecSettings. contents are the unit file
// and its drop-ins in the order systemd applies them; an empty assignment
// resets the lines of that setting before it. A line whose program cannot be
// told without running the unit (a variable or a specifier in it, a "|"
// shell command line, a relative path, or a bare name found in no search
// directory) is left out. lookup reports whether an executable file exists at
// a path.
func systemdExecPrograms(lookup func(string) (bool, error), contents ...string) ([]string, error) {
	lines := map[string][]string{}
	for _, content := range contents {
		section := ""
		for _, line := range systemdUnitLines(content) {
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				section = line[1 : len(line)-1]
				continue
			}
			if !systemdExecSections[section] {
				continue
			}
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			key, value = strings.TrimSpace(key), strings.TrimSpace(value)
			if !strings.HasPrefix(key, "Exec") {
				continue
			}
			if value == "" {
				delete(lines, key)
				continue
			}
			lines[key] = append(lines[key], value)
		}
	}

	var out []string
	seen := map[string]bool{}
	for _, key := range systemdExecSettings {
		for _, value := range lines[key] {
			for _, program := range systemdCommandPrograms(value) {
				file, err := systemdLocateProgram(program, lookup)
				if err != nil {
					return nil, err
				}
				if file == "" || seen[file] {
					continue
				}
				seen[file] = true
				out = append(out, file)
			}
		}
	}
	return out, nil
}

// systemdLocateProgram returns the file of a program word with its prefixes
// removed: an absolute path as written, a bare name from
// systemdExecSearchPath, and "" for anything else.
func systemdLocateProgram(program string, lookup func(string) (bool, error)) (string, error) {
	if program == "" || strings.ContainsAny(program, "$%") {
		return "", nil
	}
	if path.IsAbs(program) {
		return path.Clean(program), nil
	}
	if strings.Contains(program, "/") {
		return "", nil
	}
	for _, dir := range systemdExecSearchPath {
		candidate := path.Join(dir, program)
		ok, err := lookup(candidate)
		if err != nil {
			return "", err
		}
		if ok {
			return candidate, nil
		}
	}
	return "", nil
}

// systemdCommandPrograms returns the program word of each command line in
// the value of an Exec setting, with its prefix characters removed. Command
// lines are separated by a ";" word. A command line with the "|" prefix is
// run by a shell and gives no program.
func systemdCommandPrograms(value string) []string {
	words, ok := systemdSplitWords(value)
	if !ok {
		return nil
	}
	var out []string
	start := true
	for _, w := range words {
		if w.text == ";" && !w.quoted {
			start = true
			continue
		}
		if !start {
			continue
		}
		start = false
		program := w.text
		if !w.quoted {
			// "@", "-", ":", "+", "!" and "!!" change how the program runs, not
			// which one it is
			trimmed := strings.TrimLeft(program, "@-:+!|")
			if strings.Contains(program[:len(program)-len(trimmed)], "|") {
				continue
			}
			program = trimmed
		}
		out = append(out, program)
	}
	return out
}

// systemdWord is one word of a systemd command line after unquoting. quoted
// is true when the word began with a quote, so its first characters are not
// prefixes.
type systemdWord struct {
	text   string
	quoted bool
}

// systemdSplitWords splits a command line into words the way systemd does:
// separated by whitespace, with "..." and '...' quoting and backslash
// escapes. ok is false for an unclosed quote.
func systemdSplitWords(s string) ([]systemdWord, bool) {
	var out []systemdWord
	var b strings.Builder
	inWord, quoted := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n':
			if inWord {
				out = append(out, systemdWord{text: b.String(), quoted: quoted})
				b.Reset()
				inWord, quoted = false, false
			}
		case c == '"' || c == '\'':
			if !inWord {
				quoted = true
			}
			inWord = true
			end := strings.IndexByte(s[i+1:], c)
			if end < 0 {
				return nil, false
			}
			b.WriteString(s[i+1 : i+1+end])
			i += end + 1
		case c == '\\' && i+1 < len(s):
			inWord = true
			b.WriteByte(s[i+1])
			i++
		default:
			inWord = true
			b.WriteByte(c)
		}
	}
	if inWord {
		out = append(out, systemdWord{text: b.String(), quoted: quoted})
	}
	return out, true
}

// systemdUnitLines returns the settings and section headers of a unit file,
// trimmed, with comments and empty lines dropped and a line ending in a
// backslash joined to the next one with a space.
func systemdUnitLines(content string) []string {
	var out []string
	var b strings.Builder
	continuing := false
	for raw := range strings.SplitSeq(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		// a comment inside a continued setting is skipped, as systemd does
		if continuing && (strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";")) {
			continue
		}
		if before, ok := strings.CutSuffix(line, "\\"); ok {
			b.WriteString(before)
			b.WriteString(" ")
			continuing = true
			continue
		}
		if continuing {
			b.WriteString(line)
			line = b.String()
			b.Reset()
			continuing = false
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		out = append(out, line)
	}
	if continuing {
		out = append(out, strings.TrimSpace(b.String()))
	}
	return out
}
