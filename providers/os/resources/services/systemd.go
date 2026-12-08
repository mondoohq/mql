// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

var (
	SYSTEMD_LIST_UNITS_REGEX = regexp.MustCompile(`(?m)^(?:[^\S\n]{2}|●[^\S\n]|)(\S+)(?:[^\S\n])+(\S+)(?:[^\S\n])+(\S+)(?:[^\S\n])+(\S+)(?:[^\S\n])+(.+)$`)
)

const (
	systemdShowProperties = "Id,LoadState,ActiveState,UnitFileState,Description"
	// systemdServiceShowProperties adds Names, which lists every name a unit
	// answers to (sshd.service and ssh.service, syslog.service and
	// rsyslog.service). Id only ever carries the canonical one, so a record
	// keyed by Id alone cannot be found again under the alias it was asked for.
	systemdServiceShowProperties = "Id,Names,LoadState,ActiveState,UnitFileState,Description"
)

func ResolveSystemdServiceManager(conn shared.Connection) OSServiceManager {
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return &SystemdFSServiceManager{Fs: conn.FileSystem()}
	}
	return &SystemDServiceManager{conn: conn}
}

// Newer linux systems use systemd as service manager
type SystemDServiceManager struct {
	conn shared.Connection

	versionOnce sync.Once
	version     int

	answeringOnce sync.Once
	answering     bool
}

// systemdVersion is the release of the systemd on the host, or 0 when
// systemctl --version does not say.
func (s *SystemDServiceManager) systemdVersion() int {
	s.versionOnce.Do(func() {
		cmd, err := s.conn.RunCommand("systemctl --version")
		if err != nil || cmd.ExitStatus != 0 {
			return
		}
		out, err := io.ReadAll(cmd.Stdout)
		if err != nil {
			return
		}
		s.version = parseSystemctlVersion(string(out))
	})
	return s.version
}

// systemdAnswering reports whether systemctl reaches a running systemd. It
// is asked once, and only after a batch failed.
func (s *SystemDServiceManager) systemdAnswering() bool {
	s.answeringOnce.Do(func() {
		s.answering = systemdAnswering(s.conn)
	})
	return s.answering
}

func (s *SystemDServiceManager) Name() string {
	return "systemd Service Manager"
}

// errSystemctlNoOutput reports that systemctl ran but produced nothing this
// parser recognizes as a unit-file listing. It is the one failure that means
// "systemd is not the running init here", which is what makes reading the units
// off disk the right answer. A read failure on stdout is an IO fault and says
// nothing about the target, so it is deliberately not covered by this sentinel.
var errSystemctlNoOutput = errors.New("unexpected output from systemctl list-unit-files")

func ParseServiceSystemDUnitFiles(input io.Reader) ([]*Service, error) {
	var services []*Service
	content, err := io.ReadAll(input)
	if err != nil {
		return nil, fmt.Errorf("error executing systemctl list-unit-files: %w", err)
	}

	lines := strings.Split(string(content), "\n")
	if len(lines) < 2 {
		return nil, fmt.Errorf("%w: %q", errSystemctlNoOutput, content)
	}

	for _, line := range lines[1 : len(lines)-1] {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		if strings.Contains(line, "unit files listed.") {
			continue
		}

		service := &Service{
			Name:      normalizeSystemdServiceName(fields[0]),
			Installed: true,
			Type:      "systemd",
		}
		applySystemdUnitFileState(service, fields[1])

		services = append(services, service)
	}

	return services, nil
}

// ParseSystemdListUnits parses the output of "systemctl list-units --type service --all"
// and returns a map of normalized service name to Service. This provides running state
// directly from systemd without the fragility of batched "systemctl show" calls.
func ParseSystemdListUnits(input io.Reader) (map[string]*Service, error) {
	content, err := io.ReadAll(input)
	if err != nil {
		return nil, fmt.Errorf("error reading systemctl list-units output: %v", err)
	}

	services := map[string]*Service{}
	jobCol := systemdListUnitsJobColumn(string(content))
	matches := SYSTEMD_LIST_UNITS_REGEX.FindAllStringSubmatch(string(content), -1)
	for _, match := range matches {
		unitName := match[1]
		if !strings.HasSuffix(unitName, ".service") {
			continue
		}

		name := normalizeSystemdServiceName(unitName)
		services[name] = &Service{
			Name:        name,
			Description: systemdListUnitsDescription(match, jobCol),
			Running:     match[3] == "active",
			Installed:   match[2] != "not-found",
			Type:        "systemd",
		}
	}

	return services, nil
}

func applySystemdUnitFileState(service *Service, unitFileState string) {
	// A unit that is not installed (LoadState=not-found or empty) can still
	// report a leftover UnitFileState such as "enabled" — for example a dangling
	// enablement symlink left behind by a removed package. Reporting it as
	// enabled/masked/static would contradict installed=false, so skip applying
	// the unit-file state for units that are not installed.
	if !service.Installed {
		return
	}
	service.Enabled = unitFileState == "enabled" || unitFileState == "enabled-runtime"
	service.Masked = strings.HasPrefix(unitFileState, "masked")
	service.Static = unitFileState == "static"
	// systemd 237 (Ubuntu 18.04) reports an enabled instance of a template
	// as "indirect", the template's own state, while is-enabled answers for
	// the instance
	service.needsIsEnabled = unitFileState == "bad" || unitFileState == "generated" ||
		(unitFileState == "indirect" && isSystemdInstanceName(service.Name))
}

// resolveWithIsEnabled asks `systemctl is-enabled` about each service whose
// unit-file state systemctl reported as "bad" or "generated". Neither says
// whether the service starts at boot. systemd 219 (RHEL 7) reports every SysV
// init script as "bad", and Debian's systemd (232 to 257) reports one as
// "generated" (systemd-sysv-generator wrote its unit), so a service enabled
// with chkconfig or update-rc.d read enabled=false. is-enabled hands a SysV
// service to chkconfig or systemd-sysv-install, which answer from the runlevel
// links. A unit is asked on its own because systemd 219 prints the SysV answers
// before the native ones, out of argument order. Where is-enabled has no
// better answer (a unit from another generator prints "generated" again), the
// state stays as systemctl reported it.
func (s *SystemDServiceManager) resolveWithIsEnabled(services []*Service) {
	for _, service := range services {
		if !service.needsIsEnabled {
			continue
		}
		service.needsIsEnabled = false

		unit := ensureSystemdServiceUnit(service.Name)
		cmd, err := s.conn.RunCommand(buildSystemdIsEnabledCommand(unit))
		if err != nil {
			log.Debug().Err(err).Str("unit", unit).Msg("mql[services]> could not run systemctl is-enabled")
			continue
		}
		// is-enabled exits non-zero for a disabled unit, so the exit status
		// does not tell an answer from a failure; the printed state does
		state := parseSystemdIsEnabled(cmd.Stdout)
		if state == "" || state == "bad" || state == "generated" || state == "indirect" {
			continue
		}
		applySystemdUnitFileState(service, state)
	}
}

func buildSystemdIsEnabledCommand(unit string) string {
	return "systemctl is-enabled -- " + shared.ShellEscape(unit)
}

// systemdIsEnabledStates are the answers `systemctl is-enabled` prints.
var systemdIsEnabledStates = map[string]struct{}{
	"enabled": {}, "enabled-runtime": {}, "linked": {}, "linked-runtime": {},
	"alias": {}, "masked": {}, "masked-runtime": {}, "static": {}, "indirect": {},
	"disabled": {}, "generated": {}, "transient": {}, "bad": {},
}

// parseSystemdIsEnabled returns the state `systemctl is-enabled` printed for a
// single unit, or "" when it printed none. The SysV redirect notice goes to
// stderr, so the state is the last line on stdout.
func parseSystemdIsEnabled(input io.Reader) string {
	content, err := io.ReadAll(input)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	state := strings.TrimSpace(lines[len(lines)-1])
	if _, ok := systemdIsEnabledStates[state]; !ok {
		return ""
	}
	return state
}

func normalizeSystemdServiceName(unit string) string {
	return strings.TrimSuffix(unit, ".service")
}

func ensureSystemdServiceUnit(name string) string {
	if strings.HasSuffix(name, ".service") {
		return name
	}

	return name + ".service"
}

func buildSystemdShowCommand(units []string) string {
	return buildSystemdShowCommandWith(systemdShowProperties, units)
}

func buildSystemdServiceShowCommand(units []string) string {
	return buildSystemdShowCommandWith(systemdServiceShowProperties, units)
}

func buildSystemdShowCommandWith(properties string, units []string) string {
	args := []string{"systemctl", "show", "--property=" + properties}
	args = append(args, units...)

	escaped := make([]string, len(args))
	for i := range args {
		escaped[i] = shared.ShellEscape(args[i])
	}

	return strings.Join(escaped, " ")
}

// ParseServiceSystemDShow parses "systemctl show" output into services keyed
// by normalized unit name. Each record is keyed by its Id and, when the Names
// property was requested, by every alias in Names as well, all pointing at the
// same Service, whose Name is the canonical Id. That lets a caller find the
// record for the name it asked about (sshd) although systemctl answers with
// the canonical unit (ssh.service).
func ParseServiceSystemDShow(input io.Reader) (map[string]*Service, error) {
	services := map[string]*Service{}
	record := map[string]string{}

	flushRecord := func() error {
		if len(record) == 0 {
			return nil
		}

		service, err := parseSystemDShowRecord(record)
		if err != nil {
			return err
		}
		services[service.Name] = service
		for _, alias := range strings.Fields(record["Names"]) {
			name := normalizeSystemdServiceName(alias)
			// a canonical record always wins over an alias claim on its name
			if existing, ok := services[name]; ok && existing.Name == name {
				continue
			}
			services[name] = service
		}
		record = map[string]string{}
		return nil
	}

	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			if err := flushRecord(); err != nil {
				return nil, err
			}
			continue
		}

		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("unexpected output from systemctl show: %q", line)
		}

		// Defense in depth: if we encounter a new Id= while already building a
		// record, flush the current one first. This handles cases where systemctl
		// omits the blank-line separator (e.g., when a template unit fails).
		if key == "Id" && record["Id"] != "" {
			if err := flushRecord(); err != nil {
				return nil, err
			}
		}

		record[key] = value
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	if err := flushRecord(); err != nil {
		return nil, err
	}

	return services, nil
}

func parseSystemDShowRecord(record map[string]string) (*Service, error) {
	id := record["Id"]
	if id == "" {
		return nil, errors.New("unexpected output from systemctl show: missing Id")
	}

	service := &Service{
		Name:        normalizeSystemdServiceName(id),
		Description: record["Description"],
		Installed:   record["LoadState"] != "not-found" && record["LoadState"] != "",
		Running:     record["ActiveState"] == "active",
		Type:        "systemd",
	}
	applySystemdUnitFileState(service, record["UnitFileState"])
	// systemd 229 and 237 report a masked unit as LoadState=masked with
	// UnitFileState=bad, so the unit-file state alone misses it.
	if service.Installed && record["LoadState"] == "masked" {
		service.Masked = true
	}

	return service, nil
}

func (s *SystemDServiceManager) showUnits(units []string) (map[string]*Service, error) {
	services, err := s.showRecords(units)
	if err != nil {
		return nil, err
	}
	shown := make([]*Service, 0, len(services))
	for _, service := range services {
		shown = append(shown, service)
	}
	s.resolveWithIsEnabled(shown)
	return services, nil
}

// showRecords asks systemctl show about units. A batch systemctl fails as a
// whole is split until the unit that fails it is on its own, so one unit
// cannot take the state of every other unit in the batch with it (see
// bisectSystemdShow). A single unit is read from whatever systemctl printed,
// whatever its exit status, which reads a unit systemd does not know as not
// found.
func (s *SystemDServiceManager) showRecords(units []string) (map[string]*Service, error) {
	if len(units) == 1 {
		cmd, err := s.conn.RunCommand(buildSystemdServiceShowCommand(units))
		if err != nil {
			return nil, err
		}
		return ParseServiceSystemDShow(cmd.Stdout)
	}

	services := map[string]*Service{}
	err := bisectSystemdShow(units,
		func(batch []string) (map[string]*Service, error) {
			cmd, err := s.conn.RunCommand(buildSystemdServiceShowCommand(batch))
			if err != nil {
				return nil, err
			}
			if cmd.ExitStatus != 0 {
				return nil, systemctlError("systemctl show", cmd)
			}
			return ParseServiceSystemDShow(cmd.Stdout)
		},
		func(shown map[string]*Service) {
			for name, service := range shown {
				// a canonical record always wins over an alias claim on its name
				if existing, ok := services[name]; ok && existing.Name == name {
					continue
				}
				services[name] = service
			}
		},
		func(unit string, err error) {
			log.Debug().Err(err).Str("unit", unit).Msg("mql[services]> systemctl show failed for this unit")
		},
		s.systemdAnswering,
	)
	if err != nil {
		return nil, err
	}
	return services, nil
}

func (s *SystemDServiceManager) Get(name string) (*Service, error) {
	services, err := s.showUnits([]string{ensureSystemdServiceUnit(name)})
	if err != nil {
		return nil, err
	}

	lookupName := NormalizeServiceLookupName(name)
	service, ok := services[lookupName]
	if !ok && len(services) == 0 {
		// systemd answers show with a record for any name, a not-found one
		// included. No record at all means it did not answer: systemctl is
		// installed but systemd is not the running init, as in a container.
		// List reads the unit files without it.
		return getServiceFromList(name, s.List)
	}
	if !ok || !service.Installed {
		return nil, serviceNotFound(name)
	}

	// Asked by an alias, the record carries the canonical unit's state; it is
	// reported under the name that was asked for, the same name the alias row
	// in List has.
	if service.Name != lookupName {
		aliased := *service
		aliased.Name = lookupName
		return &aliased, nil
	}
	return service, nil
}

// systemctlNotBooted reports whether systemctl refused because systemd is not
// the running init, as in a container started without it.
func systemctlNotBooted(cmd *shared.Command) bool {
	if cmd == nil || cmd.ExitStatus == 0 || cmd.Stderr == nil {
		return false
	}
	stderr, err := io.ReadAll(cmd.Stderr)
	if err != nil {
		return false
	}
	cmd.Stderr = bytes.NewBuffer(stderr)
	// systemd 220 and later say so; 219 (RHEL 7, Amazon Linux 2) only
	// fails to reach the bus
	return bytes.Contains(stderr, []byte("has not been booted with systemd")) ||
		bytes.Contains(stderr, []byte("Failed to get D-Bus connection"))
}

// List returns a slice of Service structs representing the state of all services.
// It uses list-unit-files for the complete set (including unloaded services) and
// list-units for running state. This avoids batched "systemctl show" which fails
// on template units (name@.service), causing missing blank-line separators that
// merge adjacent records and silently lose service data.
func (s *SystemDServiceManager) List() ([]*Service, error) {
	// Step 1: Get all service unit files (provides Enabled/Masked/Static/Installed)
	//
	// --type is applied by systemctl after systemd has worked out the state
	// of every unit file. The pattern goes to systemd (230 and later), which
	// then works out only the services': 0.21s instead of 0.33s on a host
	// with 490 unit files. Older systemd filters by the pattern in systemctl,
	// with the same output. It is quoted so the shell never expands it.
	cmdList, err := s.conn.RunCommand("systemctl list-unit-files --type service --all '*.service'")
	if err != nil {
		return nil, err
	}

	services, err := ParseServiceSystemDUnitFiles(cmdList.Stdout)
	if err != nil {
		// Being able to run a command does not mean systemd is the running
		// init. A container built from a systemd distro carries the unit files
		// without ever starting systemd, so systemctl produces nothing usable
		// there. Read the units off disk instead of reporting the failure as
		// the service list.
		//
		// Only an unusable listing means that. Failing to read stdout is an IO
		// fault, and answering it with a filesystem listing would present a
		// plausible service list built from a read that never completed.
		if !errors.Is(err, errSystemctlNoOutput) {
			return nil, err
		}
		log.Debug().Err(err).Msg("systemctl did not answer, reading systemd units from disk instead")
		return (&SystemdFSServiceManager{Fs: s.conn.FileSystem()}).List()
	}

	// Step 2: Get running state from list-units (provides Running/Description)
	cmdUnits, err := s.conn.RunCommand("systemctl list-units --type service --all")
	if err != nil {
		return nil, err
	}
	// list-unit-files reads the unit files, list-units asks the running
	// systemd. In a container that has systemctl but was not booted with
	// systemd only the first answers, and so does nothing that reads the
	// rest of the state: enabled template instances (getty@tty1) went
	// missing and every description read empty. Nothing runs there, and the
	// unit files on disk say the rest.
	if systemctlNotBooted(cmdUnits) {
		log.Debug().Err(systemctlError("systemctl list-units", cmdUnits)).
			Msg("systemd is not running, reading systemd units from disk instead")
		return (&SystemdFSServiceManager{Fs: s.conn.FileSystem()}).List()
	}

	unitStates, err := ParseSystemdListUnits(cmdUnits.Stdout)
	if err != nil {
		return nil, err
	}

	// Step 3: Merge - update services from step 1 with running state from step 2.
	// Services in list-unit-files but not in list-units are unloaded/templates;
	// Running=false is correct for them (already the default).
	known := make(map[string]struct{}, len(services))
	for _, service := range services {
		known[service.Name] = struct{}{}

		unitState, ok := unitStates[service.Name]
		if !ok {
			continue
		}
		service.Description = unitState.Description
		service.Running = unitState.Running
		if !unitState.Installed {
			service.Installed = false
		}
	}

	// Step 4: list-units reports a unit only under its canonical name, so an
	// alias row (sshd, syslog, dbus-org.freedesktop.login1) and a unit file
	// that is not loaded found no state above. Ask systemctl about those.
	s.resolveUnloadedUnits(services, unitStates)

	// Step 5: Add loaded units that have no unit file of their own. An
	// instantiated template unit (getty@tty1) is only ever reported by
	// list-units -- list-unit-files carries the template (getty@) instead --
	// so without this the running instance is invisible and the template
	// reads running=false while an instance of it is up.
	//
	// systemd before 220 (RHEL 7) lists no SysV service in list-unit-files,
	// and list-units only the ones that are loaded, so a SysV service that is
	// neither running nor enabled was missing. Its init script names it.
	var sysvUnits []string
	if version := s.systemdVersion(); version > 0 && version < systemdListsSysVUnitFilesSince {
		sysvUnits = sysvInitScriptUnits(s.conn.FileSystem())
	}
	services = append(services, s.instanceUnits(unitStates, known, sysvUnits)...)
	s.resolveWithIsEnabled(services)
	return services, nil
}

// resolveUnloadedUnits fills in the state of unit-file rows that list-units did
// not report. An alias row takes all of its state from the unit it points at:
// list-unit-files reports it as "alias" on systemd 245 and later and as the
// target's state before that, and neither tells whether the service runs. A
// unit that is merely not loaded gets its description, which list-unit-files
// does not carry. Templates are left out: "systemctl show" on name@.service
// yields no record, and a template is never running itself.
//
// A failed call leaves the rows as list-unit-files reported them.
func (s *SystemDServiceManager) resolveUnloadedUnits(services []*Service, unitStates map[string]*Service) {
	rows := make([]*Service, 0, len(services))
	units := make([]string, 0, len(services))
	for _, service := range services {
		if _, ok := unitStates[service.Name]; ok {
			continue
		}
		unit := ensureSystemdServiceUnit(service.Name)
		if isSystemdTemplateUnit(unit) {
			continue
		}
		rows = append(rows, service)
		units = append(units, unit)
	}
	if len(units) == 0 {
		return
	}

	shown, err := s.showUnits(units)
	if err != nil {
		log.Debug().Err(err).Msg("mql[services]> could not read unloaded and aliased units through systemctl show")
		return
	}

	for _, row := range rows {
		record, ok := shown[row.Name]
		if !ok {
			continue
		}
		if record.Name != row.Name {
			name := row.Name
			*row = *record
			row.Name = name
			continue
		}
		// a unit file whose link is severed, or a unit whose package was
		// removed, still has a list-unit-files row, but systemd cannot load
		// it: it is not installed, and its leftover state says nothing
		if !record.Installed {
			row.Installed = false
			row.Enabled, row.Masked, row.Static = false, false, false
			row.needsIsEnabled = false
		}
		if row.Description == "" {
			row.Description = record.Description
		}
	}
}

// instanceUnits builds services for loaded units that list-unit-files did not
// report. Their unit-file state is read with a batched "systemctl show" over
// the instances themselves: that call is unreliable for *template* units
// (name@.service yields no record), which is why List does not use it for the
// full set, but concrete instances return a record each. An instance's
// enablement cannot be inherited from its template -- nut-driver@ can be
// "indirect" while nut-driver@apc is "enabled" -- so it has to be asked for.
//
// extraUnits are further units neither listing named (SysV services on systemd
// before 220); one that systemd cannot load is not reported.
func (s *SystemDServiceManager) instanceUnits(unitStates map[string]*Service, known map[string]struct{}, extraUnits []string) []*Service {
	names := make([]string, 0, len(unitStates))
	extra := map[string]bool{}
	for _, unit := range extraUnits {
		name := normalizeSystemdServiceName(unit)
		if _, ok := known[name]; ok {
			continue
		}
		if _, ok := unitStates[name]; ok {
			continue
		}
		extra[name] = true
		names = append(names, name)
	}
	for name, state := range unitStates {
		if _, ok := known[name]; ok {
			continue
		}
		// list-units --all also names units that do not exist, because some
		// other unit references them in After=/Conflicts=. They load as
		// not-found and are not services on this host.
		if !state.Installed {
			continue
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)

	units := make([]string, len(names))
	for i, name := range names {
		units[i] = ensureSystemdServiceUnit(name)
	}

	// A failure here costs the unit-file state, not the unit: report the
	// service with what list-units already told us rather than dropping it.
	shown := map[string]*Service{}
	if parsed, err := s.showUnits(units); err == nil {
		shown = parsed
	}

	instances := make([]*Service, 0, len(names))
	for _, name := range names {
		if service, ok := shown[name]; ok {
			if extra[name] && !service.Installed {
				continue
			}
			instances = append(instances, service)
			continue
		}
		state, ok := unitStates[name]
		if !ok {
			continue
		}
		instances = append(instances, &Service{
			Name:        name,
			Description: state.Description,
			Running:     state.Running,
			Installed:   state.Installed,
			Type:        "systemd",
		})
	}

	return instances
}

type SystemdFSServiceManager struct {
	Fs afero.Fs
}

// systemdUnitSearchPath is the order in which systemd looks up unit files
// We ignore anything in /run as fs scans should not represent a running system
// https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html#Unit%20File%20Load%20Path
//
// /lib/systemd/system is the last entry because it is the same directory as
// /usr/lib/systemd/system wherever /lib is a symlink into /usr, which is every
// distro that has completed the /usr merge. On the ones that have not --
// Debian 11 and older, Ubuntu 18.04 and older -- /lib is a real directory and
// is where every unit file actually lives, with /usr/lib/systemd/system empty
// or absent. Leaving it out reported those hosts as running no units at all.
var systemdUnitSearchPath = []string{
	"/etc/systemd/system.control",
	"/etc/systemd/system",
	"/usr/local/lib/systemd/system",
	"/usr/lib/systemd/system",
	"/lib/systemd/system",
}

func (s *SystemdFSServiceManager) Name() string {
	return "systemd FS Service Manager"
}

// List reports every service unit file the way `systemctl list-unit-files`
// does, read from disk: enabled, static, masked and disabled as systemd
// decides them from the unit files and the enablement links, an alias with
// the state of the unit it names, and the enabled instances of templates.
//
// It used to walk the dependency graph from default.target and call a unit
// enabled when the walk reached it. That differed from systemctl wherever the
// two notions part: a unit without an [Install] section that something pulls
// in (dbus.service) read as enabled where systemctl reports it static, a
// template enabled for its default instance (getty@.service) read as
// disabled, and its enabled instance (getty@tty1) as not installed.
func (s *SystemdFSServiceManager) List() ([]*Service, error) {
	units, err := readSystemdUnitFiles(s.Fs, ".service")
	if err != nil {
		return nil, err
	}
	byName := make(map[string]*systemdUnitFile, len(units))
	for _, u := range units {
		byName[u.Name] = u
	}

	services := make([]*Service, 0, len(units))
	for _, u := range units {
		svc := &Service{
			Name:      strings.TrimSuffix(u.Name, ".service"),
			Type:      "systemd",
			State:     ServiceUnknown,
			Installed: true,
		}
		// an alias row takes all of its state from the unit it names, as
		// the systemctl path reports it
		state := u
		if u.State == "alias" {
			target, ok := byName[u.Target]
			if !ok {
				// a link to a unit that is not there: systemd cannot load it
				svc.Installed = false
				services = append(services, svc)
				continue
			}
			state = target
		}
		svc.Description = state.Description
		svc.Path = state.Path
		applyUnitFileState(&svc.Enabled, &svc.Masked, &svc.Static, state.State)
		services = append(services, svc)
	}
	return services, nil
}

func (s *SystemdFSServiceManager) Get(name string) (*Service, error) {
	return getServiceFromList(name, s.List)
}

// systemdCgroupRoots are where the cgroup hierarchy systemd keeps its units'
// processes in is mounted: the unified hierarchy of cgroup v2, the unified
// hierarchy of hybrid mode, and the name=systemd hierarchy of cgroup v1.
var systemdCgroupRoots = []string{
	"/sys/fs/cgroup",
	"/sys/fs/cgroup/unified",
	"/sys/fs/cgroup/systemd",
}

// cgroupProcsFile lists the pids of the processes in a control group, one
// per line.
const cgroupProcsFile = "cgroup.procs"

// ParseCgroupProcs reads the pids of a cgroup.procs file.
func ParseCgroupProcs(r io.Reader) ([]int64, error) {
	pids := []int64{}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		pid, err := strconv.ParseInt(line, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("unexpected line in %s: %q", cgroupProcsFile, line)
		}
		pids = append(pids, pid)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return pids, nil
}

// mountedCgroupRoots returns the roots of systemdCgroupRoots that hold a
// cgroup hierarchy, which the root control group's cgroup.procs marks.
func mountedCgroupRoots(fs afero.Fs) ([]string, error) {
	var roots []string
	for _, root := range systemdCgroupRoots {
		_, err := fs.Stat(path.Join(root, cgroupProcsFile))
		if err == nil {
			roots = append(roots, root)
			continue
		}
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return nil, err
		}
	}
	return roots, nil
}

// readCgroupProcs reads the pids in the control group cgroup (such as
// "/system.slice/ssh.service") from the first of roots that has it. found is
// false when none has it.
func readCgroupProcs(fs afero.Fs, roots []string, cgroup string) ([]int64, bool, error) {
	for _, root := range roots {
		// /sys reports no file size, so the file is read to its end rather
		// than for the size it states
		f, err := fs.Open(path.Join(root, cgroup, cgroupProcsFile))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				continue
			}
			return nil, false, err
		}
		pids, err := ParseCgroupProcs(f)
		f.Close()
		if err != nil {
			return nil, false, err
		}
		return pids, true, nil
	}
	return nil, false, nil
}

// SystemdServicePids returns the pids of the processes in the control group
// of the systemd service name (with or without the ".service" suffix).
//
// A service of the system slice is read at its path, without running a
// command. One in another slice, such as an instance of a template in its own
// slice, is found by asking systemctl for the unit's control group. A service
// that is not running and has no control group has no processes. A running
// service whose processes cannot be found is an error, never an empty list.
func SystemdServicePids(conn shared.Connection, name string, running bool) ([]int64, error) {
	unit := ensureSystemdServiceUnit(name)
	fs := conn.FileSystem()
	roots, err := mountedCgroupRoots(fs)
	if err != nil {
		return nil, err
	}
	if len(roots) == 0 {
		if !running {
			return []int64{}, nil
		}
		return nil, fmt.Errorf("cannot read the processes of %s: no cgroup hierarchy is mounted at /sys/fs/cgroup", unit)
	}

	pids, found, err := readCgroupProcs(fs, roots, "/system.slice/"+unit)
	if err != nil || found {
		return pids, err
	}
	if !running {
		return []int64{}, nil
	}
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil, fmt.Errorf("cannot find the control group of %s without running systemctl", unit)
	}

	cgroup, err := systemdControlGroup(conn, unit)
	if err != nil {
		return nil, err
	}
	if cgroup == "" {
		// systemd keeps no control group for the unit: it runs no process,
		// as a oneshot service that remains active after it exited
		return []int64{}, nil
	}
	pids, found, err = readCgroupProcs(fs, roots, cgroup)
	if err != nil {
		return nil, err
	}
	if !found {
		// the hierarchy is mounted and systemd names the group, which holds
		// no process anymore and was removed
		return []int64{}, nil
	}
	return pids, nil
}

// systemdControlGroup asks systemctl for the control group of unit, such as
// "/system.slice/system-getty.slice/getty@tty1.service". Empty when the unit
// has none.
func systemdControlGroup(conn shared.Connection, unit string) (string, error) {
	cmd, err := conn.RunCommand(buildSystemdShowCommandWith("ControlGroup", []string{unit}))
	if err != nil {
		return "", err
	}
	if cmd.ExitStatus != 0 {
		stderr, _ := io.ReadAll(cmd.Stderr)
		return "", fmt.Errorf("could not read the control group of %s (exit %d): %s", unit, cmd.ExitStatus, strings.TrimSpace(string(stderr)))
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return "", err
	}
	return ParseSystemdControlGroup(string(out))
}

// ParseSystemdControlGroup reads the output of
// `systemctl show --property=ControlGroup <unit>`.
func ParseSystemdControlGroup(out string) (string, error) {
	for line := range strings.Lines(out) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ControlGroup="); ok {
			return v, nil
		}
	}
	return "", fmt.Errorf("systemctl show did not report a ControlGroup: %q", strings.TrimSpace(out))
}
