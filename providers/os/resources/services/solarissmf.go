// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"go.mondoo.com/mql/providers/os/connection/shared"
)

// SolarisSmfServiceManager handles Solaris Service Management Facility (SMF)
// https://docs.oracle.com/cd/E23824_01/html/821-1451/hbrunlevels-25516.html
type SolarisSmfServiceManager struct {
	conn shared.Connection
}

func (s *SolarisSmfServiceManager) Name() string {
	return "Solaris Service Management Facility"
}

func (s *SolarisSmfServiceManager) List() ([]*Service, error) {
	cmd, err := s.conn.RunCommand("svcs -a")
	if err != nil {
		return nil, err
	}
	// without this an unavailable or failing svcs reports an empty service list
	// as if the system genuinely ran no services
	if cmd.ExitStatus != 0 {
		stderr, _ := io.ReadAll(cmd.Stderr)
		return nil, fmt.Errorf("svcs -a failed with exit code %d: %s",
			cmd.ExitStatus, strings.TrimSpace(string(stderr)))
	}

	services := ParseSolarisSmfServices(cmd.Stdout)

	enabled, err := s.persistentEnabled()
	if err != nil {
		return nil, err
	}
	applySmfPersistentEnabled(services, enabled)

	return services, nil
}

// smfEnabledCommand reads every instance's persistent general/enabled
// property in one call. It exits 1 whenever one instance or service has no
// such property (an incomplete instance, a service without instances), so
// the exit status alone does not mean it failed.
const smfEnabledCommand = "svcprop -p general/enabled '*'"

// persistentEnabled returns general/enabled per instance FMRI. That property
// is what SMF starts at boot. The state column of `svcs -a` is not: a service
// disabled with `svcadm disable -t` reads "disabled" until the next boot,
// and one enabled with `svcadm enable -t` reads "online", while their
// general/enabled stays as it was.
func (s *SolarisSmfServiceManager) persistentEnabled() (map[string]bool, error) {
	cmd, err := s.conn.RunCommand(smfEnabledCommand)
	if err != nil {
		return nil, err
	}
	enabled := ParseSmfEnabledProps(cmd.Stdout)
	if len(enabled) == 0 && cmd.ExitStatus != 0 {
		stderr, _ := io.ReadAll(cmd.Stderr)
		return nil, fmt.Errorf("svcprop failed with exit code %d: %s",
			cmd.ExitStatus, strings.TrimSpace(string(stderr)))
	}
	return enabled, nil
}

// ParseSmfEnabledProps parses the output of
// `svcprop -p general/enabled '*'`, one line per instance:
//
//	svc:/network/ssh:default/:properties/general/enabled boolean true
func ParseSmfEnabledProps(r io.Reader) map[string]bool {
	res := map[string]bool{}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 3 || fields[1] != "boolean" {
			continue
		}
		fmri, ok := strings.CutSuffix(fields[0], "/:properties/general/enabled")
		if !ok {
			continue
		}
		switch fields[2] {
		case "true":
			res[fmri] = true
		case "false":
			res[fmri] = false
		}
	}
	return res
}

// applySmfPersistentEnabled sets Enabled from general/enabled for every
// instance that has it. Legacy rc scripts and incomplete instances have no
// such property and keep the value their state implies.
func applySmfPersistentEnabled(services []*Service, enabled map[string]bool) {
	for _, svc := range services {
		if v, ok := enabled[svc.Name]; ok {
			svc.Enabled = v
		}
	}
}

func (s *SolarisSmfServiceManager) Get(name string) (*Service, error) {
	services, err := s.List()
	if err != nil {
		return nil, err
	}
	return FindSmfService(services, name)
}

// FindSmfService resolves a name the way svcs(1) resolves an operand: a full
// FMRI, an FMRI without its instance ("svc:/network/ssh"), or an abbreviation
// made of the trailing components of the service name, with or without an
// instance ("ssh", "network/ssh", "ssh:default"). A name that matches more
// than one instance is an error, not a missing service.
func FindSmfService(services []*Service, name string) (*Service, error) {
	for _, svc := range services {
		if svc.Name == name {
			return svc, nil
		}
	}

	var matches []*Service
	for _, svc := range services {
		if smfNameMatches(svc.Name, name) {
			matches = append(matches, svc)
		}
	}

	switch len(matches) {
	case 0:
		return nil, serviceNotFound(name)
	case 1:
		return matches[0], nil
	default:
		names := make([]string, len(matches))
		for i := range matches {
			names[i] = matches[i].Name
		}
		return nil, fmt.Errorf("service name %q matches %d SMF instances, use the full FMRI: %s",
			name, len(matches), strings.Join(names, ", "))
	}
}

// smfNameMatches reports whether the instance FMRI matches name as a service
// FMRI without an instance or as an abbreviation. Legacy rc entries (lrc:)
// only match by their full name.
func smfNameMatches(fmri string, name string) bool {
	path, ok := strings.CutPrefix(fmri, "svc:/")
	if !ok {
		return false
	}
	idx := strings.LastIndex(path, ":")
	if idx < 0 {
		return false
	}
	svcPath, instance := path[:idx], path[idx+1:]

	full := strings.HasPrefix(name, "svc:/")
	want := strings.TrimPrefix(name, "svc:/")
	wantInstance := ""
	if i := strings.LastIndex(want, ":"); i >= 0 {
		want, wantInstance = want[:i], want[i+1:]
	}
	if want == "" || (wantInstance != "" && wantInstance != instance) {
		return false
	}
	if full {
		return svcPath == want
	}
	return svcPath == want || strings.HasSuffix(svcPath, "/"+want)
}

// smfService represents a parsed SMF service entry
type smfService struct {
	State string
	FMRI  string
}

// ParseSolarisSmfServices parses the output of `svcs -a`
// Example output:
//
//	STATE          STIME           FMRI
//	online         22:01:55        svc:/network/ssh:default
//	disabled       22:01:40        svc:/network/dns/client:default
//	legacy_run     22:02:03        lrc:/etc/rc2_d/S89PRESERVE
func ParseSolarisSmfServices(r io.Reader) []*Service {
	var services []*Service
	scanner := bufio.NewScanner(r)

	first := true
	for scanner.Scan() {
		line := scanner.Text()

		// Drop the header line ("STATE STIME FMRI") when it is present, but only
		// then. Skipping unconditionally loses the first service on headerless
		// output such as `svcs -aH`.
		if first {
			first = false
			if fields := strings.Fields(line); len(fields) > 0 && fields[0] == "STATE" {
				continue
			}
		}

		entry := parseSmfLine(line)
		if entry == nil {
			continue
		}

		running, enabled := smfStateToRunningEnabled(entry.State)
		services = append(services, &Service{
			Name: entry.FMRI,
			// An incomplete instance has no manifest of its own; it exists only
			// because a profile or another manifest names it, so no package
			// delivers it.
			Installed: normalizeSmfState(entry.State) != "incomplete",
			Running:   running,
			Enabled:   enabled,
			State:     smfStateToServiceState(entry.State),
			Type:      "smf",
		})
	}

	return services
}

// parseSmfLine parses a single line from svcs -a output
// Format: STATE          STIME           FMRI
// Fields are whitespace-separated, with STATE and STIME being fixed-width
func parseSmfLine(line string) *smfService {
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return nil
	}

	return &smfService{
		State: fields[0],
		FMRI:  fields[2],
	}
}

// normalizeSmfState strips the asterisk suffix from transitioning states
// (e.g., "online*" -> "online" when a service is starting/stopping)
func normalizeSmfState(state string) string {
	return strings.TrimSuffix(state, "*")
}

// smfStateToRunningEnabled maps SMF states to running and enabled booleans
// SMF states: online, offline, disabled, maintenance, degraded, legacy_run, incomplete, uninitialized
func smfStateToRunningEnabled(state string) (running, enabled bool) {
	switch normalizeSmfState(state) {
	case "online":
		return true, true
	case "degraded":
		// Running but in a degraded state
		return true, true
	case "legacy_run":
		// Legacy init.d script is running
		return true, true
	case "offline":
		// Enabled but not running (waiting for dependencies)
		return false, true
	case "maintenance":
		// Enabled but in error state
		return false, true
	case "disabled", "uninitialized", "incomplete":
		// incomplete: the instance is defined only by a profile or another
		// manifest's dependency, has no general/enabled, and svcadm refuses to
		// enable or disable it until the package that delivers it is installed
		return false, false
	default:
		// Unknown state, assume not running
		return false, false
	}
}

// smfStateToServiceState maps SMF state to the generic ServiceState
func smfStateToServiceState(state string) State {
	switch normalizeSmfState(state) {
	case "online", "degraded", "legacy_run":
		return ServiceRunning
	case "offline", "disabled", "maintenance", "incomplete", "uninitialized":
		return ServiceStopped
	default:
		return ServiceUnknown
	}
}

// ParseSvcprop parses the output of `svcprop <FMRI>` for a single FMRI. Each
// property is one record of space-separated words: the designator
// (property group and property name joined by a slash, "config/local_only"),
// the type, then one word per value. svcprop escapes the Bourne shell
// metacharacters of a string value with a backslash, including space,
// newline and backslash itself, and prints an empty string as "". A record
// therefore ends at an unescaped newline, and an escaped newline continues
// the value. Values are unescaped and joined by single spaces; a property
// with no values prints its type and a trailing space, and maps to an empty
// string.
func ParseSvcprop(out string) (map[string]string, error) {
	res := map[string]string{}

	var record []string
	var word strings.Builder
	inWord, escaped := false, false
	// raw holds the word as printed, to tell the empty-string marker ""
	// from an escaped \"\"
	var raw strings.Builder

	endWord := func() {
		if !inWord {
			return
		}
		if raw.String() == `""` {
			record = append(record, "")
		} else {
			record = append(record, word.String())
		}
		word.Reset()
		raw.Reset()
		inWord = false
	}
	endRecord := func() error {
		endWord()
		defer func() { record = record[:0] }()
		switch len(record) {
		case 0:
			return nil
		case 1:
			return fmt.Errorf("svcprop record %q has no type", record[0])
		}
		res[record[0]] = strings.Join(record[2:], " ")
		return nil
	}

	for _, r := range out {
		switch {
		case escaped:
			word.WriteRune(r)
			raw.WriteRune(r)
			escaped = false
		case r == '\\':
			inWord, escaped = true, true
			raw.WriteRune(r)
		case r == ' ':
			endWord()
		case r == '\n':
			if err := endRecord(); err != nil {
				return nil, err
			}
		default:
			inWord = true
			word.WriteRune(r)
			raw.WriteRune(r)
		}
	}
	if escaped {
		return nil, errors.New("svcprop output ends in an escape")
	}
	if err := endRecord(); err != nil {
		return nil, err
	}
	return res, nil
}
