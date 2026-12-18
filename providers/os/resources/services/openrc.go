// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"bufio"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

type OpenrcServiceManager struct {
	conn shared.Connection
}

func (s *OpenrcServiceManager) Name() string {
	return "OpenRC Init Service Manager"
}

func (s *OpenrcServiceManager) List() ([]*Service, error) {
	services, err := s.listWithoutDescriptions()
	if err != nil {
		return nil, err
	}
	descriptions, ok := s.grepDescriptions()
	for _, svc := range services {
		if ok {
			svc.Description = descriptions[svc.Path]
		} else {
			svc.Description = readOpenRCDescription(s.conn.FileSystem(), svc.Path)
		}
	}
	return services, nil
}

// grepDescriptions reads the description of every init script with one
// command instead of one file read per script, which costs a round trip each
// over SSH. ok is false when the command could not run, so the caller reads
// the files instead.
func (s *OpenrcServiceManager) grepDescriptions() (map[string]string, bool) {
	if !s.conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil, false
	}
	cmd, err := s.conn.RunCommand(openrcDescriptionGrep)
	// grep exits 1 when no script has a description
	if err != nil || (cmd.ExitStatus != 0 && cmd.ExitStatus != 1) {
		return nil, false
	}
	return parseOpenRCDescriptionGrep(cmd.Stdout), true
}

const openrcDescriptionGrep = "grep -H '^[[:space:]]*description=' /etc/init.d/*"

// parseOpenRCDescriptionGrep reads `grep -H` output (path:line) into init
// script path -> description, keeping the first assignment of each script.
func parseOpenRCDescriptionGrep(r io.Reader) map[string]string {
	res := map[string]string{}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		file, line, found := strings.Cut(scanner.Text(), ":")
		if !found {
			continue
		}
		if _, seen := res[file]; seen {
			continue
		}
		if v, ok := openrcDescriptionValue(line); ok {
			res[file] = v
		}
	}
	return res
}

func (s *OpenrcServiceManager) listWithoutDescriptions() ([]*Service, error) {
	const iniddPath = "/etc/init.d"
	// retrieve service list by retrieving all files
	var services []*Service

	// Without /etc/init.d there are no OpenRC services to list. That is the
	// normal state of a minimal Alpine container, which ships no init system,
	// and it matches what the systemd manager returns when systemd is absent:
	// an empty list, not an error.
	ok, err := afero.Exists(s.conn.FileSystem(), iniddPath)
	if err != nil {
		return nil, err
	}
	if !ok {
		return services, nil
	}

	f, err := s.conn.FileSystem().Open(iniddPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	files, err := f.Readdir(-1)
	if err != nil {
		return nil, err
	}

	// retrieve service status from running systems
	serviceStatusMap := map[string]bool{}
	if s.conn.Capabilities().Has(shared.Capability_RunCommand) {
		// check if the rc-status command exits, if not no service is running
		cmd, err := s.conn.RunCommand("which rc-status")
		if err != nil {
			return nil, err
		}

		// if the rc-status command is installed
		cmdOut, _ := io.ReadAll(cmd.Stdout)
		if string(cmdOut) != "" {
			cmd, err := s.conn.RunCommand("rc-status -s")
			if err != nil {
				return nil, err
			}

			serviceStatusMap, err = ParseOpenRCServiceStatus(cmd.Stdout)
			if err != nil {
				return nil, err
			}
		}
	}

	// check for services in runlevel
	runlevel, err := determineOpenRcRunlevel(s.conn.FileSystem())
	if err != nil {
		return nil, err
	}

	// build up service objects
	for i := range files {
		serviceFile := files[i]
		name := serviceFile.Name()
		services = append(services, &Service{
			Name:      name,
			Enabled:   runlevel[name], // read status from rc
			Installed: true,
			Running:   serviceStatusMap[name], // read from status from rc-status command
			Type:      "openrc",
			Path:      path.Join(iniddPath, name),
		})
	}

	return services, nil
}

func (s *OpenrcServiceManager) Get(name string) (*Service, error) {
	svc, err := getServiceFromList(name, s.listWithoutDescriptions)
	if err != nil {
		return nil, err
	}
	svc.Description = readOpenRCDescription(s.conn.FileSystem(), svc.Path)
	return svc, nil
}

// openrcStatusLine matches one service line of `rc-status`. The bracket holds
// the state word, followed for supervise-daemon services by the uptime and
// the respawn count: `[  started 00:00:05 (0) ]`.
var openrcStatusLine = regexp.MustCompile(`^\s*(\S+)\s+\[\s*([a-z]+)\b[^\]]*\]\s*$`)

// ParseOpenRCServiceStatus reads `rc-status` output into service name ->
// running. Only `started` is running. `starting` and `stopping` are
// transitions, `inactive` means the service started without its daemon
// coming up (a network interface waiting for carrier), and `crashed` means
// the daemon died, so none of them count as running.
func ParseOpenRCServiceStatus(input io.Reader) (map[string]bool, error) {
	status := map[string]bool{}

	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		m := openrcStatusLine.FindStringSubmatch(scanner.Text())
		if m == nil {
			continue
		}
		switch m[2] {
		case "started":
			status[m[1]] = true
		case "stopped", "starting", "stopping", "inactive", "crashed":
			status[m[1]] = false
		}
	}
	return status, scanner.Err()
}

var openrcDescriptionLine = regexp.MustCompile(`^\s*description=(.*)$`)

// readOpenRCDescription returns the description= assignment of an OpenRC
// init script, the text `rc-service <name> describe` prints, with variables
// left unexpanded. A script without one, or one that cannot be read, has no
// description; that is not a reason to fail the whole service list.
func readOpenRCDescription(fs afero.Fs, scriptPath string) string {
	f, err := fs.Open(scriptPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	return parseOpenRCDescription(io.LimitReader(f, 1<<20))
}

func parseOpenRCDescription(r io.Reader) string {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		if v, ok := openrcDescriptionValue(scanner.Text()); ok {
			return v
		}
	}
	return ""
}

// openrcDescriptionValue returns the value of a description= line with one
// layer of matching quotes removed.
func openrcDescriptionValue(line string) (string, bool) {
	m := openrcDescriptionLine.FindStringSubmatch(line)
	if m == nil {
		return "", false
	}
	v := strings.TrimSpace(m[1])
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	return v, true
}

// openrcBootRunlevels are the runlevels OpenRC walks through on boot:
// sysinit, then boot, then default. A service in any of them starts at boot.
// shutdown (and nonetwork, or a custom runlevel nothing switches to) does not.
var openrcBootRunlevels = []string{"sysinit", "boot", "default"}

// determineOpenRcRunlevel returns the services that start at boot: members of
// the boot runlevels, including runlevels stacked into them (a directory
// inside a runlevel directory, as `rc-update -s add <runlevel> default`
// creates, named after the runlevel it stacks).
func determineOpenRcRunlevel(fs afero.Fs) (map[string]bool, error) {
	activated := map[string]bool{}
	const runlevelRoot = "/etc/runlevels/"

	ok, err := afero.Exists(fs, runlevelRoot)
	if err != nil {
		return nil, err
	}
	if !ok {
		return activated, nil
	}

	rootF, err := fs.Open(runlevelRoot)
	if err != nil {
		return nil, err
	}
	levelNames, err := rootF.Readdirnames(-1)
	rootF.Close()
	if err != nil {
		return nil, err
	}
	isLevel := map[string]bool{}
	for _, name := range levelNames {
		isLevel[name] = true
	}

	visited := map[string]bool{}
	var walk func(level string) error
	walk = func(level string) error {
		if visited[level] || !isLevel[level] {
			return nil
		}
		visited[level] = true

		levelDir := path.Join(runlevelRoot, level)
		levelF, err := fs.Open(levelDir)
		if err != nil {
			return err
		}
		entries, err := levelF.Readdirnames(-1)
		levelF.Close()
		if err != nil {
			return err
		}

		for _, entry := range entries {
			if isLevel[entry] {
				if err := walk(entry); err != nil {
					return err
				}
				continue
			}
			activated[entry] = true
		}
		return nil
	}

	for _, level := range openrcBootRunlevels {
		if err := walk(level); err != nil {
			return nil, err
		}
	}
	return activated, nil
}
