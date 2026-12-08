// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/utils/iox"
)

// launchdSystemDomainCmd prints the launchd system domain. Unlike
// `launchctl list`, whose answer depends on the caller (the system domain
// as root, the caller's own per-user agents otherwise), it lists the system
// services for every user, root or not.
const launchdSystemDomainCmd = "launchctl print system"

// launchdServiceRegex matches one entry of the services block of
// `launchctl print system`: the PID (0 when the job is not running), a status
// column, and the label. The status is "-" for a job that has not exited, a
// signed integer for the last exit (0 for a clean exit, a positive exit code,
// or a negative signal number such as -15 for SIGTERM), or a parenthesized
// marker such as "(pe)" or "(jt)" that macOS 27 prints for running and idle
// jobs alike. Any token is accepted there, so a new marker does not drop the
// job from the list. A trailing carriage return is not part of the label.
var launchdServiceRegex = regexp.MustCompile(`^\s*(\d+)\s+(\S+)\s+(\S.*?)\r?$`)

// ParseLaunchdSystemDomain reads the services block of `launchctl print
// system`. The output holds other blocks (endpoints, subdomains, disabled
// services) with lines of a similar shape, so only the top-level services
// block is read. Output without a services block is an error: it means the
// format changed, not that no service is loaded.
func ParseLaunchdSystemDomain(input io.Reader) ([]*Service, error) {
	scanner := iox.NewLineScanner(input)
	services := []*Service{}
	inBlock := false
	found := false
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if !inBlock {
			if line == "\tservices = {" {
				inBlock = true
				found = true
			}
			continue
		}
		if strings.TrimSpace(line) == "}" {
			inBlock = false
			continue
		}
		m := launchdServiceRegex.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		// the regex admits digits only, so only a pid out of range fails
		// to parse, and leaves Pid at 0
		pid, _ := strconv.ParseInt(m[1], 10, 64)
		services = append(services, &Service{
			Name:      m[3],
			Enabled:   true,
			Installed: true,
			Running:   m[1] != "0",
			Type:      "launchd",
			Pid:       pid,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if !found {
		return nil, errors.New("launchctl print system did not list a services block")
	}
	return services, nil
}

// macOS is using launchd as default service manager
type LaunchDServiceManager struct {
	conn shared.Connection
}

func (s *LaunchDServiceManager) Name() string {
	return "launchd Service Manager"
}

func (s *LaunchDServiceManager) List() ([]*Service, error) {
	c, err := s.conn.RunCommand(launchdSystemDomainCmd)
	if err != nil {
		return nil, err
	}
	if c.ExitStatus != 0 {
		stderr, _ := io.ReadAll(c.Stderr)
		return nil, fmt.Errorf("%s failed (exit %d): %s", launchdSystemDomainCmd, c.ExitStatus, strings.TrimSpace(string(stderr)))
	}
	return ParseLaunchdSystemDomain(c.Stdout)
}

func (s *LaunchDServiceManager) Get(name string) (*Service, error) {
	return getServiceFromList(name, s.List)
}
