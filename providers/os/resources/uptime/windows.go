// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package uptime

import (
	"encoding/json"
	"io"
	"time"

	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/powershell"
)

type WindowsUptime struct {
	TotalMilliseconds float64 `json:"TotalMilliseconds"`
}

// ParseWindowsUptime parses the json output of WindowsUptimeCmd.
func ParseWindowsUptime(uptime string) (time.Duration, error) {
	var winUptime WindowsUptime
	err := json.Unmarshal([]byte(uptime), &winUptime)
	if err != nil {
		return 0, err
	}

	milli := winUptime.TotalMilliseconds * float64(time.Millisecond)
	return time.Duration(int64(milli)), nil
}

// WindowsUptimeCmd spells out Get-CimInstance. PowerShell searches every
// installed module to resolve its alias gcim, which took 28 seconds on a
// Windows Server 2022 host with large modules.
const WindowsUptimeCmd = "(Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime | ConvertTo-Json"

type Windows struct {
	conn shared.Connection
}

func (s *Windows) Name() string {
	return "Windows Uptime"
}

func (s *Windows) Duration() (time.Duration, error) {
	cmd, err := s.conn.RunCommand(powershell.Wrap(WindowsUptimeCmd))
	if err != nil {
		return 0, err
	}

	return s.parse(cmd.Stdout)
}

func (s *Windows) parse(r io.Reader) (time.Duration, error) {
	content, err := io.ReadAll(r)
	if err != nil {
		return 0, err
	}
	return ParseWindowsUptime(string(content))
}
