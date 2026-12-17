// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package uptime

import (
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/powershell"
	"go.mondoo.com/mql/providers/os/resources/wmiquery"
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
	if shared.WindowsNative(s.conn) {
		done := shared.NativeCall("uptime")
		d, err := nativeWindowsUptime()
		done(err)
		if err == nil {
			return d, nil
		}
		shared.NativeFallback("uptime", err)
		log.Debug().Err(err).Msg("could not read the uptime natively, falling back to PowerShell")
	}
	return s.powershellDuration()
}

// uptimeFromRows returns the time between the LastBootUpTime of a
// Win32_OperatingSystem row and now.
func uptimeFromRows(rows []wmiquery.Row, now time.Time) (time.Duration, error) {
	if len(rows) == 0 {
		return 0, errors.New("Win32_OperatingSystem returned no instance")
	}
	boot, ok := rows[0].Time("LastBootUpTime")
	if !ok {
		return 0, errors.New("Win32_OperatingSystem reported no LastBootUpTime")
	}
	return now.Sub(boot), nil
}

func (s *Windows) powershellDuration() (time.Duration, error) {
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
