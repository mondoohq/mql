// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package local

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers/os/resources/powershell"
)

func TestCommandName(t *testing.T) {
	for _, tc := range []struct {
		program, usercmd, want string
	}{
		{"sh", "rpm -qa --queryformat '%{NAME}'", "rpm"},
		{"/bin/sh", "/usr/bin/dpkg-query -W", "dpkg-query"},
		{"sh", "LANG=C LC_ALL=C rpm -qa", "rpm"},
		{"sh", "for f in /etc/*; do cat $f; done", "shell-script"},
		{"sh", "", "sh"},
		{"bash", "x=1", "x1"},
		{"powershell", "Get-Service | ConvertTo-Json", "powershell/get-service"},
		{"powershell", "$x = 1; $x | ConvertTo-Json", "powershell"},
		{"powershell.exe", powershell.Encode("Get-CimInstance -ClassName Win32_Product | Select-Object Name | ConvertTo-Json"), "powershell/get-ciminstance/win32_product"},
		{"powershell.exe", powershell.Encode("$p = Get-WmiObject -Namespace root\\cimv2 -Query 'SELECT * FROM Win32_QuickFixEngineering'"), "powershell/get-wmiobject/win32_quickfixengineering"},
		{"powershell", `powershell.exe -NoProfile -EncodedCommand !!notbase64`, "powershell"},
		{`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "-EncodedCommand AAAA", "powershell"},
		{"cmd", `C:\Windows\System32\auditpol.exe /get /category:*`, "auditpol"},
		{"/usr/sbin/system_profiler", "", "system_profiler"},
		{"sh", "$(echo hi)", "echo"},
		{"sh", "########", "other"},
	} {
		assert.Equal(t, tc.want, commandName(tc.program, tc.usercmd), "%s %q", tc.program, tc.usercmd)
	}
}
