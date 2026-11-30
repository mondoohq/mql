// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// infSection returns a section of a secedit export in testdata, in file order.
func infSection(t *testing.T, file, name string) []string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + file)
	require.NoError(t, err)
	var lines []string
	in := false
	for l := range strings.SplitSeq(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(l, "[") {
			in = l == "["+name+"]"
			continue
		}
		if in && l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

func TestRenderSystemAccessMatchesSecedit(t *testing.T) {
	// Windows Server 2022 defaults: no lockout, password expiry 42 days.
	ws2022 := SecpolSystemAccess{
		MaxPasswordAge:     42 * 86400,
		ForceLogoff:        timeqForever,
		PasswordProperties: domainPasswordComplex,
		Accounts: SecpolAccounts{
			AdministratorName: "Administrator", AdminEnabled: true,
			GuestName: "Guest",
		},
	}
	assert.Equal(t, infSection(t, "secpol-ws2022.inf", "System Access"), RenderSystemAccess(ws2022))

	// Windows Server 2025 with account lockout: the window, the duration and
	// administrator lockout appear.
	ws2025 := ws2022
	ws2025.LockoutThreshold = 10
	ws2025.LockoutObservationWindow = 10 * 60
	ws2025.LockoutDuration = 10 * 60
	ws2025.PasswordProperties |= domainLockoutAdmins
	assert.Equal(t, infSection(t, "secpol-ws2025.inf", "System Access"), RenderSystemAccess(ws2025))
}

func TestRenderSystemAccessNever(t *testing.T) {
	lines := RenderSystemAccess(SecpolSystemAccess{
		MaxPasswordAge: timeqForever, LockoutThreshold: 3, LockoutDuration: timeqForever,
		ForceLogoff: 0, PasswordProperties: domainPasswordStoreClear | domainPasswordNoAnonChange,
		AnonymousNameLookup: true,
	})
	assert.Contains(t, lines, "MaximumPasswordAge = -1")
	assert.Contains(t, lines, "LockoutDuration = -1")
	assert.Contains(t, lines, "ForceLogoffWhenHourExpire = 1")
	assert.Contains(t, lines, "ClearTextPassword = 1")
	assert.Contains(t, lines, "RequireLogonToChangePassword = 1")
	assert.Contains(t, lines, "LSAAnonymousNameLookup = 1")
	assert.Contains(t, lines, "AllowAdministratorLockout = 0")
}

func TestRenderEventAudit(t *testing.T) {
	assert.Equal(t, infSection(t, "secpol-ws2022.inf", "Event Audit"), RenderEventAudit(false, []uint32{3, 3, 3, 3, 3, 3, 3, 3, 3}))

	// POLICY_AUDIT_EVENT_TYPE order differs from secedit's: DetailedTracking
	// (4) is AuditProcessTracking, printed after AuditAccountManage.
	lines := RenderEventAudit(true, []uint32{1, 3, 0, 0, 2, 1, 3, 0, 4 | 1})
	assert.Equal(t, []string{
		"AuditSystemEvents = 1",
		"AuditLogonEvents = 3",
		"AuditObjectAccess = 0",
		"AuditPrivilegeUse = 0",
		"AuditPolicyChange = 1",
		"AuditAccountManage = 3",
		"AuditProcessTracking = 2",
		"AuditDSAccess = 0",
		"AuditAccountLogon = 1",
	}, lines)
}

func TestRenderRegistryValue(t *testing.T) {
	for _, tc := range []struct {
		v    SecpolRegistryValue
		want string
	}{
		{SecpolRegistryValue{Path: `MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\CachedLogonsCount`, Type: regSZ, String: "10"},
			`MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\CachedLogonsCount=1,"10"`},
		{SecpolRegistryValue{Path: `MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeCaption`, Type: regSZ},
			`MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeCaption=1,""`},
		{SecpolRegistryValue{Path: `MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeText`, Type: regMultiSZ},
			`MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeText=7,`},
		{SecpolRegistryValue{Path: `MACHINE\System\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths\Machine`, Type: regMultiSZ,
			Strings: []string{`System\CurrentControlSet\Control\ProductOptions`, `System\CurrentControlSet\Control\Server Applications`, `Software\Microsoft\Windows NT\CurrentVersion`}},
			`MACHINE\System\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths\Machine=7,System\CurrentControlSet\Control\ProductOptions,System\CurrentControlSet\Control\Server Applications,Software\Microsoft\Windows NT\CurrentVersion`},
		{SecpolRegistryValue{Path: `MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin`, Type: regDWORD, Number: 5},
			`MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin=4,5`},
		{SecpolRegistryValue{Path: `MACHINE\System\CurrentControlSet\Control\Lsa\FullPrivilegeAuditing`, Type: regBinary, Binary: []byte{0}},
			`MACHINE\System\CurrentControlSet\Control\Lsa\FullPrivilegeAuditing=3,0`},
	} {
		got, ok := RenderRegistryValue(tc.v)
		require.True(t, ok)
		assert.Equal(t, tc.want, got)
		assert.Contains(t, append(infSection(t, "secpol-ws2022.inf", "Registry Values"), infSection(t, "secpol-ws2025.inf", "Registry Values")...), tc.want)
	}
}

// regData encodes a string as registry data: UTF-16LE, with any NULs in s
// kept as they are.
func regData(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

// The logon notice, measured on Windows Server 2022 Datacenter 10.0.20348.5870
// on 2026-11-30. stored is the raw registry data, read with RegQueryValueEx;
// want is the data of the line `secedit /export` wrote for it, which is also
// the value a scan through PowerShell returned.
func TestLegalNoticeTextMatchesSecedit(t *testing.T) {
	for _, tc := range []struct {
		name       string
		storedType uint32
		stored     string
		want       string
	}{
		// Measured. Rendered with its raw CRLFs, this failed the whole policy
		// with "key-value delimiter not found: Activity is monitored".
		{"three lines", regSZ, "Authorized use only\r\nActivity is monitored\r\nDisconnect now\x00",
			"7,Authorized use only,Activity is monitored,Disconnect now"},
		// Measured. Rendered with its raw CRLF, the notice was cut to its
		// first line and the policy gained a "Contact" entry.
		{"second line has a key-value delimiter", regSZ, "Authorized use only\r\nContact: helpdesk\x00",
			"7,Authorized use only,Contact: helpdesk"},
		// Measured.
		{"comma inside a line", regSZ, "Hello, world\r\nSecond, line\x00", `7,Hello"," world,Second"," line`},
		// Measured.
		{"comma in a single line", regSZ, "Hello, world\x00", `7,Hello"," world`},
		// Measured.
		{"blank line", regSZ, "a\r\n\r\nb\x00", "7,a,,b"},
		// Measured.
		{"trailing line break", regSZ, "a\r\nb\r\n\x00", "7,a,b,"},
		// Measured.
		{"two trailing line breaks", regSZ, "a\r\nb\r\n\r\n\x00", "7,a,b,,"},
		// Measured.
		{"double quotes", regSZ, "say \"hi\" now\r\n\"quoted line\"\x00", `7,say "hi" now,"quoted line"`},
		// Measured.
		{"lines starting with a bracket", regSZ, "[WARNING] authorized only\r\n[second]\x00", "7,[WARNING] authorized only,[second]"},
		// Measured: the data `secedit /configure` stored for
		// `7,Hello"," world,Second line`. It ends in two NULs.
		{"written by secedit, two trailing NULs", regSZ, "Hello, world\r\nSecond line\x00\x00", `7,Hello"," world,Second line`},
		// Measured: an unset notice on a fresh install.
		{"unset", regSZ, "\x00\x00", "7,"},
		// Measured: stored as a real REG_MULTI_SZ, secedit still reads the
		// notice as one string and exports the first string only.
		{"stored as REG_MULTI_SZ", regMultiSZ, "one\x00two\x00\x00", "7,one"},
		// Measured.
		{"stored as REG_MULTI_SZ, comma", regMultiSZ, "one, with comma\x00two\x00\x00", `7,one"," with comma`},
		// Measured.
		{"stored as REG_MULTI_SZ, CRLF inside the first string", regMultiSZ, "one\r\nstill one\x00two\x00\x00", "7,one,still one"},
		// Measured, and deliberately not what secedit writes: it splits on
		// CRLF only, so its export had "7,a" and then a line "b", which no
		// scan could parse. Splitting here keeps the policy readable.
		{"lone LF", regSZ, "a\nb\x00", "7,a,b"},
		// Measured, same as the lone LF.
		{"lone CR", regSZ, "a\rb\x00", "7,a,b"},
		// Synthetic: REG_EXPAND_SZ is handled like REG_SZ; no target showed this.
		{"stored as REG_EXPAND_SZ", regExpandSZ, "a\r\nb\x00", "7,a,b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line, ok := RenderRegistryValue(decodeRegistryValue(legalNoticeTextPath, regMultiSZ, tc.storedType, regData(tc.stored)))
			require.True(t, ok)
			assert.Equal(t, legalNoticeTextPath+"="+tc.want, line)

			p, err := ParseSecpol(strings.NewReader(RenderSecpol(nil, nil, []string{line}, nil)))
			require.NoError(t, err)
			assert.Equal(t, map[string]any{legalNoticeTextPath: tc.want}, p.RegistryValues)
		})
	}
}

func TestDecodeRegistryValue(t *testing.T) {
	const pipes = `MACHINE\System\CurrentControlSet\Services\LanManServer\Parameters\NullSessionPipes`
	for _, tc := range []struct {
		name             string
		path             string
		declared, stored uint32
		data             []byte
		want             SecpolRegistryValue
		line             string
	}{
		// Measured: Windows Server 2022 Datacenter 10.0.20348.5870, 2026-11-30.
		// The notice's rules are its own: any other REG_MULTI_SZ keeps every
		// string, and a comma inside one is written as it is.
		{
			"REG_MULTI_SZ keeps every string and its commas", pipes, regMultiSZ, regMultiSZ, regData("one, comma\x00two\x00\x00"),
			SecpolRegistryValue{Path: pipes, Type: regMultiSZ, Strings: []string{"one, comma", "two"}},
			pipes + "=7,one, comma,two",
		},
		// Measured: same host. secedit writes a line break inside a string of
		// a REG_MULTI_SZ as it is ("7,a" and then a line "b,c").
		{
			"REG_MULTI_SZ is split on NUL only", pipes, regMultiSZ, regMultiSZ, regData("a\r\nb\x00c\x00\x00"),
			SecpolRegistryValue{Path: pipes, Type: regMultiSZ, Strings: []string{"a\r\nb", "c"}},
			pipes + "=7,a\r\nb,c",
		},
		// Synthetic: without a declared type the stored one decides; no
		// target showed this.
		{
			"no declared type uses the stored type", pipes, 0, regSZ, regData("one\x00"),
			SecpolRegistryValue{Path: pipes, Type: regSZ, String: "one"},
			pipes + `=1,"one"`,
		},
		// Synthetic: a string ends at its first NUL; no target showed this.
		{
			"REG_SZ ends at the first NUL", pipes, regSZ, regSZ, regData("one\x00\x00"),
			SecpolRegistryValue{Path: pipes, Type: regSZ, String: "one"},
			pipes + `=1,"one"`,
		},
		// Synthetic: no target showed this.
		{
			"REG_DWORD", pipes, regDWORD, regDWORD, []byte{5, 0, 0, 0},
			SecpolRegistryValue{Path: pipes, Type: regDWORD, Number: 5},
			pipes + "=4,5",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := decodeRegistryValue(tc.path, tc.declared, tc.stored, tc.data)
			assert.Equal(t, tc.want, v)
			line, ok := RenderRegistryValue(v)
			require.True(t, ok)
			assert.Equal(t, tc.line, line)
		})
	}
}

func TestRenderPrivilegeRightsParsesLikeSecedit(t *testing.T) {
	inf := RenderSecpol(nil, nil, nil, RenderPrivilegeRights(map[string][]string{
		"SeBackupPrivilege": {"S-1-5-32-551", "S-1-5-32-544"},
		"SeTcbPrivilege":    {},
		"SeDebugPrivilege":  {"S-1-5-32-544"},
	}))
	p, err := ParseSecpol(strings.NewReader(inf))
	require.NoError(t, err)
	rights, err := p.PrivilegeRightSids(nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{
		"SeBackupPrivilege": []any{"S-1-5-32-544", "S-1-5-32-551"},
		"SeDebugPrivilege":  []any{"S-1-5-32-544"},
	}, rights, "a right without holders is absent, as secedit leaves it out")
}
