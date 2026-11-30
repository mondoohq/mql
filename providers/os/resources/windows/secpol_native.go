// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// The native secpol reads the local security policy through the APIs secedit
// itself uses (SAM, LSA, NetUserModals, the registry) and renders the same INF
// text `secedit /export` writes. ParseSecpol then reads it like the PowerShell
// output, so both paths share one parser and every quirk of it.

// timeqForever is TIMEQ_FOREVER: a NetUserModals duration without limit.
const timeqForever = 0xFFFFFFFF

// SAM domain password properties (MS-SAMR 2.2.1.8).
const (
	domainPasswordComplex      = 0x01
	domainPasswordNoAnonChange = 0x02
	domainLockoutAdmins        = 0x08
	domainPasswordStoreClear   = 0x10
)

// SecpolAccounts is what [System Access] reports about accounts.
type SecpolAccounts struct {
	// AdministratorName and GuestName are the names of the accounts with RID
	// 500 and 501 of the account domain.
	AdministratorName string
	GuestName         string
	AdminEnabled      bool
	GuestEnabled      bool
}

// SecpolSystemAccess holds the raw values [System Access] is made of.
type SecpolSystemAccess struct {
	// USER_MODALS_INFO_0, in seconds
	MinPasswordLen     uint32
	MaxPasswordAge     uint32
	MinPasswordAge     uint32
	ForceLogoff        uint32
	PasswordHistoryLen uint32
	// USER_MODALS_INFO_3, in seconds
	LockoutDuration          uint32
	LockoutObservationWindow uint32
	LockoutThreshold         uint32
	// DOMAIN_PASSWORD_INFORMATION.PasswordProperties
	PasswordProperties uint32
	// anonymous SID/name translation: the LSA policy object's DACL grants
	// ANONYMOUS LOGON POLICY_LOOKUP_NAMES
	AnonymousNameLookup bool
	Accounts            SecpolAccounts
}

// RenderSystemAccess writes [System Access] in secedit's order and format.
func RenderSystemAccess(sa SecpolSystemAccess) []string {
	// Ages and durations are truncated to whole days or minutes, as secedit
	// writes them: a minimum age of one hour is "0".
	lines := []string{
		"MinimumPasswordAge = " + strconv.FormatUint(uint64(sa.MinPasswordAge/86400), 10),
		"MaximumPasswordAge = " + daysOrUnlimited(sa.MaxPasswordAge, 86400),
		"MinimumPasswordLength = " + strconv.FormatUint(uint64(sa.MinPasswordLen), 10),
		"PasswordComplexity = " + flag(sa.PasswordProperties&domainPasswordComplex != 0),
		"PasswordHistorySize = " + strconv.FormatUint(uint64(sa.PasswordHistoryLen), 10),
		"LockoutBadCount = " + strconv.FormatUint(uint64(sa.LockoutThreshold), 10),
	}
	// secedit omits the lockout window and duration while lockout is off.
	if sa.LockoutThreshold > 0 {
		lines = append(lines,
			"ResetLockoutCount = "+strconv.FormatUint(uint64(sa.LockoutObservationWindow/60), 10),
			"LockoutDuration = "+daysOrUnlimited(sa.LockoutDuration, 60),
			// Windows added this policy to every supported release with the
			// October 2022 updates; secedit lists it with the lockout settings.
			"AllowAdministratorLockout = "+flag(sa.PasswordProperties&domainLockoutAdmins != 0),
		)
	}
	lines = append(lines,
		"RequireLogonToChangePassword = "+flag(sa.PasswordProperties&domainPasswordNoAnonChange != 0),
		"ForceLogoffWhenHourExpire = "+flag(sa.ForceLogoff != timeqForever),
		`NewAdministratorName = "`+sa.Accounts.AdministratorName+`"`,
		`NewGuestName = "`+sa.Accounts.GuestName+`"`,
		"ClearTextPassword = "+flag(sa.PasswordProperties&domainPasswordStoreClear != 0),
		"LSAAnonymousNameLookup = "+flag(sa.AnonymousNameLookup),
		"EnableAdminAccount = "+flag(sa.Accounts.AdminEnabled),
		"EnableGuestAccount = "+flag(sa.Accounts.GuestEnabled),
	)
	return lines
}

// daysOrUnlimited converts seconds into the unit (a day or a minute), with -1
// for TIMEQ_FOREVER, as secedit reports "never".
func daysOrUnlimited(seconds uint32, unit uint32) string {
	if seconds == timeqForever {
		return "-1"
	}
	return strconv.FormatUint(uint64(seconds/unit), 10)
}

func flag(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// Audit event options (POLICY_AUDIT_EVENT_*).
const (
	auditEventSuccess = 0x1
	auditEventFailure = 0x2
)

// eventAuditNames are the [Event Audit] keys, in POLICY_AUDIT_EVENT_TYPE order.
var eventAuditNames = []string{
	"AuditSystemEvents",
	"AuditLogonEvents",
	"AuditObjectAccess",
	"AuditPrivilegeUse",
	"AuditProcessTracking",
	"AuditPolicyChange",
	"AuditAccountManage",
	"AuditDSAccess",
	"AuditAccountLogon",
}

// eventAuditOrder is secedit's order of the [Event Audit] keys.
var eventAuditOrder = []string{
	"AuditSystemEvents",
	"AuditLogonEvents",
	"AuditObjectAccess",
	"AuditPrivilegeUse",
	"AuditPolicyChange",
	"AuditAccountManage",
	"AuditProcessTracking",
	"AuditDSAccess",
	"AuditAccountLogon",
}

// RenderEventAudit writes [Event Audit] from POLICY_AUDIT_EVENTS_INFO: the
// options per category in POLICY_AUDIT_EVENT_TYPE order, all 0 while auditing
// is off. 1 is success, 2 failure, 3 both.
func RenderEventAudit(auditingMode bool, options []uint32) []string {
	values := map[string]uint32{}
	for i, name := range eventAuditNames {
		if auditingMode && i < len(options) {
			values[name] = options[i] & (auditEventSuccess | auditEventFailure)
		}
	}
	lines := make([]string, 0, len(eventAuditOrder))
	for _, name := range eventAuditOrder {
		lines = append(lines, name+" = "+strconv.FormatUint(uint64(values[name]), 10))
	}
	return lines
}

// Registry value types, as secedit writes them.
const (
	regSZ       = 1
	regExpandSZ = 2
	regBinary   = 3
	regDWORD    = 4
	regMultiSZ  = 7
)

// SecpolRegistryValue is one value of [Registry Values]: its path as secedit
// writes it (MACHINE\...) and what the registry holds.
type SecpolRegistryValue struct {
	Path    string
	Type    uint32
	String  string
	Strings []string
	Number  uint64
	Binary  []byte
}

// legalNoticeTextPath is the logon notice ("Interactive logon: Message text
// for users attempting to log on"). Windows stores it as one REG_SZ with CRLF
// between its lines; secedit declares it REG_MULTI_SZ and has its own rules for
// it, which decodeRegistryValue and RenderRegistryValue follow.
const legalNoticeTextPath = `MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeText`

func isLegalNoticeText(path string) bool {
	return strings.EqualFold(path, legalNoticeTextPath)
}

// decodeRegistryValue interprets raw registry data as secedit exports it: in
// the declared type of its Reg Values entry, or in the stored type when the
// entry declares none (0).
//
// The logon notice is the exception. Whatever string type it is stored as,
// secedit reads it as one string, up to the first NUL, and exports one entry
// per line of it. Every other REG_MULTI_SZ is split on its NUL separators only.
func decodeRegistryValue(path string, declared, stored uint32, buf []byte) SecpolRegistryValue {
	if declared == 0 {
		declared = stored
	}
	v := SecpolRegistryValue{Path: path, Type: declared}
	switch declared {
	case regSZ, regExpandSZ:
		v.String = utf16String(utf16Of(buf))
	case regMultiSZ:
		u := utf16Of(buf)
		if isLegalNoticeText(path) && (stored == regSZ || stored == regExpandSZ || stored == regMultiSZ) {
			v.Strings = splitLines(utf16String(u))
			break
		}
		for len(u) > 0 {
			i := 0
			for i < len(u) && u[i] != 0 {
				i++
			}
			if i == 0 {
				break
			}
			v.Strings = append(v.Strings, string(utf16.Decode(u[:i])))
			if i == len(u) {
				break
			}
			u = u[i+1:]
		}
	case regDWORD:
		var b [4]byte
		copy(b[:], buf)
		v.Number = uint64(binary.LittleEndian.Uint32(b[:]))
	case regBinary:
		v.Binary = buf
	}
	return v
}

// splitLines splits a string on its line breaks. An empty string has no
// lines; a blank line or a trailing line break gives an empty entry, as in
// secedit's export. secedit itself splits on CRLF only and writes a lone LF or
// CR into the export as it is, which breaks the line there. Splitting on those
// too keeps the export parseable.
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(lineBreaks.Replace(s), "\n")
}

var lineBreaks = strings.NewReplacer("\r\n", "\n", "\r", "\n")

func utf16Of(buf []byte) []uint16 {
	u := make([]uint16, len(buf)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(buf[2*i:])
	}
	return u
}

// utf16String decodes a string up to its first NUL, so the terminator and
// anything after it (a second NUL, as secedit /configure leaves) is dropped.
func utf16String(u []uint16) string {
	for i, c := range u {
		if c == 0 {
			u = u[:i]
			break
		}
	}
	return string(utf16.Decode(u))
}

// RenderRegistryValue writes one [Registry Values] line: <path>=<type>,<data>.
func RenderRegistryValue(v SecpolRegistryValue) (string, bool) {
	var data string
	switch v.Type {
	case regSZ, regExpandSZ:
		data = `"` + v.String + `"`
	case regMultiSZ:
		stringsOf := v.Strings
		if isLegalNoticeText(v.Path) {
			// secedit writes a comma inside a line of the notice as ",", to
			// tell it from the commas between the lines
			stringsOf = make([]string, len(v.Strings))
			for i, line := range v.Strings {
				stringsOf[i] = strings.ReplaceAll(line, ",", `","`)
			}
		}
		data = strings.Join(stringsOf, ",")
	case regDWORD:
		data = strconv.FormatUint(v.Number, 10)
	case regBinary:
		parts := make([]string, len(v.Binary))
		for i, b := range v.Binary {
			parts[i] = strconv.Itoa(int(b))
		}
		data = strings.Join(parts, ",")
	default:
		return "", false
	}
	return fmt.Sprintf("%s=%d,%s", v.Path, v.Type, data), true
}

// RenderPrivilegeRights writes [Privilege Rights]: each right that has holders,
// with its SIDs as secedit writes them (*S-1-...). A right nobody holds is not
// listed, as secedit leaves it out.
func RenderPrivilegeRights(rights map[string][]string) []string {
	names := make([]string, 0, len(rights))
	for name, sids := range rights {
		if len(sids) > 0 {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	lines := make([]string, 0, len(names))
	for _, name := range names {
		sids := make([]string, len(rights[name]))
		for i, sid := range rights[name] {
			sids[i] = "*" + sid
		}
		lines = append(lines, name+" = "+strings.Join(sids, ","))
	}
	return lines
}

// RenderSecpol writes a secedit export from its sections.
func RenderSecpol(systemAccess, eventAudit, registryValues, privilegeRights []string) string {
	var b strings.Builder
	b.WriteString("[Unicode]\nUnicode=yes\n")
	b.WriteString("[System Access]\n")
	for _, l := range systemAccess {
		b.WriteString(l + "\n")
	}
	b.WriteString("[Event Audit]\n")
	for _, l := range eventAudit {
		b.WriteString(l + "\n")
	}
	b.WriteString("[Registry Values]\n")
	for _, l := range registryValues {
		b.WriteString(l + "\n")
	}
	b.WriteString("[Privilege Rights]\n")
	for _, l := range privilegeRights {
		b.WriteString(l + "\n")
	}
	b.WriteString("[Version]\nsignature=\"$CHICAGO$\"\nRevision=1\n")
	return b.String()
}
