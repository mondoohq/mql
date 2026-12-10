// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseAuditFlags(t *testing.T) {
	// Measured: Solaris 11.4.86, OCI, 2026-12-07. auditconfig -getflags and
	// -getnaflags as root; configured comes first.
	s, err := ParseAuditFlags("configured user default audit flags = sstore,ua(0x200079000,0x200079000)\nactive user default audit flags = sstore,ua(0x200079000,0x200079000)\n")
	require.NoError(t, err)
	assert.Equal(t, []string{"sstore", "ua"}, s.Active)
	assert.Equal(t, []string{"sstore", "ua"}, s.Configured)
	assert.Equal(t, uint64(0x200079000), s.ActiveSuccess, "masks wider than 32 bits")
	assert.Equal(t, uint64(0x200079000), s.ActiveFailure)
	assert.Equal(t, uint64(0x200079000), s.ConfiguredSuccess)
	assert.Equal(t, uint64(0x200079000), s.ConfiguredFailure)

	s, err = ParseAuditFlags("configured non-attributable audit flags = lo(0x1000,0x1000)\nactive non-attributable audit flags = lo(0x1000,0x1000)\n")
	require.NoError(t, err)
	assert.Equal(t, []string{"lo"}, s.Active)
	assert.Equal(t, uint64(0x1000), s.ActiveSuccess)
	assert.Equal(t, uint64(0x1000), s.ActiveFailure)

	// Synthetic: the auditconfig -getflags example of "Displaying the
	// Default Class for Events", Managing Auditing in Oracle Solaris 11.4,
	// with a configured value changed so the two differ; no target showed this.
	out := `active user default audit flags = lo,ps,-fw(0x101002,0x101002)
configured user default audit flags = sstore(0x1000,0x1000)
`
	s, err = ParseAuditFlags(out)
	require.NoError(t, err)
	assert.Equal(t, []string{"lo", "ps", "-fw"}, s.Active)
	assert.Equal(t, []string{"sstore"}, s.Configured)
	assert.Equal(t, uint64(0x101002), s.ActiveSuccess)
	assert.Equal(t, uint64(0x1000), s.ConfiguredFailure)

	// Measured: Solaris 11.4.86, OCI, 2026-12-10, auditconfig -getflags as
	// root after auditconfig -setflags lo,-fw. Success and failure masks differ.
	s, err = ParseAuditFlags("configured user default audit flags = lo,-fw(0x1000,0x1002)\nactive user default audit flags = lo,-fw(0x1000,0x1002)\n")
	require.NoError(t, err)
	assert.Equal(t, []string{"lo", "-fw"}, s.Active)
	assert.Equal(t, uint64(0x1000), s.ActiveSuccess)
	assert.Equal(t, uint64(0x1002), s.ActiveFailure)
	assert.Equal(t, uint64(0x1000), s.ConfiguredSuccess)
	assert.Equal(t, uint64(0x1002), s.ConfiguredFailure)

	// Synthetic: no class preselected; no target showed this.
	s, err = ParseAuditFlags("active user default audit flags = no(0x0,0x0)\nconfigured user default audit flags = no(0x0,0x0)\n")
	require.NoError(t, err)
	assert.Equal(t, []string{"no"}, s.Configured)
	assert.Zero(t, s.ConfiguredSuccess)
	assert.Zero(t, s.ConfiguredFailure)

	// Synthetic: the auditconfig -getnaflags example of the same guide.
	out = `active non-attributable audit flags = lo(0x1000,0x1000)
configured non-attributable audit flags = lo(0x1000,0x1000)
`
	s, err = ParseAuditFlags(out)
	require.NoError(t, err)
	assert.Equal(t, []string{"lo"}, s.Active)
	assert.Equal(t, []string{"lo"}, s.Configured)

	_, err = ParseAuditFlags("auditconfig: something went wrong\n")
	assert.Error(t, err, "output without both values is malformed")

	// Synthetic: malformed masks; no target showed this.
	for _, v := range []string{"lo", "lo(0x1000)", "lo(1000,1000)", "lo(0xzz,0x1000)", "lo(0x1000,0x10000000000000000)"} {
		_, err = ParseAuditFlags("active user default audit flags = " + v + "\nconfigured user default audit flags = lo(0x1000,0x1000)\n")
		assert.Error(t, err, v)
	}
}

func TestParseAuditClass(t *testing.T) {
	// Measured: Solaris 11.4.86, OCI, 2026-12-10. /etc/security/audit_class.system
	// as shipped (2543 bytes), comment header included.
	classes, err := ParseAuditClass(readFixture(t, "audit_class.system"))
	require.NoError(t, err)
	require.Len(t, classes, 35)
	assert.Equal(t, AuditClass{Name: "no", Mask: 0, Description: "invalid class"}, classes[0])
	assert.Equal(t, AuditClass{Name: "lo", Mask: 0x1000, Description: "login or logout"}, classes[13])
	assert.Equal(t, AuditClass{Name: "sstore", Mask: 0x200039000, Description: "sstored preselection (meta-class)"}, classes[31])
	assert.Equal(t, AuditClass{Name: "all", Mask: 0xffffffffffffffff, Description: "all classes (meta-class)"}, classes[34])

	// Measured: the same host, /etc/security/audit_class (752 bytes), which
	// holds only comments.
	classes, err = ParseAuditClass(readFixture(t, "audit_class"))
	require.NoError(t, err)
	assert.Empty(t, classes)

	// Synthetic: the site-local class of Example 1 in audit_class(5), Oracle
	// Solaris 11.4, with surrounding whitespace and a colon in the
	// description; no target showed this.
	classes, err = ParseAuditClass("  0x0100000000000000:pf:profile command: local \n\n")
	require.NoError(t, err)
	assert.Equal(t, []AuditClass{{Name: "pf", Mask: 0x0100000000000000, Description: "profile command: local"}}, classes)

	// Synthetic: malformed entries; no target showed this.
	for _, v := range []string{"0x1000", "0x1000::login", "1000:lo:login", "0xgg:lo:login"} {
		_, err = ParseAuditClass(v + "\n")
		assert.Error(t, err, v)
	}
}

func TestMergeAuditClasses(t *testing.T) {
	// Synthetic: an administrator redefining a meta-class in
	// /etc/security/audit_class, which the audit system searches first; no
	// target showed this.
	local := []AuditClass{{Name: "sstore", Mask: 0x1000}, {Name: "pf", Mask: 0x0100000000000000}}
	system := []AuditClass{{Name: "lo", Mask: 0x1000}, {Name: "sstore", Mask: 0x200031000}}
	merged := MergeAuditClasses(local, system)
	assert.Equal(t, []AuditClass{{Name: "sstore", Mask: 0x1000}, {Name: "pf", Mask: 0x0100000000000000}, {Name: "lo", Mask: 0x1000}}, merged)
	assert.Equal(t, []string{"lo", "sstore"}, AuditClassesInMask(merged, 0x1000))
}

func TestAuditClassesInMask(t *testing.T) {
	// Measured: Solaris 11.4.86, OCI, 2026-12-10. Both class files of the
	// host, merged in search order.
	local, err := ParseAuditClass(readFixture(t, "audit_class"))
	require.NoError(t, err)
	system, err := ParseAuditClass(readFixture(t, "audit_class.system"))
	require.NoError(t, err)
	classes := MergeAuditClasses(local, system)

	// Measured: the same host, auditconfig -getflags
	// sstore,ua(0x200079000,0x200079000). cusa (0x200075080) is absent: its
	// ft and ap bits are not set; ad needs aa.
	assert.Equal(t, []string{"am", "as", "cy", "lo", "pe", "ss", "sstore", "ua"}, AuditClassesInMask(classes, 0x200079000))

	// Measured: the same host, auditconfig -getnaflags lo(0x1000,0x1000).
	assert.Equal(t, []string{"lo"}, AuditClassesInMask(classes, 0x1000))

	// Measured: the same host after auditconfig -setflags lo,-fw, masks
	// (0x1000,0x1002); the live scan read the same lists.
	assert.Equal(t, []string{"lo"}, AuditClassesInMask(classes, 0x1000))
	assert.Equal(t, []string{"fw", "lo"}, AuditClassesInMask(classes, 0x1002))

	// Synthetic: a meta-class needs all of its bits, and no is never listed;
	// no target showed this.
	assert.Equal(t, []string{"ps"}, AuditClassesInMask(classes, 0x100000))
	assert.Equal(t, []string{"pc", "pm", "ps"}, AuditClassesInMask(classes, 0x300000))
	assert.Equal(t, []string{}, AuditClassesInMask(classes, 0))
	assert.Len(t, AuditClassesInMask(classes, 0xffffffffffffffff), 34, "every class but no")
}

func TestParseAuditPolicy(t *testing.T) {
	// Measured: Solaris 11.4.86, OCI, 2026-12-07. auditconfig -getpolicy as root.
	m, err := ParseAuditPolicy("configured audit policies = argv,cnt,group,seq,zonename\nactive audit policies = argv,cnt,group,seq,zonename\n")
	require.NoError(t, err)
	assert.Equal(t, []string{"argv", "cnt", "group", "seq", "zonename"}, m.Active)

	// Synthetic: the auditconfig -getpolicy example of "Displaying the
	// Default Audit Policy", Managing Auditing in Oracle Solaris 11.4, with
	// the active value changed; no target showed this.
	out := `configured audit policies = cnt
active audit policies = ahlt,argv,cnt
`
	s, err := ParseAuditPolicy(out)
	require.NoError(t, err)
	assert.Equal(t, []string{"cnt"}, s.Configured)
	assert.Equal(t, []string{"ahlt", "argv", "cnt"}, s.Active)

	// Synthetic: no policy set.
	s, err = ParseAuditPolicy("configured audit policies = none\nactive audit policies = none\n")
	require.NoError(t, err)
	assert.Equal(t, []string{}, s.Active)
	assert.Equal(t, []string{}, s.Configured)
}

func TestParseAuditCondition(t *testing.T) {
	// Measured: Solaris 11.4.86, OCI, 2026-12-07. auditconfig -getcond as
	// root, the same line the Managing Auditing guide shows.
	c, err := ParseAuditCondition("audit condition = auditing\n")
	require.NoError(t, err)
	assert.Equal(t, "auditing", c)

	_, err = ParseAuditCondition("")
	assert.Error(t, err)
}

func TestParseAuditPluginsMeasured(t *testing.T) {
	// Measured: Solaris 11.4.86, OCI, 2026-12-07. auditconfig -getplugin as
	// root: active plugins carry "(active)", attributes are tab-indented and
	// have no trailing semicolon, unlike the guide's example.
	plugins, err := ParseAuditPlugins(readFixture(t, "auditconfig-getplugin.txt"))
	require.NoError(t, err)
	require.Len(t, plugins, 4)
	assert.Equal(t, "audit_binfile", plugins[0].Name)
	assert.True(t, plugins[0].Active)
	assert.Equal(t, map[string]string{"p_age": "7d", "p_dir": "/var/audit", "p_flags": "all", "p_fsize": "1G", "p_minfree": "1"}, plugins[0].Attributes)
	assert.Equal(t, "audit_remote", plugins[1].Name)
	assert.False(t, plugins[1].Active)
	assert.Equal(t, "", plugins[1].Attributes["p_hosts"])
	assert.Equal(t, "audit_sstore", plugins[2].Name)
	assert.True(t, plugins[2].Active)
	assert.Equal(t, "audit_syslog", plugins[3].Name)
	assert.False(t, plugins[3].Active)
	assert.Equal(t, "1800", plugins[3].Attributes["p_cache_ttl"])
}

func TestParseAuditPlugins(t *testing.T) {
	// Synthetic: the auditconfig -getplugin example of "Displaying the
	// Default Audit Plugins", Managing Auditing in Oracle Solaris 11.4; no
	// target showed this.
	out := `Plugin: audit_binfile
Attributes: p_age=0h;p_dir=/var/audit;p_fsize=4M;p_minfree=1;

Plugin: audit_syslog (inactive)
Attributes: p_flags=;

Plugin: audit_remote (inactive)
Attributes: p_hosts=;p_retries=3;p_timeout=5;
`
	plugins, err := ParseAuditPlugins(out)
	require.NoError(t, err)
	require.Len(t, plugins, 3)

	assert.Equal(t, "audit_binfile", plugins[0].Name)
	assert.True(t, plugins[0].Active, "a plugin without (inactive) is active")
	assert.Equal(t, map[string]string{"p_age": "0h", "p_dir": "/var/audit", "p_fsize": "4M", "p_minfree": "1"}, plugins[0].Attributes)

	assert.Equal(t, "audit_syslog", plugins[1].Name)
	assert.False(t, plugins[1].Active)
	assert.Equal(t, map[string]string{"p_flags": ""}, plugins[1].Attributes)

	assert.Equal(t, "3", plugins[2].Attributes["p_retries"])

	_, err = ParseAuditPlugins("Attributes: p_dir=/var/audit;\n")
	assert.Error(t, err, "attributes without a plugin are malformed")
}
