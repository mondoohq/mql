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

	s, err = ParseAuditFlags("configured non-attributable audit flags = lo(0x1000,0x1000)\nactive non-attributable audit flags = lo(0x1000,0x1000)\n")
	require.NoError(t, err)
	assert.Equal(t, []string{"lo"}, s.Active)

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
