// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseUserAttr(t *testing.T) {
	// Synthetic: entries from the EXAMPLES of user_attr(5) in Oracle Solaris
	// 11.4 (root, jdoe with continued lines and \: escapes) and the
	// `getent user_attr root` output of "Securing Users and Processes in
	// Oracle Solaris 11.4" (audit_flags=lo\:no); no target showed this file.
	content := `#
# Copyright (c) 2003, 2011, Oracle and/or its affiliates. All rights reserved.
#
# The system provided entries are stored in different files
# under "/etc/user_attr.d".  They should not be copied to this file.
#
root::::type=role;auths=solaris.*;profiles=All;audit_flags=lo\:no;lock_after_retries=no
jdoe::::access_tz=US/Pacific;access_times={pfexec,sudo}\:\
MoWe0900-1730/Sa2200-0200,{*}\:Wk0800-2200;auth_profiles=\
File System Management;
`
	f := ParseUserAttr(content)
	assert.Equal(t, 0, f.Malformed)
	require.Len(t, f.Entries, 2)

	root := f.Entries[0]
	assert.Equal(t, "root", root.Name)
	assert.Equal(t, "", root.Qualifier)
	assert.Equal(t, map[string]string{
		"type":               "role",
		"auths":              "solaris.*",
		"profiles":           "All",
		"audit_flags":        "lo:no",
		"lock_after_retries": "no",
	}, root.Attributes)

	jdoe := f.Entries[1]
	assert.Equal(t, "jdoe", jdoe.Name)
	assert.Equal(t, map[string]string{
		"access_tz":     "US/Pacific",
		"access_times":  "{pfexec,sudo}:MoWe0900-1730/Sa2200-0200,{*}:Wk0800-2200",
		"auth_profiles": "File System Management",
	}, jdoe.Attributes, "continued lines are joined and the trailing ; adds no key")
}

func TestParseUserAttrEscapes(t *testing.T) {
	// Synthetic: every escape user_attr(4) of Solaris 10 lists (colon,
	// semicolon, equals, backslash) inside values; no target showed this.
	content := `svc\:x:host1:RO::k1=a\;b;k2=c\=d;k3=e\\;k4=f\\\:g;k5=x=y
`
	f := ParseUserAttr(content)
	require.Len(t, f.Entries, 1)
	e := f.Entries[0]
	assert.Equal(t, "svc:x", e.Name)
	assert.Equal(t, "host1", e.Qualifier)
	assert.Equal(t, "RO", e.Res1)
	assert.Equal(t, map[string]string{
		"k1": "a;b",
		"k2": "c=d",
		"k3": `e\`,
		"k4": `f\:g`,
		"k5": "x=y",
	}, e.Attributes)
}

func TestParseUserAttrEmptyAndMalformed(t *testing.T) {
	// Synthetic: empty attr field, empty value (as `usermod -K roles=`
	// writes), a pair without =, a repeated key, a line with too few or
	// too many fields, and an empty user name; no target showed this.
	content := `
   # indented comment
daemon::::
jdoe::::roles=;profiles;type=normal;type=role
short:::type=role
toomany::::type=role:extra
::::type=role
`
	f := ParseUserAttr(content)
	assert.Equal(t, 3, f.Malformed)
	require.Len(t, f.Entries, 2)
	assert.Equal(t, "daemon", f.Entries[0].Name)
	assert.Empty(t, f.Entries[0].Attributes)
	assert.Equal(t, map[string]string{"roles": "", "type": "normal"}, f.Entries[1].Attributes,
		"a pair without = is ignored and the first pair that sets a key wins")
}

func TestParseUserAttrTrailingContinuation(t *testing.T) {
	// Synthetic: a file that ends inside a continued line, without a final
	// newline; no target showed this.
	f := ParseUserAttr(`root::::type=role;\`)
	require.Len(t, f.Entries, 1)
	assert.Equal(t, map[string]string{"type": "role"}, f.Entries[0].Attributes)
}

func TestMergeUserAttr(t *testing.T) {
	// Synthetic: precedence rule of user_attr(5) in Oracle Solaris 11.4
	// ("the attributes will be merged, with /etc/user_attr taking
	// precedence for any conflicting attributes"); no target showed this.
	local := ParseUserAttr("root::::type=role;profiles=All\njdoe::::roles=root\n")
	fragA := ParseUserAttr("root::::type=normal;auths=solaris.*\nsys::::profiles=Basic Solaris User\n")
	fragB := ParseUserAttr("root::::auths=solaris.grant;lock_after_retries=no\n")

	merged := MergeUserAttr([]UserAttrSource{
		{Path: "/etc/user_attr", File: local},
		{Path: "/etc/user_attr.d/a", File: fragA},
		{Path: "/etc/user_attr.d/b", File: fragB},
	})
	require.Len(t, merged, 3)
	assert.Equal(t, "root", merged[0].Name)
	assert.Equal(t, "jdoe", merged[1].Name)
	assert.Equal(t, "sys", merged[2].Name)

	assert.Equal(t, map[string]string{
		"type":               "role",
		"profiles":           "All",
		"auths":              "solaris.*",
		"lock_after_retries": "no",
	}, merged[0].Attributes)
	assert.Equal(t, []string{"/etc/user_attr", "/etc/user_attr.d/a", "/etc/user_attr.d/b"}, merged[0].Paths)
	assert.Equal(t, []string{"/etc/user_attr.d/a"}, merged[2].Paths)
}

// readUserAttrFixture parses testdata/user_attr/<name>. Fragment names have
// their colons replaced with underscores so the files check out on Windows.
func readUserAttrFixture(t *testing.T, name string) UserAttrSource {
	b, err := os.ReadFile(filepath.Join("testdata", "user_attr", name))
	require.NoError(t, err)
	return UserAttrSource{Path: "/etc/" + name, File: ParseUserAttr(string(b))}
}

func TestParseUserAttrMeasured(t *testing.T) {
	// Measured: Oracle Solaris 11.4.86, OCI, 2026-12-10. /etc/user_attr and
	// every file of /etc/user_attr.d (sizes match ls -l); `userattr type root`
	// printed role and exited 0, `userattr type opc` printed nothing and
	// exited 1.
	local := readUserAttrFixture(t, "user_attr")
	assert.Equal(t, 0, local.File.Malformed)
	require.Len(t, local.File.Entries, 2)
	assert.Equal(t, map[string]string{"type": "role"}, local.File.Entries[0].Attributes)

	coreOS := readUserAttrFixture(t, "user_attr.d/system_core-os")
	assert.Equal(t, 0, coreOS.File.Malformed)
	names := []string{}
	for _, e := range coreOS.File.Entries {
		names = append(names, e.Name)
	}
	assert.Equal(t, []string{"root", "adm", "dladm", "daemon", "netadm", "netcfg"}, names)
	assert.Equal(t, map[string]string{
		"auths":              "solaris.*",
		"profiles":           "All",
		"audit_flags":        "lo:no",
		"lock_after_retries": "no",
		"min_label":          "admin_low",
		"clearance":          "admin_high",
	}, coreOS.File.Entries[0].Attributes, "a ;\\ continuation and an escaped colon")
	assert.Equal(t, "RO", coreOS.File.Entries[4].Res1)
	assert.Equal(t, map[string]string{
		"project":  "default",
		"profiles": "Network Autoconf Admin,Network Management,Service Management,InfiniBand Management,dhcp-eventhook",
	}, coreOS.File.Entries[4].Attributes, "netadm continues over three lines, once inside a value")

	sources := []UserAttrSource{local}
	for _, f := range []string{"_ntp", "package_pkg", "system_core-os", "system_install_auto-install_auto-install-common", "system_management_puppet", "system_network_ike"} {
		src := readUserAttrFixture(t, "user_attr.d/"+f)
		assert.Equal(t, 0, src.File.Malformed, f)
		sources = append(sources, src)
	}
	merged := MergeUserAttr(sources)
	byName := map[string]*UserAttr{}
	for _, u := range merged {
		byName[u.Name] = u
	}
	assert.Len(t, merged, 12)

	root := byName["root"]
	assert.Equal(t, "role", root.Attributes["type"], "userattr type root printed role")
	assert.Equal(t, "solaris.*", root.Attributes["auths"])
	assert.Equal(t, []string{"/etc/user_attr", "/etc/user_attr.d/system_core-os"}, root.Paths)

	_, hasType := byName["opc"].Attributes["type"]
	assert.False(t, hasType, "userattr type opc printed nothing")
	assert.Equal(t, "root", byName["opc"].Attributes["roles"])
	assert.Equal(t, "cusa:no", byName["puppet"].Attributes["audit_flags"])
	assert.Equal(t, "NTP Management,PTP Management", byName["_ntp"].Attributes["profiles"])
}
