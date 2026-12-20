// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseLinuxUseraddDefaults(t *testing.T) {
	// Measured: registry.access.redhat.com/ubi9/ubi (RHEL 9.9,
	// shadow-utils 4.9-17.el9), 2026-12-15, /etc/default/useradd as shipped.
	rhel := `# useradd defaults file
GROUP=100
HOME=/home
INACTIVE=-1
EXPIRE=
SHELL=/bin/bash
SKEL=/etc/skel
CREATE_MAIL_SPOOL=yes
`
	s := parseLinuxUseraddDefaults(rhel)
	assert.Equal(t, map[string]string{
		"GROUP": "100", "HOME": "/home", "INACTIVE": "-1", "EXPIRE": "",
		"SHELL": "/bin/bash", "SKEL": "/etc/skel", "CREATE_MAIL_SPOOL": "yes",
	}, s)

	// Measured: debian:12 (passwd 1:4.13+dfsg1-1+deb12u2), 2026-12-15. Every
	// key but SHELL is commented out, including "# INACTIVE=-1".
	debian := `# Default values for useradd(8)
#
SHELL=/bin/sh
#
# GROUP=100
# INACTIVE=-1
# EXPIRE=
`
	s = parseLinuxUseraddDefaults(debian)
	assert.Equal(t, map[string]string{"SHELL": "/bin/sh"}, s)

	// Synthetic: a repeated key, the last line winning as in useradd, and a
	// line without "=".
	s = parseLinuxUseraddDefaults("INACTIVE=30\nnonsense\nINACTIVE=35\n")
	assert.Equal(t, map[string]string{"INACTIVE": "35"}, s)
}

func TestParseSolarisUseraddDefaults(t *testing.T) {
	// Measured: Solaris 11.4.97.233.1 x86, OCI, 2026-12-15, `useradd -D`
	// unprivileged after `useradd -D -f 30 -e 12/31/2027`. Items are
	// separated by two spaces and each line ends in two spaces.
	out := "group=staff,10  project=default,3  basedir=/export/home  \n" +
		"skel=/etc/skel  shell=/usr/bin/bash  inactive=30  \n" +
		"expire=12/31/2027  auths=  roles=  profiles=  \n" +
		"limitpriv=  defaultpriv=  lock_after_retries=  \n" +
		"roleauth=  auth_profiles=  clearance=  min_label=  \n" +
		"pam_policy=  project=  audit_flags=  access_times=  \n" +
		"access_tz=  unlock_after=  tpd=  annotation=  \n" +
		"zfshome=yes  initpw=UP  \n"
	s := parseSolarisUseraddDefaults(out)
	assert.Len(t, s, 26)
	assert.Equal(t, "staff,10", s["group"])
	assert.Equal(t, "default,3", s["project"], "the first project item wins")
	assert.Equal(t, "/export/home", s["basedir"])
	assert.Equal(t, "/etc/skel", s["skel"])
	assert.Equal(t, "/usr/bin/bash", s["shell"])
	assert.Equal(t, "30", s["inactive"])
	assert.Equal(t, "12/31/2027", s["expire"])
	assert.Equal(t, "", s["roles"])
	assert.Equal(t, "UP", s["initpw"])

	// Synthetic: an item without "=" continues the value before it.
	s = parseSolarisUseraddDefaults("annotation=two words  shell=/bin/sh\n")
	assert.Equal(t, "two words", s["annotation"])
	assert.Equal(t, "/bin/sh", s["shell"])
}

func TestSolarisUseraddGroup(t *testing.T) {
	// Synthetic: group=<name>,<gid> as useradd -D prints it, and the forms
	// without a gid.
	name, gid := solarisUseraddGroup("staff,10")
	assert.Equal(t, "staff", name)
	assert.Equal(t, "10", gid)
	name, gid = solarisUseraddGroup("staff")
	assert.Equal(t, "staff", name)
	assert.Equal(t, "", gid)
	name, gid = solarisUseraddGroup("")
	assert.Equal(t, "", name)
	assert.Equal(t, "", gid)
}
