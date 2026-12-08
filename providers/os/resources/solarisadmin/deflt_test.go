// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseDefaults(t *testing.T) {
	// Synthetic: keys and value shapes from the Oracle Solaris 11.4 login(1)
	// and passwd(1) man pages; no target showed this file.
	content := `#ident	"@(#)login.dfl	1.14	04/06/25 SMI"
# Set the TZ environment variable of the shell.
#TIMEZONE=EST5EDT
CONSOLE=/dev/console
PASSREQ=YES
RETRIES=5
RETRIES=3
SYSLOG_FAILED_LOGINS=0
UMASK="022"
 TIMEOUT=300
SLEEPTIME = 4
DICTIONLIST=/usr/share/lib/dict/words, /etc/dict/site
`
	d := ParseDefaults(content, false)

	v, ok := d.Get("CONSOLE")
	assert.True(t, ok)
	assert.Equal(t, "/dev/console", v)

	v, _ = d.Get("RETRIES")
	assert.Equal(t, "5", v, "defread returns the first line that sets a key")

	v, _ = d.Get("UMASK")
	assert.Equal(t, "022", v, "surrounding quotes are removed")

	_, ok = d.Get("TIMEZONE")
	assert.False(t, ok, "a commented setting is not set")
	_, ok = d.Get("TIMEOUT")
	assert.False(t, ok, "defread matches the key at the start of the line only")
	_, ok = d.Get("SLEEPTIME")
	assert.False(t, ok, "defread needs the = right after the key")

	_, ok = d.Get("console")
	assert.False(t, ok, "keys are case-sensitive without foldCase")

	assert.Equal(t, []string{"CONSOLE", "PASSREQ", "RETRIES", "SYSLOG_FAILED_LOGINS", "UMASK", "DICTIONLIST"}, d.Keys)
	assert.Equal(t, map[string]string{
		"CONSOLE":              "/dev/console",
		"PASSREQ":              "YES",
		"RETRIES":              "5",
		"SYSLOG_FAILED_LOGINS": "0",
		"UMASK":                "022",
		"DICTIONLIST":          "/usr/share/lib/dict/words, /etc/dict/site",
	}, d.Map())
}

func TestParseDefaultsFoldCase(t *testing.T) {
	// Synthetic: policy.conf(5) of Oracle Solaris 11.4 says option names
	// compare case-insensitively; the values are its examples.
	content := `# /etc/security/policy.conf
AUTHS_GRANTED=solaris.date
profs_granted=Basic Solaris User
PRIV_LIMIT=all,!sys_linkdir
Lock_After_Retries=YES
`
	d := ParseDefaults(content, true)

	v, ok := d.Get("PROFS_GRANTED")
	assert.True(t, ok)
	assert.Equal(t, "Basic Solaris User", v, "a value keeps its spaces")

	v, ok = d.Get("lock_after_retries")
	assert.True(t, ok)
	assert.Equal(t, "YES", v)

	assert.Equal(t, []string{"AUTHS_GRANTED", "PROFS_GRANTED", "PRIV_LIMIT", "LOCK_AFTER_RETRIES"}, d.Keys)
}

func TestSplitList(t *testing.T) {
	assert.Equal(t, []string{"all", "!sys_linkdir"}, SplitList("all,!sys_linkdir"))
	assert.Equal(t, []string{"/a", "/b"}, SplitList(" /a, /b ,"))
	assert.Equal(t, []string{}, SplitList(""))
}

func TestStripQuotes(t *testing.T) {
	assert.Equal(t, "x", stripQuotes(`"x"`))
	assert.Equal(t, "x", stripQuotes(`'x'`))
	assert.Equal(t, `"x'`, stripQuotes(`"x'`), "mismatched quotes stay")
	assert.Equal(t, `"`, stripQuotes(`"`))
}
