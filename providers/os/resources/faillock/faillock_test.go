// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package faillock

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stockConf is the faillock.conf shipped by Linux-PAM, with every setting
// commented out.
// Measured: rockylinux:9 (pam-1.5.1-29.el9) and debian:12
// (libpam-modules 1.5.2-6+deb12u2), 2026-12-07; the two files are identical.
const stockConf = "" +
	"# Configuration for locking the user after multiple failed\n" +
	"# authentication attempts.\n" +
	"#\n" +
	"# The directory where the user files with the failure records are kept.\n" +
	"# The default is /var/run/faillock.\n" +
	"# dir = /var/run/faillock\n" +
	"#\n" +
	"# Will log the user name into the system log if the user is not found.\n" +
	"# Enabled if option is present.\n" +
	"# audit\n" +
	"#\n" +
	"# Don't print informative messages.\n" +
	"# Enabled if option is present.\n" +
	"# silent\n" +
	"#\n" +
	"# Don't log informative messages via syslog.\n" +
	"# Enabled if option is present.\n" +
	"# no_log_info\n" +
	"#\n" +
	"# Only track failed user authentications attempts for local users\n" +
	"# in /etc/passwd and ignore centralized (AD, IdM, LDAP, etc.) users.\n" +
	"# The `faillock` command will also no longer track user failed\n" +
	"# authentication attempts. Enabling this option will prevent a\n" +
	"# double-lockout scenario where a user is locked out locally and\n" +
	"# in the centralized mechanism.\n" +
	"# Enabled if option is present.\n" +
	"# local_users_only\n" +
	"#\n" +
	"# Deny access if the number of consecutive authentication failures\n" +
	"# for this user during the recent interval exceeds n tries.\n" +
	"# The default is 3.\n" +
	"# deny = 3\n" +
	"#\n" +
	"# The length of the interval during which the consecutive\n" +
	"# authentication failures must happen for the user account\n" +
	"# lock out is <replaceable>n</replaceable> seconds.\n" +
	"# The default is 900 (15 minutes).\n" +
	"# fail_interval = 900\n" +
	"#\n" +
	"# The access will be re-enabled after n seconds after the lock out.\n" +
	"# The value 0 has the same meaning as value `never` - the access\n" +
	"# will not be re-enabled without resetting the faillock\n" +
	"# entries by the `faillock` command.\n" +
	"# The default is 600 (10 minutes).\n" +
	"# unlock_time = 600\n" +
	"#\n" +
	"# Root account can become locked as well as regular accounts.\n" +
	"# Enabled if option is present.\n" +
	"# even_deny_root\n" +
	"#\n" +
	"# This option implies the `even_deny_root` option.\n" +
	"# Allow access after n seconds to root account after the\n" +
	"# account is locked. In case the option is not specified\n" +
	"# the value is the same as of the `unlock_time` option.\n" +
	"# root_unlock_time = 900\n" +
	"#\n" +
	"# If a group name is specified with this option, members\n" +
	"# of the group will be handled by this module the same as\n" +
	"# the root account (the options `even_deny_root>` and\n" +
	"# `root_unlock_time` will apply to them.\n" +
	"# By default, the option is not set.\n" +
	"# admin_group = <admin_group_name>\n"

func read(t *testing.T, conf string) *Settings {
	t.Helper()
	s := New("")
	require.NoError(t, s.Apply(strings.NewReader(conf)))
	return s
}

func apply(s *Settings, line string) *Settings {
	res := s.Clone()
	for _, a := range strings.Fields(line) {
		res.ApplyArgument(a)
	}
	return res
}

func TestStockConfigIsDefaults(t *testing.T) {
	s := read(t, stockConf)
	assert.Equal(t, int64(3), s.Deny)
	assert.Equal(t, int64(900), s.FailInterval)
	assert.Equal(t, int64(600), s.UnlockTime)
	assert.Equal(t, int64(600), s.RootUnlockTime(), "root_unlock_time follows unlock_time when unset")
	assert.Equal(t, "/var/run/faillock", s.Dir)
	assert.Equal(t, "", s.AdminGroup)
	assert.False(t, s.EvenDenyRoot)
	assert.Empty(t, s.Params)
}

func TestConfigFile(t *testing.T) {
	// Synthetic: values of the hardened configuration used for the live
	// verification, in the spellings read_config_file accepts.
	s := read(t, `
deny = 5
fail_interval=1200   # trailing comment
unlock_time   never
root_unlock_time = 60
even_deny_root
audit
silent
no_log_info
local_users_only
nodelay
admin_group = wheel
dir = /var/lib/faillock
`)
	assert.Equal(t, int64(5), s.Deny)
	assert.Equal(t, int64(1200), s.FailInterval)
	assert.Equal(t, int64(0), s.UnlockTime, "never is 0")
	assert.Equal(t, int64(60), s.RootUnlockTime())
	assert.True(t, s.EvenDenyRoot)
	assert.True(t, s.Audit)
	assert.True(t, s.Silent)
	assert.True(t, s.NoLogInfo)
	assert.True(t, s.LocalUsersOnly)
	assert.True(t, s.NoDelay)
	assert.Equal(t, "wheel", s.AdminGroup)
	assert.Equal(t, "/var/lib/faillock", s.Dir)
	assert.Equal(t, map[string]string{
		"deny": "5", "fail_interval": "1200", "unlock_time": "never", "root_unlock_time": "60",
		"even_deny_root": "", "audit": "", "silent": "", "no_log_info": "", "local_users_only": "",
		"nodelay": "", "admin_group": "wheel", "dir": "/var/lib/faillock",
	}, s.Params)
}

func TestPamArgumentsOverrideConfig(t *testing.T) {
	conf := read(t, "deny = 5\nunlock_time = 900\n")

	// Measured: the auth lines authselect writes for with-faillock,
	// rockylinux:9 authselect-1.2.7, 2026-12-07. Mode arguments are no settings.
	preauth := apply(conf, "preauth silent")
	assert.Equal(t, int64(5), preauth.Deny)
	assert.Equal(t, int64(900), preauth.UnlockTime)
	assert.True(t, preauth.Silent)
	assert.NotContains(t, preauth.Params, "preauth")
	authfail := apply(conf, "authfail")
	assert.False(t, authfail.Silent)
	assert.Equal(t, conf, authfail, "authfail applies the configuration unchanged")

	// Synthetic: an argument wins over the file, and the file stays unchanged.
	over := apply(conf, "preauth deny=3 unlock_time=0 even_deny_root conf=/etc/security/other.conf")
	assert.Equal(t, int64(3), over.Deny)
	assert.Equal(t, int64(0), over.UnlockTime)
	assert.Equal(t, int64(0), over.RootUnlockTime(), "root_unlock_time follows the overridden unlock_time")
	assert.True(t, over.EvenDenyRoot)
	assert.NotContains(t, over.Params, "conf")
	assert.Equal(t, int64(5), conf.Deny)
	assert.False(t, conf.EvenDenyRoot)
}

func TestConfFile(t *testing.T) {
	_, ok := ConfFile([]string{"preauth", "silent"})
	assert.False(t, ok)

	p, ok := ConfFile([]string{"preauth", "conf=/etc/security/faillock-ssh.conf"})
	assert.True(t, ok)
	assert.Equal(t, "/etc/security/faillock-ssh.conf", p)

	// Synthetic: args_parse keeps the last conf=.
	p, ok = ConfFile([]string{"conf=/a.conf", "deny=4", "conf=/b.conf"})
	assert.True(t, ok)
	assert.Equal(t, "/b.conf", p)
}

// Synthetic: values set_conf_opt rejects keep the value before them.
func TestMalformedValues(t *testing.T) {
	s := read(t, `
deny = 4
deny = abc
fail_interval = 604801
unlock_time = -5
root_unlock_time = soon
dir = relative/path
Deny = 9
unknown_option = 1
`)
	assert.Equal(t, int64(4), s.Deny)
	assert.Equal(t, int64(DefaultFailInterval), s.FailInterval, "over 7 days")
	assert.Equal(t, int64(DefaultUnlockTime), s.UnlockTime, "wraps above 7 days")
	assert.Equal(t, s.UnlockTime, s.RootUnlockTime(), "a rejected root_unlock_time is unset")
	assert.Equal(t, DefaultDir, s.Dir, "dir must be absolute")
	assert.Equal(t, map[string]string{"deny": "4"}, s.Params, "names are case-sensitive; unknown ones are skipped")

	// an empty value is malformed too
	assert.Equal(t, int64(4), apply(s, "deny").Deny)
}

// Synthetic: numbers are read as sscanf reads them.
func TestScanf(t *testing.T) {
	s := read(t, "deny = 7days\nfail_interval = +60\nunlock_time = 604800\n")
	assert.Equal(t, int64(7), s.Deny, "a number ends at the first non-digit")
	assert.Equal(t, int64(60), s.FailInterval)
	assert.Equal(t, int64(604800), s.UnlockTime, "7 days is the largest accepted")

	assert.Equal(t, int64(65535), read(t, "deny = -1\n").Deny, "%hu wraps a negative number")
	assert.Equal(t, int64(4464), read(t, "deny = 70000\n").Deny, "%hu keeps the low 16 bits")
	assert.Equal(t, int64(0), read(t, "deny = 0\n").Deny, "0 turns locking off")
	assert.Equal(t, int64(65535), read(t, "deny = 99999999999999999999999\n").Deny, "an overflow saturates")
}

// Synthetic: flags take their name alone, whatever value follows.
func TestFlagValues(t *testing.T) {
	s := read(t, "even_deny_root = no\n")
	assert.True(t, s.EvenDenyRoot)
	assert.Equal(t, "no", s.Params["even_deny_root"])
}

func TestReadBuild(t *testing.T) {
	// Measured: the faillock strings of pam_faillock.so on rockylinux:9
	// (pam-1.5.1-29.el9) and debian:12 (1.5.2-6+deb12u2), 2026-12-07,
	// arranged as NUL-terminated strings around other data.
	rhel := []byte("\x7fELF\x02\x01\x00/etc/security/faillock.conf\x00/var/run/faillock\x00op=pam_faillock suid=%u \x00pam_faillock.so\x00")
	assert.Equal(t, Build{Dir: "/var/run/faillock"}, ReadBuild(rhel))

	// Measured: opensuse/tumbleweed (pam-1.7.4-1.1), 2026-12-07, built with a
	// vendor directory and /run as run state directory.
	suse := []byte("\x00/etc/security/faillock.conf\x00/run/faillock\x00/usr/etc/security/faillock.conf\x00pam_faillock.so.debug\x00")
	assert.Equal(t, Build{Dir: "/run/faillock", VendorFile: "/usr/etc/security/faillock.conf"}, ReadBuild(suse))

	// Synthetic: a string that is not NUL-terminated is not a C string.
	assert.Equal(t, Build{}, ReadBuild([]byte("\x00/run/faillock\x01")))
}
