// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestParseUfwKeyValue(t *testing.T) {
	input := `# /etc/ufw/ufw.conf
#

# Set to yes to start on boot.
ENABLED=yes

# Please use the 'ufw' command to set the loglevel.
LOGLEVEL=low
`
	result := parseUfwKeyValue(input)
	assert.Equal(t, "yes", result["ENABLED"])
	assert.Equal(t, "low", result["LOGLEVEL"])
}

func TestParseUfwKeyValueQuoted(t *testing.T) {
	input := `IPV6=yes
DEFAULT_INPUT_POLICY="DROP"
DEFAULT_OUTPUT_POLICY="ACCEPT"
DEFAULT_FORWARD_POLICY="DROP"
DEFAULT_APPLICATION_POLICY="SKIP"
`
	result := parseUfwKeyValue(input)
	assert.Equal(t, "yes", result["IPV6"])
	assert.Equal(t, "DROP", result["DEFAULT_INPUT_POLICY"])
	assert.Equal(t, "ACCEPT", result["DEFAULT_OUTPUT_POLICY"])
	assert.Equal(t, "DROP", result["DEFAULT_FORWARD_POLICY"])
	assert.Equal(t, "SKIP", result["DEFAULT_APPLICATION_POLICY"])
}

func TestUfwPolicyName(t *testing.T) {
	assert.Equal(t, "deny", ufwPolicyName("DROP"))
	assert.Equal(t, "allow", ufwPolicyName("ACCEPT"))
	assert.Equal(t, "reject", ufwPolicyName("REJECT"))
	assert.Equal(t, "deny", ufwPolicyName("drop"))
	assert.Equal(t, "allow", ufwPolicyName("accept"))
	assert.Equal(t, "", ufwPolicyName(""))
}

func TestParseUfwKeyValueDisabled(t *testing.T) {
	input := `ENABLED=no
LOGLEVEL=low
`
	result := parseUfwKeyValue(input)
	assert.Equal(t, "no", result["ENABLED"])
}

func TestParseUfwTuples(t *testing.T) {
	input := `*filter
:ufw-user-input - [0:0]
:ufw-user-output - [0:0]
:ufw-user-forward - [0:0]
:ufw-user-limit - [0:0]
:ufw-user-limit-accept - [0:0]
### RULES ###

### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 22 -j ACCEPT

### tuple ### deny tcp 3306 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 3306 -j DROP

### tuple ### allow any 80 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 80 -j ACCEPT
-A ufw-user-input -p udp --dport 80 -j ACCEPT

### tuple ### limit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 22 -j ufw-user-limit
-A ufw-user-input -p tcp --dport 22 -j ufw-user-limit-accept

### tuple ### allow tcp 443 0.0.0.0/0 any 10.0.0.0/8 in_eth0
-A ufw-user-input -i eth0 -p tcp --dport 443 -s 10.0.0.0/8 -j ACCEPT

### tuple ### reject tcp 25 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 25 -j REJECT

### tuple ### allow udp 53 0.0.0.0/0 any 0.0.0.0/0 out
-A ufw-user-output -p udp --dport 53 -j ACCEPT

### tuple ### allow_log tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-logging-input -p tcp --dport 8080 -j LOG
-A ufw-user-input -p tcp --dport 8080 -j ACCEPT

-A ufw-user-limit -m limit --limit 3/minute -j LOG --log-prefix "[UFW LIMIT BLOCK] "
-A ufw-user-limit -j REJECT
-A ufw-user-limit-accept -j ACCEPT
COMMIT
`
	rules := parseUfwTuples(input)
	assert.Len(t, rules, 8)

	// allow tcp 22 in
	assert.Equal(t, "ALLOW", rules[0].action)
	assert.Equal(t, "tcp", rules[0].protocol)
	assert.Equal(t, "22", rules[0].port)
	assert.Equal(t, "0.0.0.0/0", rules[0].to)
	assert.Equal(t, "0.0.0.0/0", rules[0].from)
	assert.Equal(t, "IN", rules[0].direction)
	assert.Equal(t, "", rules[0].iface)

	// deny tcp 3306 in
	assert.Equal(t, "DENY", rules[1].action)
	assert.Equal(t, "tcp", rules[1].protocol)
	assert.Equal(t, "3306", rules[1].port)
	assert.Equal(t, "IN", rules[1].direction)

	// allow any 80 in
	assert.Equal(t, "ALLOW", rules[2].action)
	assert.Equal(t, "any", rules[2].protocol)
	assert.Equal(t, "80", rules[2].port)

	// limit tcp 22 in
	assert.Equal(t, "LIMIT", rules[3].action)
	assert.Equal(t, "tcp", rules[3].protocol)
	assert.Equal(t, "22", rules[3].port)

	// allow tcp 443 in_eth0
	assert.Equal(t, "ALLOW", rules[4].action)
	assert.Equal(t, "tcp", rules[4].protocol)
	assert.Equal(t, "443", rules[4].port)
	assert.Equal(t, "10.0.0.0/8", rules[4].from)
	assert.Equal(t, "IN", rules[4].direction)
	assert.Equal(t, "eth0", rules[4].iface)

	// reject tcp 25 in
	assert.Equal(t, "REJECT", rules[5].action)

	// allow udp 53 out
	assert.Equal(t, "ALLOW", rules[6].action)
	assert.Equal(t, "udp", rules[6].protocol)
	assert.Equal(t, "53", rules[6].port)
	assert.Equal(t, "OUT", rules[6].direction)

	// allow_log tcp 8080 in (log suffix stripped)
	assert.Equal(t, "ALLOW", rules[7].action)
	assert.Equal(t, "tcp", rules[7].protocol)
	assert.Equal(t, "8080", rules[7].port)
}

func TestParseUfwTuplesEmpty(t *testing.T) {
	// Real-world empty rules file from user's system
	input := `*filter
:ufw-user-input - [0:0]
:ufw-user-output - [0:0]
:ufw-user-forward - [0:0]
:ufw-user-limit - [0:0]
:ufw-user-limit-accept - [0:0]
### RULES ###
-A ufw-user-limit -m limit --limit 3/minute -j LOG --log-prefix "[UFW LIMIT BLOCK] "
-A ufw-user-limit -j REJECT
-A ufw-user-limit-accept -j ACCEPT
COMMIT
`
	rules := parseUfwTuples(input)
	assert.Empty(t, rules)
}

func TestParseUfwTuplesWithApps(t *testing.T) {
	// Tuple with application names (dapp/sapp fields before direction)
	input := `### tuple ### allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 Apache%20Full - in
-A ufw-user-input -p tcp --dport 80 -j ACCEPT
`
	rules := parseUfwTuples(input)
	assert.Len(t, rules, 1)
	assert.Equal(t, "ALLOW", rules[0].action)
	assert.Equal(t, "tcp", rules[0].protocol)
	assert.Equal(t, "80", rules[0].port)
	assert.Equal(t, "IN", rules[0].direction)
}

func TestParseUfwTuplesLogAll(t *testing.T) {
	input := `### tuple ### deny_log-all tcp 9999 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 9999 -j DROP
`
	rules := parseUfwTuples(input)
	assert.Len(t, rules, 1)
	assert.Equal(t, "DENY", rules[0].action)
}

func TestParseUfwApplications(t *testing.T) {
	input := `[Nginx HTTP]
title=Web Server (Nginx, HTTP)
description=Small, but very powerful and efficient web server
ports=80/tcp

[Nginx HTTPS]
title=Web Server (Nginx, HTTPS)
description=Small, but very powerful and efficient web server
ports=443/tcp

[Nginx Full]
title=Web Server (Nginx, HTTP + HTTPS)
description=Small, but very powerful and efficient web server
ports=80,443/tcp

[Nginx QUIC]
title=Web Server (Nginx, HTTP + HTTPS + QUIC)
description=Small, but very powerful and efficient web server
ports=80,443/tcp|443/udp
`
	apps := parseUfwApplications(input)
	assert.Len(t, apps, 4)

	assert.Equal(t, "Nginx HTTP", apps[0].name)
	assert.Equal(t, "Web Server (Nginx, HTTP)", apps[0].title)
	assert.Equal(t, "Small, but very powerful and efficient web server", apps[0].description)
	assert.Equal(t, "80/tcp", apps[0].ports)

	assert.Equal(t, "Nginx HTTPS", apps[1].name)
	assert.Equal(t, "443/tcp", apps[1].ports)

	assert.Equal(t, "Nginx Full", apps[2].name)
	assert.Equal(t, "80,443/tcp", apps[2].ports)

	assert.Equal(t, "Nginx QUIC", apps[3].name)
	assert.Equal(t, "80,443/tcp|443/udp", apps[3].ports)
}

func TestParseUfwApplicationsEmpty(t *testing.T) {
	apps := parseUfwApplications("")
	assert.Empty(t, apps)
}

func TestParseUfwApplicationsWithComments(t *testing.T) {
	input := `# Custom app
[MyApp]
title=My Application
description=A custom application
ports=8080/tcp
`
	apps := parseUfwApplications(input)
	assert.Len(t, apps, 1)
	assert.Equal(t, "MyApp", apps[0].name)
	assert.Equal(t, "8080/tcp", apps[0].ports)
}

// Tuples captured from /etc/ufw/user.rules on Ubuntu 16.04 through 26.04
// after `ufw allow in on ens5 to any port 8080 proto tcp comment 'web alt'`
// and `ufw route allow in on ens5 out on lo to any port 80 proto tcp`.
func TestParseUfwTuplesCommentAndRoute(t *testing.T) {
	rules := parseUfwTuples(`### tuple ### allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in_ens5 comment=77656220616c74
### tuple ### route:allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in_ens5!out_lo
### tuple ### route:deny_log tcp 3306 ::/0 any ::/0 out_lo
### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in comment=73736820696e
`)
	require.Len(t, rules, 4)

	assert.Equal(t, "ALLOW", rules[0].action)
	assert.Equal(t, "IN", rules[0].direction)
	assert.Equal(t, "ens5", rules[0].iface)
	assert.Equal(t, "8080", rules[0].port)

	assert.Equal(t, "ALLOW", rules[1].action)
	assert.Equal(t, "FWD", rules[1].direction)
	assert.Equal(t, "ens5", rules[1].iface)
	assert.Equal(t, "80", rules[1].port)

	assert.Equal(t, "DENY", rules[2].action)
	assert.Equal(t, "FWD", rules[2].direction)
	assert.Equal(t, "lo", rules[2].iface)

	assert.Equal(t, "ALLOW", rules[3].action)
	assert.Equal(t, "IN", rules[3].direction)
	assert.Empty(t, rules[3].iface)
}

func TestReadUfwState(t *testing.T) {
	enabledConf := "# /etc/ufw/ufw.conf\nENABLED=yes\nLOGLEVEL=low\n"
	defaults := "DEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\nDEFAULT_FORWARD_POLICY=\"DROP\"\n"

	newFs := func(files map[string]string) afero.Afero {
		afs := afero.Afero{Fs: afero.NewMemMapFs()}
		for p, c := range files {
			require.NoError(t, afs.WriteFile(p, []byte(c), 0o644))
		}
		return afs
	}

	t.Run("installed and enabled", func(t *testing.T) {
		st, err := readUfwState(newFs(map[string]string{
			ufwConfPath: enabledConf, ufwDefaultsPath: defaults, "/usr/sbin/ufw": "#!/usr/bin/python3\n",
		}))
		require.NoError(t, err)
		assert.Equal(t, "active", st.status)
		assert.Equal(t, "deny", st.defIncoming)
		assert.Equal(t, "low", st.logging)
	})

	t.Run("removed but not purged", func(t *testing.T) {
		// dpkg -r ufw keeps the conffiles, ENABLED=yes included, and deletes the command.
		st, err := readUfwState(newFs(map[string]string{
			ufwConfPath: enabledConf, ufwDefaultsPath: defaults,
		}))
		require.NoError(t, err)
		assert.Equal(t, "not installed", st.status)
		assert.Empty(t, st.defIncoming)
	})

	t.Run("purged", func(t *testing.T) {
		st, err := readUfwState(newFs(map[string]string{}))
		require.NoError(t, err)
		assert.Equal(t, "not installed", st.status)
	})

	t.Run("upstream tarball in /usr/local", func(t *testing.T) {
		// `python3 setup.py install` of ufw 0.36.2 on Amazon Linux 2023
		st, err := readUfwState(newFs(map[string]string{
			ufwConfPath: enabledConf, ufwDefaultsPath: defaults,
			"/usr/local/sbin/ufw": "#!/usr/bin/python3\n", "/lib/ufw/ufw-init": "#!/bin/sh\n",
		}))
		require.NoError(t, err)
		assert.Equal(t, "active", st.status)
		assert.Equal(t, "/usr/local/sbin/ufw", st.binary)
		assert.Equal(t, "deny", st.defIncoming)
		assert.Equal(t, "low", st.logging)
	})

	t.Run("ufw-init without a known command", func(t *testing.T) {
		// a tarball installed with another prefix keeps ufw-init in /lib/ufw
		for _, initScript := range []string{"/lib/ufw/ufw-init", "/usr/libexec/ufw/ufw-init"} {
			st, err := readUfwState(newFs(map[string]string{
				ufwConfPath: enabledConf, ufwDefaultsPath: defaults, initScript: "#!/bin/sh\n",
			}))
			require.NoError(t, err)
			assert.Equal(t, "active", st.status, initScript)
			assert.Empty(t, st.binary, initScript)
			assert.Equal(t, "deny", st.defIncoming, initScript)
		}
	})
}

func TestReadUfwRules(t *testing.T) {
	rpmV4, err := os.ReadFile("testdata/ufw/rhel9/user.rules")
	require.NoError(t, err)
	rpmV6, err := os.ReadFile("testdata/ufw/rhel9/user6.rules")
	require.NoError(t, err)

	newFs := func(files map[string][]byte) afero.Afero {
		afs := afero.Afero{Fs: afero.NewMemMapFs()}
		for p, c := range files {
			require.NoError(t, afs.WriteFile(p, c, 0o600))
		}
		return afs
	}

	t.Run("fedora and epel keep user rules in /var/lib/ufw", func(t *testing.T) {
		// captured on RHEL 9 with ufw 0.35 from EPEL; `ufw status numbered` lists 22 rules
		rules, err := readUfwRules(newFs(map[string][]byte{
			"/var/lib/ufw/user.rules":  rpmV4,
			"/var/lib/ufw/user6.rules": rpmV6,
		}))
		require.NoError(t, err)
		require.Len(t, rules, 22)
		assert.Equal(t, int64(4), rules[3].number)
		assert.Equal(t, "DENY", rules[3].action)
		assert.Equal(t, "23", rules[3].port)
		assert.False(t, rules[3].ipv6)
		assert.Equal(t, int64(22), rules[21].number)
		assert.Equal(t, "7070", rules[21].port)
		assert.True(t, rules[21].ipv6)
	})

	t.Run("debian and ubuntu keep user rules in /etc/ufw", func(t *testing.T) {
		rules, err := readUfwRules(newFs(map[string][]byte{
			"/etc/ufw/user.rules": []byte("### tuple ### deny tcp 23 0.0.0.0/0 any 0.0.0.0/0 in\n"),
		}))
		require.NoError(t, err)
		require.Len(t, rules, 1)
		assert.Equal(t, "23", rules[0].port)
		assert.False(t, rules[0].ipv6)
	})

	oldV4, err := os.ReadFile("testdata/ufw/ubuntu1404/user.rules")
	require.NoError(t, err)
	oldV6, err := os.ReadFile("testdata/ufw/ubuntu1404/user6.rules")
	require.NoError(t, err)

	// Measured: Ubuntu 14.04 ufw 0.34~rc-0ubuntu2 (container), 2026-12-30.
	// `ufw show added` lists:
	//   ufw allow 22/tcp
	//   ufw deny from 192.0.2.0/24 to any port 3306 proto tcp
	//   ufw limit 2222/tcp
	//   ufw route allow in on eth0 out on eth1 to any port 80 proto tcp
	t.Run("ubuntu 14.04 keeps user rules in /lib/ufw", func(t *testing.T) {
		rules, err := readUfwRules(newFs(map[string][]byte{
			"/lib/ufw/user.rules":  oldV4,
			"/lib/ufw/user6.rules": oldV6,
		}))
		require.NoError(t, err)
		require.Len(t, rules, 4)
		assert.Equal(t, []string{"ALLOW", "DENY", "LIMIT", "ALLOW"},
			[]string{rules[0].action, rules[1].action, rules[2].action, rules[3].action})
		assert.Equal(t, []string{"22", "3306", "2222", "80"},
			[]string{rules[0].port, rules[1].port, rules[2].port, rules[3].port})
		assert.Equal(t, "192.0.2.0/24", rules[1].from)
		assert.Equal(t, "FWD", rules[3].direction)
	})

	// Synthetic: files left in /lib/ufw on a system whose ufw reads /etc/ufw;
	// no target showed this.
	t.Run("leftovers in /lib/ufw are not read", func(t *testing.T) {
		current := []byte("### tuple ### deny tcp 23 0.0.0.0/0 any 0.0.0.0/0 in\n")
		leftover := []byte("### tuple ### allow tcp 99 ::/0 any ::/0 in\n")
		for name, files := range map[string]map[string][]byte{
			"both files in /etc/ufw": {
				"/etc/ufw/user.rules": current, "/etc/ufw/user6.rules": oldV6,
				"/lib/ufw/user.rules": oldV4, "/lib/ufw/user6.rules": leftover,
			},
			"no user6.rules in /etc/ufw": {
				"/etc/ufw/user.rules": current,
				"/lib/ufw/user.rules": oldV4, "/lib/ufw/user6.rules": leftover,
			},
			"rules in /var/lib/ufw": {
				"/var/lib/ufw/user.rules": current,
				"/lib/ufw/user.rules":     oldV4, "/lib/ufw/user6.rules": leftover,
			},
		} {
			rules, err := readUfwRules(newFs(files))
			require.NoError(t, err, name)
			require.Len(t, rules, 1, name)
			assert.Equal(t, "23", rules[0].port, name)
		}
	})

	t.Run("no rules files", func(t *testing.T) {
		rules, err := readUfwRules(newFs(nil))
		require.NoError(t, err)
		assert.Empty(t, rules)
	})
}

func TestParseUfwStatus(t *testing.T) {
	t.Run("active", func(t *testing.T) {
		st, err := parseUfwStatus(0, "Status: active\nLogging: on (medium)\n", "")
		require.NoError(t, err)
		assert.Equal(t, "active", st)
	})

	t.Run("inactive with ENABLED=yes in ufw.conf", func(t *testing.T) {
		// the Fedora and EPEL packages ship ENABLED=yes; ufw reports what is loaded
		st, err := parseUfwStatus(0, "Status: inactive\n", "")
		require.NoError(t, err)
		assert.Equal(t, "inactive", st)
	})

	t.Run("non-root is refused", func(t *testing.T) {
		_, err := parseUfwStatus(1, "", "ERROR: You need to be root to run this script\n")
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})

	t.Run("other failure is not a refusal", func(t *testing.T) {
		_, err := parseUfwStatus(1, "", "ERROR: problem running iptables: modprobe failed\n")
		require.Error(t, err)
		assert.False(t, errors.Is(err, llx.ErrForbidden))
	})

	t.Run("unrecognized output", func(t *testing.T) {
		_, err := parseUfwStatus(0, "Status: Aktiv\n", "")
		require.Error(t, err)
	})
}

func TestUfwStatusWithoutUfw(t *testing.T) {
	refused := llx.Forbidden(errors.New("cannot determine whether ufw is active: ERROR: You need to be root to run this script"))
	unit := func(stdout string, exit int64) func() (string, int64, error) {
		return func() (string, int64, error) { return stdout, exit, nil }
	}

	t.Run("ENABLED=no reads inactive", func(t *testing.T) {
		// `ufw disable` writes ENABLED=no and unloads the chains
		st, err := ufwStatusWithoutUfw("inactive", refused, unit("active\n", 0))
		require.NoError(t, err)
		assert.Equal(t, "inactive", st)
	})

	t.Run("ENABLED=yes with the unit started reads active", func(t *testing.T) {
		st, err := ufwStatusWithoutUfw("active", refused, unit("active\n", 0))
		require.NoError(t, err)
		assert.Equal(t, "active", st)
	})

	t.Run("ENABLED=yes with the unit stopped is not active", func(t *testing.T) {
		// `systemctl stop ufw` unloads the chains and keeps ENABLED=yes; the
		// Fedora and EPEL packages ship ENABLED=yes on a unit never started.
		// `ufw enable` loads the chains without starting the unit, so an
		// inactive unit does not prove the firewall is inactive either.
		_, err := ufwStatusWithoutUfw("active", refused, unit("inactive\n", 3))
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})

	t.Run("ENABLED=yes with a failed unit is not active", func(t *testing.T) {
		_, err := ufwStatusWithoutUfw("active", refused, unit("failed\n", 3))
		require.Error(t, err)
	})

	t.Run("ENABLED=yes without systemd is not active", func(t *testing.T) {
		_, err := ufwStatusWithoutUfw("active", refused, unit("", 127))
		require.Error(t, err)
	})

	t.Run("systemctl cannot run", func(t *testing.T) {
		_, err := ufwStatusWithoutUfw("active", refused, func() (string, int64, error) {
			return "", 0, errors.New("command failed")
		})
		require.Error(t, err)
	})

	t.Run("unreadable ufw output is not a refusal", func(t *testing.T) {
		// "Status: Inaktiv" under LANGUAGE=de on Ubuntu with ufw stopped
		_, perr := parseUfwStatus(0, "Status: Inaktiv\n", "")
		require.Error(t, perr)
		_, err := ufwStatusWithoutUfw("active", perr, unit("active\n", 0))
		require.Error(t, err)
	})
}

func TestUfwStatusFromUnit(t *testing.T) {
	// ufw-init is installed and the ufw command is not in ufwBinaryPaths, so
	// ufw cannot be asked; that is not a refusal
	noCommand := errors.New("cannot determine whether ufw is active: no ufw command")
	unit := func(stdout string, exit int64) func() (string, int64, error) {
		return func() (string, int64, error) { return stdout, exit, nil }
	}

	st, err := ufwStatusFromUnit("inactive", noCommand, unit("inactive\n", 3))
	require.NoError(t, err)
	assert.Equal(t, "inactive", st)

	st, err = ufwStatusFromUnit("active", noCommand, unit("active\n", 0))
	require.NoError(t, err)
	assert.Equal(t, "active", st)

	_, err = ufwStatusFromUnit("active", noCommand, unit("inactive\n", 3))
	require.ErrorIs(t, err, noCommand)
}

func TestUfwStatusCommandIgnoresLanguage(t *testing.T) {
	// gettext reads LANGUAGE before LC_ALL; with LANGUAGE=de ufw prints
	// "Status: Inaktiv", which parseUfwStatus cannot read
	cmd := ufwStatusCommand("/usr/sbin/ufw")
	assert.True(t, strings.HasPrefix(cmd, "env LANGUAGE= "), cmd)
	assert.Contains(t, cmd, " LC_ALL=C ")
	assert.True(t, strings.HasSuffix(cmd, " /usr/sbin/ufw status"), cmd)
}

// Measured: Ubuntu 27.04 ufw 0.36.2-10, 2026-12-10. user.rules and
// user6.rules as `ufw` wrote them for the commands named next to each rule,
// with ufw disabled. `ufw show added` lists the same rules.
func TestReadUfwRulesUbuntu2704(t *testing.T) {
	v4, err := os.ReadFile("testdata/ufw/ubuntu2704/user.rules")
	require.NoError(t, err)
	v6, err := os.ReadFile("testdata/ufw/ubuntu2704/user6.rules")
	require.NoError(t, err)
	afs := afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.WriteFile("/etc/ufw/user.rules", v4, 0o640))
	require.NoError(t, afs.WriteFile("/etc/ufw/user6.rules", v6, 0o640))

	rules, err := readUfwRules(afs)
	require.NoError(t, err)
	require.Len(t, rules, 30)

	type want struct {
		cmd                          string
		action, direction, protocol  string
		port, sourcePort, from, to   string
		iface, inIface, outIface     string
		logType, comment, dapp, sapp string
		ipv6                         bool
	}
	check := func(i int, w want) {
		t.Helper()
		r := rules[i]
		got := want{
			cmd: w.cmd, action: r.action, direction: r.direction, protocol: r.protocol,
			port: r.port, sourcePort: r.sourcePort, from: r.from, to: r.to,
			iface: r.iface, inIface: r.inIface, outIface: r.outIface,
			logType: r.logType, comment: r.comment, dapp: r.dapp, sapp: r.sapp, ipv6: r.ipv6,
		}
		assert.Equal(t, w, got, w.cmd)
	}

	any4 := "0.0.0.0/0"
	check(0, want{cmd: "ufw allow in on lo", action: "ALLOW", direction: "IN", protocol: "any",
		port: "any", sourcePort: "any", from: any4, to: any4, iface: "lo", inIface: "lo"})
	check(1, want{cmd: "ufw allow out on lo", action: "ALLOW", direction: "OUT", protocol: "any",
		port: "any", sourcePort: "any", from: any4, to: any4, iface: "lo", outIface: "lo"})
	check(2, want{cmd: "ufw deny in from 127.0.0.0/8", action: "DENY", direction: "IN", protocol: "any",
		port: "any", sourcePort: "any", from: "127.0.0.0/8", to: any4})
	check(3, want{cmd: "ufw route allow in on eth0 out on lo", action: "ALLOW", direction: "FWD", protocol: "any",
		port: "any", sourcePort: "any", from: any4, to: any4, iface: "eth0", inIface: "eth0", outIface: "lo"})
	check(4, want{cmd: "ufw route deny out on eth0 to any port 25 proto tcp", action: "DENY", direction: "FWD", protocol: "tcp",
		port: "25", sourcePort: "any", from: any4, to: any4, iface: "eth0", outIface: "eth0"})
	check(5, want{cmd: "ufw allow out 53/udp", action: "ALLOW", direction: "OUT", protocol: "udp",
		port: "53", sourcePort: "any", from: any4, to: any4})
	check(6, want{cmd: "ufw limit 22/tcp", action: "LIMIT", direction: "IN", protocol: "tcp",
		port: "22", sourcePort: "any", from: any4, to: any4})
	check(7, want{cmd: "ufw allow proto udp from any port 123 to any port 123", action: "ALLOW", direction: "IN", protocol: "udp",
		port: "123", sourcePort: "123", from: any4, to: any4})
	check(8, want{cmd: "ufw allow OpenSSH", action: "ALLOW", direction: "IN", protocol: "tcp",
		port: "22", sourcePort: "any", from: any4, to: any4, dapp: "OpenSSH"})
	check(9, want{cmd: "ufw allow from 10.0.0.0/8 to any app OpenSSH", action: "ALLOW", direction: "IN", protocol: "tcp",
		port: "22", sourcePort: "any", from: "10.0.0.0/8", to: any4, dapp: "OpenSSH"})
	check(10, want{cmd: "ufw allow log-all 443/tcp comment 'https'", action: "ALLOW", direction: "IN", protocol: "tcp",
		port: "443", sourcePort: "any", from: any4, to: any4, logType: "log-all", comment: "https"})
	check(11, want{cmd: "ufw allow log 80/tcp comment 'web tür'", action: "ALLOW", direction: "IN", protocol: "tcp",
		port: "80", sourcePort: "any", from: any4, to: any4, logType: "log", comment: "web tür"})
	check(12, want{cmd: "ufw allow from any app OpenSSH", action: "ALLOW", direction: "IN", protocol: "tcp",
		port: "any", sourcePort: "22", from: any4, to: any4, sapp: "OpenSSH"})
	check(13, want{cmd: "ufw allow 6000:6007/tcp", action: "ALLOW", direction: "IN", protocol: "tcp",
		port: "6000:6007", sourcePort: "any", from: any4, to: any4})
	check(14, want{cmd: "ufw reject in on ens5 to any port 3306 proto tcp", action: "REJECT", direction: "IN", protocol: "tcp",
		port: "3306", sourcePort: "any", from: any4, to: any4, iface: "ens5", inIface: "ens5"})

	// user6.rules follows, numbered after the IPv4 rules
	any6 := "::/0"
	assert.Equal(t, int64(16), rules[15].number)
	check(15, want{cmd: "ufw allow in on lo (v6)", action: "ALLOW", direction: "IN", protocol: "any",
		port: "any", sourcePort: "any", from: any6, to: any6, iface: "lo", inIface: "lo", ipv6: true})
	check(17, want{cmd: "ufw deny in from ::1", action: "DENY", direction: "IN", protocol: "any",
		port: "any", sourcePort: "any", from: "::1", to: any6, ipv6: true})
	check(24, want{cmd: "ufw allow log-all 443/tcp comment 'https' (v6)", action: "ALLOW", direction: "IN", protocol: "tcp",
		port: "443", sourcePort: "any", from: any6, to: any6, logType: "log-all", comment: "https", ipv6: true})
	check(26, want{cmd: "ufw allow from 2001:db8::/32 to any port 8443 proto tcp", action: "ALLOW", direction: "IN", protocol: "tcp",
		port: "8443", sourcePort: "any", from: "2001:db8::/32", to: any6, ipv6: true})
}

func TestReadUfwStateDefaults(t *testing.T) {
	// Measured: Ubuntu 27.04 ufw 0.36.2-10, 2026-12-10, /etc/default/ufw as shipped
	measured, err := os.ReadFile("testdata/ufw/ubuntu2704/default-ufw")
	require.NoError(t, err)

	read := func(defaults []byte) ufwState {
		afs := afero.Afero{Fs: afero.NewMemMapFs()}
		require.NoError(t, afs.WriteFile(ufwConfPath, []byte("ENABLED=no\nLOGLEVEL=low\n"), 0o644))
		require.NoError(t, afs.WriteFile("/usr/sbin/ufw", []byte("#!/usr/bin/python3\n"), 0o755))
		if defaults != nil {
			require.NoError(t, afs.WriteFile(ufwDefaultsPath, defaults, 0o644))
		}
		st, err := readUfwState(afs)
		require.NoError(t, err)
		return st
	}

	st := read(measured)
	require.NotNil(t, st.ipv6)
	assert.True(t, *st.ipv6)
	require.NotNil(t, st.defApplication)
	assert.Equal(t, "skip", *st.defApplication)

	// Synthetic: values set with `ufw default allow|deny|reject` and
	// `ufw app default`; no target showed these.
	st = read([]byte("IPV6=no\nDEFAULT_APPLICATION_POLICY=\"ACCEPT\"\n"))
	require.NotNil(t, st.ipv6)
	assert.False(t, *st.ipv6)
	assert.Equal(t, "allow", *st.defApplication)
	st = read([]byte("DEFAULT_APPLICATION_POLICY=\"DROP\"\n"))
	assert.Equal(t, "deny", *st.defApplication)

	// Synthetic: a file without IPV6, which ufw reads as no, and without
	// DEFAULT_APPLICATION_POLICY, which is unset rather than any policy.
	st = read([]byte("DEFAULT_INPUT_POLICY=\"DROP\"\n"))
	require.NotNil(t, st.ipv6)
	assert.False(t, *st.ipv6)
	assert.Nil(t, st.defApplication)

	// Synthetic: no /etc/default/ufw at all
	st = read(nil)
	assert.Nil(t, st.ipv6)
	assert.Nil(t, st.defApplication)
}

func TestUfwDecodeComment(t *testing.T) {
	// Measured: Ubuntu 27.04 ufw 0.36.2-10, 2026-12-10, `comment 'web tür'`
	assert.Equal(t, "web tür", ufwDecodeComment("7765622074c3bc72"))
	// Synthetic: ufw drops an odd trailing digit; no target showed this.
	assert.Equal(t, "https", ufwDecodeComment("68747470737"))
	// Synthetic: a value that is not hex is kept as written.
	assert.Equal(t, "zz", ufwDecodeComment("zz"))
	// Synthetic: invalid UTF-8 is replaced, as ufw's backslashreplace does.
	assert.Equal(t, "a�", ufwDecodeComment("61ff"))
}

func TestUfwAppName(t *testing.T) {
	// Synthetic: ufw writes "Nginx Full" as Nginx%20Full and no profile as "-"
	assert.Equal(t, "Nginx Full", ufwAppName("Nginx%20Full"))
	assert.Equal(t, "", ufwAppName("-"))
}
