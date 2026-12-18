// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func TestParseSolarisSmfServices(t *testing.T) {
	// Real output from Solaris 11 system
	testOutput := `STATE          STIME           FMRI
legacy_run     22:02:03        lrc:/etc/rc2_d/S89PRESERVE
disabled       22:01:40        svc:/network/dns/client:default
disabled       22:01:40        svc:/network/firewall:default
disabled       22:01:40        svc:/network/ipsec/ike:default
disabled       22:01:40        svc:/network/ipsec/ike:ikev2
disabled       22:01:40        svc:/network/ipsec/manual-key:default
disabled       22:01:40        svc:/network/nis/client:default
disabled       22:01:40        svc:/network/nis/domain:default
disabled       22:01:40        svc:/system/device/mpxio-upgrade:default
disabled       22:01:40        svc:/system/labeld:default
disabled       22:01:40        svc:/system/name-service-cache:default
disabled       22:01:41        svc:/network/ldap/client:default
disabled       22:01:42        svc:/network/nfs/cbd:default
disabled       22:01:42        svc:/network/nfs/client:default
disabled       22:01:42        svc:/network/nfs/mapid:default
disabled       22:01:42        svc:/network/nfs/nlockmgr:default
disabled       22:01:42        svc:/network/nfs/status:default
disabled       22:01:42        svc:/network/smb/client:default
disabled       22:01:42        svc:/system/device/policy-upgrade:default
disabled       22:01:42        svc:/system/idmap:default
disabled       22:01:42        svc:/system/kerberos/install:default
disabled       22:01:42        svc:/system/pools:default
disabled       22:01:42        svc:/system/rcap:default
disabled       22:01:42        svc:/system/system-log:rsyslog
disabled       22:01:43        svc:/application/management/net-snmp:default
disabled       22:01:43        svc:/application/pkg/depot:default
disabled       22:01:43        svc:/network/ntp:default
disabled       22:01:43        svc:/network/smtp:sendmail
disabled       22:01:44        svc:/application/pkg/dynamic-mirror:default
disabled       22:01:44        svc:/application/pkg/mirror:default
disabled       22:01:44        svc:/application/pkg/server:default
disabled       22:01:44        svc:/application/pkg/system-repository:default
disabled       22:01:44        svc:/application/pkg/zones-proxyd:default
disabled       22:01:44        svc:/application/security/tcsd:default
disabled       22:01:44        svc:/network/dhcp/relay:ipv4
disabled       22:01:44        svc:/network/dhcp/relay:ipv6
disabled       22:01:44        svc:/network/dhcp/server:ipv4
disabled       22:01:44        svc:/network/dhcp/server:ipv6
disabled       22:01:44        svc:/network/diagnostics:default
disabled       22:01:44        svc:/network/dlmp:default
disabled       22:01:44        svc:/network/dns/multicast:default
disabled       22:01:44        svc:/network/dns/server:default
disabled       22:01:44        svc:/network/firewall/ftp-proxy:default
disabled       22:01:44        svc:/network/firewall/pflog:default
disabled       22:01:44        svc:/network/ftp:default
disabled       22:01:44        svc:/network/http:apache24
disabled       22:01:44        svc:/network/ipmievd:default
disabled       22:01:44        svc:/network/ipsec/policy:logger
disabled       22:01:44        svc:/network/ldap/server:openldap
disabled       22:01:44        svc:/network/nfs/server:default
disabled       22:01:44        svc:/system/filesystem/reparse:default
disabled       22:01:45        svc:/network/loadbalancer/ilb:default
disabled       22:01:45        svc:/network/routing/legacy-routing:ipv4
disabled       22:01:45        svc:/network/routing/legacy-routing:ipv6
disabled       22:01:45        svc:/network/routing/ripng:default
disabled       22:01:45        svc:/network/security/kadmin:default
disabled       22:01:45        svc:/network/security/krb5_prop:default
disabled       22:01:45        svc:/network/security/krb5kdc:default
disabled       22:01:45        svc:/network/sendmail-client:default
disabled       22:01:45        svc:/network/smb/server:default
disabled       22:01:45        svc:/network/socket-filter:pf_divert
disabled       22:01:45        svc:/system/apache-stats-24:default
disabled       22:01:45        svc:/system/avahi-bridge-dsd:default
disabled       22:01:45        svc:/system/consadm:default
disabled       22:01:45        svc:/system/console-login:terma
disabled       22:01:45        svc:/system/console-login:termb
online         22:01:39        svc:/system/early-manifest-import:default
online         22:01:39        svc:/system/svc/restarter:default
online         22:01:41        svc:/milestone/immutable-setup:default
online         22:01:55        svc:/network/ssh:default
online         22:01:56        svc:/system/cron:default
online         22:01:56        svc:/system/filesystem/local:default
online         22:02:00        svc:/system/auditd:default
online         22:02:00        svc:/system/console-login:default
offline        22:01:46        svc:/system/fm/smtp-notify:default
incomplete     22:01:42        svc:/application/graphical-login/gdm:default
`

	services := ParseSolarisSmfServices(strings.NewReader(testOutput))

	// Verify total count (header line excluded)
	assert.Equal(t, 76, len(services), "should parse all services")

	// Test legacy_run service
	legacyService := findServiceByName(services, "lrc:/etc/rc2_d/S89PRESERVE")
	require.NotNil(t, legacyService, "should find legacy_run service")
	assert.True(t, legacyService.Running, "legacy_run should be running")
	assert.True(t, legacyService.Enabled, "legacy_run should be enabled")
	assert.True(t, legacyService.Installed, "legacy_run should be installed")
	assert.Equal(t, "smf", legacyService.Type)
	assert.Equal(t, ServiceRunning, legacyService.State)

	// Test disabled service
	disabledService := findServiceByName(services, "svc:/network/dns/client:default")
	require.NotNil(t, disabledService, "should find disabled service")
	assert.False(t, disabledService.Running, "disabled should not be running")
	assert.False(t, disabledService.Enabled, "disabled should not be enabled")
	assert.True(t, disabledService.Installed, "disabled should be installed")
	assert.Equal(t, "smf", disabledService.Type)
	assert.Equal(t, ServiceStopped, disabledService.State)

	// Test online service
	sshService := findServiceByName(services, "svc:/network/ssh:default")
	require.NotNil(t, sshService, "should find ssh service")
	assert.True(t, sshService.Running, "online should be running")
	assert.True(t, sshService.Enabled, "online should be enabled")
	assert.True(t, sshService.Installed, "online should be installed")
	assert.Equal(t, "smf", sshService.Type)
	assert.Equal(t, ServiceRunning, sshService.State)

	// Test offline service (enabled but not running)
	offlineService := findServiceByName(services, "svc:/system/fm/smtp-notify:default")
	require.NotNil(t, offlineService, "should find offline service")
	assert.False(t, offlineService.Running, "offline should not be running")
	assert.True(t, offlineService.Enabled, "offline should be enabled")
	assert.True(t, offlineService.Installed, "offline should be installed")
	assert.Equal(t, ServiceStopped, offlineService.State)

	// Test incomplete service
	incompleteService := findServiceByName(services, "svc:/application/graphical-login/gdm:default")
	require.NotNil(t, incompleteService, "should find incomplete service")
	assert.False(t, incompleteService.Running, "incomplete should not be running")
	assert.False(t, incompleteService.Enabled, "incomplete should not be enabled")
	assert.False(t, incompleteService.Installed, "incomplete should not be installed")
	assert.Equal(t, ServiceStopped, incompleteService.State)
}

func TestParseSolarisSmfServicesEmpty(t *testing.T) {
	// Test with just header
	testOutput := `STATE          STIME           FMRI
`
	services := ParseSolarisSmfServices(strings.NewReader(testOutput))
	assert.Equal(t, 0, len(services), "should return empty list for header-only output")
}

func TestParseSolarisSmfServicesAllStates(t *testing.T) {
	// Test all possible SMF states
	testOutput := `STATE          STIME           FMRI
online         22:01:39        svc:/test/online:default
offline        22:01:40        svc:/test/offline:default
disabled       22:01:41        svc:/test/disabled:default
maintenance    22:01:42        svc:/test/maintenance:default
degraded       22:01:43        svc:/test/degraded:default
legacy_run     22:01:44        lrc:/etc/rc2_d/S99legacy
incomplete     22:01:45        svc:/test/incomplete:default
`

	services := ParseSolarisSmfServices(strings.NewReader(testOutput))
	assert.Equal(t, 7, len(services), "should parse all state types")

	testCases := []struct {
		fmri    string
		running bool
		enabled bool
		state   State
	}{
		{"svc:/test/online:default", true, true, ServiceRunning},
		{"svc:/test/offline:default", false, true, ServiceStopped},
		{"svc:/test/disabled:default", false, false, ServiceStopped},
		{"svc:/test/maintenance:default", false, true, ServiceStopped},
		{"svc:/test/degraded:default", true, true, ServiceRunning},
		{"lrc:/etc/rc2_d/S99legacy", true, true, ServiceRunning},
		{"svc:/test/incomplete:default", false, false, ServiceStopped},
	}

	for _, tc := range testCases {
		svc := findServiceByName(services, tc.fmri)
		require.NotNil(t, svc, "should find service %s", tc.fmri)
		assert.Equal(t, tc.running, svc.Running, "%s running state", tc.fmri)
		assert.Equal(t, tc.enabled, svc.Enabled, "%s enabled state", tc.fmri)
		assert.Equal(t, tc.state, svc.State, "%s service state", tc.fmri)
	}
}

func TestSmfStateMapping(t *testing.T) {
	testCases := []struct {
		state   string
		running bool
		enabled bool
	}{
		{"online", true, true},
		{"degraded", true, true},
		{"legacy_run", true, true},
		{"offline", false, true},
		{"maintenance", false, true},
		{"incomplete", false, false},
		{"disabled", false, false},
		{"uninitialized", false, false},
		{"unknown_state", false, false},
	}

	for _, tc := range testCases {
		running, enabled := smfStateToRunningEnabled(tc.state)
		assert.Equal(t, tc.running, running, "state %s running", tc.state)
		assert.Equal(t, tc.enabled, enabled, "state %s enabled", tc.state)
	}
}

func TestSmfTransitioningStates(t *testing.T) {
	// SMF shows asterisk suffix for transitioning states (e.g., "online*" while starting)
	testOutput := `STATE          STIME           FMRI
online*        22:01:39        svc:/test/starting:default
offline*       22:01:40        svc:/test/stopping:default
disabled*      22:01:41        svc:/test/disabling:default
`

	services := ParseSolarisSmfServices(strings.NewReader(testOutput))
	assert.Equal(t, 3, len(services), "should parse transitioning states")

	// online* should be treated as online (running)
	startingSvc := findServiceByName(services, "svc:/test/starting:default")
	require.NotNil(t, startingSvc, "should find starting service")
	assert.True(t, startingSvc.Running, "online* should be running")
	assert.True(t, startingSvc.Enabled, "online* should be enabled")
	assert.Equal(t, ServiceRunning, startingSvc.State)

	// offline* should be treated as offline (not running but enabled)
	stoppingSvc := findServiceByName(services, "svc:/test/stopping:default")
	require.NotNil(t, stoppingSvc, "should find stopping service")
	assert.False(t, stoppingSvc.Running, "offline* should not be running")
	assert.True(t, stoppingSvc.Enabled, "offline* should be enabled")
	assert.Equal(t, ServiceStopped, stoppingSvc.State)

	// disabled* should be treated as disabled
	disablingSvc := findServiceByName(services, "svc:/test/disabling:default")
	require.NotNil(t, disablingSvc, "should find disabling service")
	assert.False(t, disablingSvc.Running, "disabled* should not be running")
	assert.False(t, disablingSvc.Enabled, "disabled* should not be enabled")
	assert.Equal(t, ServiceStopped, disablingSvc.State)
}

func TestSmfUninitializedState(t *testing.T) {
	testOutput := `STATE          STIME           FMRI
uninitialized  22:01:39        svc:/test/uninit:default
`

	services := ParseSolarisSmfServices(strings.NewReader(testOutput))
	assert.Equal(t, 1, len(services), "should parse uninitialized state")

	svc := findServiceByName(services, "svc:/test/uninit:default")
	require.NotNil(t, svc, "should find uninitialized service")
	assert.False(t, svc.Running, "uninitialized should not be running")
	assert.False(t, svc.Enabled, "uninitialized should not be enabled")
	assert.Equal(t, ServiceStopped, svc.State)
}

// Verbatim `svcs -a` lines from an Oracle Solaris 11.4.86 instance. 11.4 prints
// STIME as an ISO timestamp rather than the wall-clock time older releases used.
func TestParseSolarisSmfServices114(t *testing.T) {
	testOutput := `STATE          STIME               FMRI
legacy_run     2026-08-27T07:02:19 lrc:/etc/rc2_d/S89PRESERVE
disabled       2026-08-27T07:01:57 svc:/application/management/net-snmp:default
online         2026-08-27T07:01:40 svc:/network/ssh:default
offline*       2026-08-27T07:01:57 svc:/application/man-index:default
incomplete     2026-08-27T07:01:33 svc:/system/early-manifest-import:default`

	services := ParseSolarisSmfServices(strings.NewReader(testOutput))
	require.Len(t, services, 5)

	legacy := findServiceByName(services, "lrc:/etc/rc2_d/S89PRESERVE")
	require.NotNil(t, legacy)
	assert.True(t, legacy.Running, "legacy_run is running")

	ssh := findServiceByName(services, "svc:/network/ssh:default")
	require.NotNil(t, ssh)
	assert.True(t, ssh.Running)
	assert.True(t, ssh.Enabled)

	// a transitioning state carries a trailing asterisk
	manIndex := findServiceByName(services, "svc:/application/man-index:default")
	require.NotNil(t, manIndex)
	assert.False(t, manIndex.Running, "offline* is not yet running")
	assert.True(t, manIndex.Enabled, "offline* is still enabled")

	snmp := findServiceByName(services, "svc:/application/management/net-snmp:default")
	require.NotNil(t, snmp)
	assert.False(t, snmp.Running)
	assert.False(t, snmp.Enabled)
}

// Headerless output must not lose its first service.
func TestParseSolarisSmfServicesHeaderless(t *testing.T) {
	testOutput := `online         2026-08-27T07:01:40 svc:/network/ssh:default
disabled       2026-08-27T07:01:31 svc:/network/telnet:default`

	services := ParseSolarisSmfServices(strings.NewReader(testOutput))
	require.Len(t, services, 2)

	ssh := findServiceByName(services, "svc:/network/ssh:default")
	require.NotNil(t, ssh, "the first service must not be swallowed as a header")
	assert.True(t, ssh.Running)

	telnet := findServiceByName(services, "svc:/network/telnet:default")
	require.NotNil(t, telnet)
	assert.False(t, telnet.Running)
}

// A failing or unavailable `svcs` must surface an error rather than reporting a
// system with no services at all.
func TestSolarisSmfManagerCommandFailure(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			"svcs -a": {
				Stderr:     "bash: svcs: command not found",
				ExitStatus: 127,
			},
		},
	}))
	require.NoError(t, err)

	svcs, err := (&SolarisSmfServiceManager{conn: conn}).List()
	require.Error(t, err)
	assert.Empty(t, svcs)
}

// Measured: Oracle Solaris 11.4.81 (OCI), 2026-12-05, after
// `svcadm enable -s net-snmp; svcadm disable -t net-snmp` and
// `svcadm enable -t dns/multicast` (svcs -l: "enabled false (temporary)" and
// "enabled true (temporary)"). Lines copied from `svcs -a` and
// `svcprop -p general/enabled '*'`; gdm is incomplete and has no
// general/enabled, the lrc: entry is a legacy rc script.
const smfMeasuredSvcs = `STATE          STIME               FMRI
legacy_run     2026-12-05T21:46:24 lrc:/etc/rc2_d/S89PRESERVE
disabled       2026-12-05T21:45:57 svc:/system/console-login:terma
disabled       2026-12-05T21:45:57 svc:/system/console-login:termb
disabled       2026-12-05T22:23:23 svc:/application/management/net-snmp:default
online         2026-12-05T21:46:20 svc:/network/ssh:default
online         2026-12-05T21:46:22 svc:/system/console-login:default
online         2026-12-05T22:23:23 svc:/network/dns/multicast:default
incomplete     2026-12-05T21:45:54 svc:/application/graphical-login/gdm:default
`

const smfMeasuredEnabledProps = `svc:/application/management/net-snmp:default/:properties/general/enabled boolean true
svc:/network/dns/multicast:default/:properties/general/enabled boolean false
svc:/network/ssh:default/:properties/general/enabled boolean true
svc:/system/console-login:default/:properties/general/enabled boolean true
svc:/system/console-login:terma/:properties/general/enabled boolean false
svc:/system/console-login:termb/:properties/general/enabled boolean false
`

const smfMeasuredEnabledStderr = "svcprop: Couldn't find property group `general/enabled' for instance `svc:/application/graphical-login/gdm:default'.\n" +
	"svcprop: Couldn't find property group `general/enabled' for service `svc:/network/bridge'.\n"

func smfMeasuredManager(t *testing.T) *SolarisSmfServiceManager {
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			"svcs -a": {Stdout: smfMeasuredSvcs},
			// svcprop exits 1 when any instance lacks the property
			smfEnabledCommand: {Stdout: smfMeasuredEnabledProps, Stderr: smfMeasuredEnabledStderr, ExitStatus: 1},
		},
	}))
	require.NoError(t, err)
	return &SolarisSmfServiceManager{conn: conn}
}

func TestParseSmfEnabledProps(t *testing.T) {
	props := ParseSmfEnabledProps(strings.NewReader(smfMeasuredEnabledProps))
	assert.Equal(t, map[string]bool{
		"svc:/application/management/net-snmp:default": true,
		"svc:/network/dns/multicast:default":           false,
		"svc:/network/ssh:default":                     true,
		"svc:/system/console-login:default":            true,
		"svc:/system/console-login:terma":              false,
		"svc:/system/console-login:termb":              false,
	}, props)
}

// Enabled is what SMF starts at boot (general/enabled), not the current
// state: a temporary disable or enable changes only Running.
func TestSolarisSmfManagerTemporaryOverrides(t *testing.T) {
	svcs, err := smfMeasuredManager(t).List()
	require.NoError(t, err)
	require.Len(t, svcs, 8)

	snmp := findServiceByName(svcs, "svc:/application/management/net-snmp:default")
	require.NotNil(t, snmp)
	assert.False(t, snmp.Running, "disabled until the next boot")
	assert.True(t, snmp.Enabled, "starts at the next boot")

	mdns := findServiceByName(svcs, "svc:/network/dns/multicast:default")
	require.NotNil(t, mdns)
	assert.True(t, mdns.Running, "enabled until the next boot")
	assert.False(t, mdns.Enabled, "does not start at the next boot")

	// no general/enabled: the state decides
	gdm := findServiceByName(svcs, "svc:/application/graphical-login/gdm:default")
	require.NotNil(t, gdm)
	assert.False(t, gdm.Enabled)
	legacy := findServiceByName(svcs, "lrc:/etc/rc2_d/S89PRESERVE")
	require.NotNil(t, legacy)
	assert.True(t, legacy.Enabled)
}

// Synthetic: svcprop missing or failing outright; no target showed this.
func TestSolarisSmfManagerSvcpropFailure(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			"svcs -a":         {Stdout: smfMeasuredSvcs},
			smfEnabledCommand: {Stderr: "bash: svcprop: command not found", ExitStatus: 127},
		},
	}))
	require.NoError(t, err)

	svcs, err := (&SolarisSmfServiceManager{conn: conn}).List()
	require.Error(t, err)
	assert.Empty(t, svcs)
}

// The names svcs(1) accepts for the measured services.
func TestSolarisSmfManagerGetAbbreviations(t *testing.T) {
	m := smfMeasuredManager(t)

	for _, name := range []string{
		"svc:/network/ssh:default",
		"svc:/network/ssh",
		"network/ssh",
		"ssh",
		"ssh:default",
	} {
		svc, err := m.Get(name)
		require.NoError(t, err, name)
		assert.Equal(t, "svc:/network/ssh:default", svc.Name, name)
		assert.True(t, svc.Running, name)
	}

	svc, err := m.Get("console-login:terma")
	require.NoError(t, err)
	assert.Equal(t, "svc:/system/console-login:terma", svc.Name)

	svc, err = m.Get("lrc:/etc/rc2_d/S89PRESERVE")
	require.NoError(t, err)
	assert.Equal(t, "lrc:/etc/rc2_d/S89PRESERVE", svc.Name)
}

func TestSolarisSmfManagerGetMisses(t *testing.T) {
	m := smfMeasuredManager(t)

	// three instances: ambiguous, not missing
	_, err := m.Get("console-login")
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrServiceNotFound)
	assert.Contains(t, err.Error(), "svc:/system/console-login:termb")

	// Synthetic: names that are not whole trailing components, a full FMRI
	// that is only a suffix, an unknown instance, and a bare lrc script name.
	for _, name := range []string{"sh", "work/ssh", "svc:/ssh", "ssh:other", "S89PRESERVE", "telnet"} {
		_, err := m.Get(name)
		assert.ErrorIs(t, err, ErrServiceNotFound, name)
	}
}

func findServiceByName(services []*Service, name string) *Service {
	for _, svc := range services {
		if svc.Name == name {
			return svc
		}
	}
	return nil
}

// Measured: Oracle Solaris 11.4.86 (OCI), 2026-12-10, stdout of
// `svcprop svc:/network/dns/client:default`, identical for root and an
// unprivileged user. A property with no values prints its type and a
// trailing space.
func TestParseSvcpropMeasured(t *testing.T) {
	out, err := os.ReadFile("testdata/svcprop_dns_client_solaris114.txt")
	require.NoError(t, err)

	props, err := ParseSvcprop(string(out))
	require.NoError(t, err)
	assert.Len(t, props, 65)
	for k, want := range map[string]string{
		"config/nameserver":            "169.254.169.254",
		"general/enabled":              "false",
		"general_ovr/enabled":          "true",
		"general/complete":             "",
		"restarter/transient_contract": "",
		"restarter_actions/refresh":    "",
		"refresh/exec":                 "/lib/svc/method/dns-client %m",
		"tm_common_name/C":             "DNS resolver",
		"sysconfig/config_properties":  "sc_dns_nameserver:config/nameserver sc_dns_search:config/search",
	} {
		assert.Equal(t, want, props[k], k)
	}
	_, ok := props["general/complete"]
	assert.True(t, ok)
}

// Synthetic: svcprop's multi-property format, built from svcprop(1) of
// Oracle Solaris 11.4 (OUTPUT FORMAT; examples 3, 8 and 9) and
// quote_for_shell() in illumos svcprop.c; no target showed this.
func TestParseSvcprop(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want map[string]string
	}{
		{
			name: "booleans and escaped spaces",
			out: "config/local_only boolean true\n" +
				"config/enable_tcpwrappers boolean false\n" +
				"start/exec astring /lib/svc/method/rpc-bind\\ start\n" +
				"general/entity_stability astring Uncommitted\n",
			want: map[string]string{
				"config/local_only":         "true",
				"config/enable_tcpwrappers": "false",
				"start/exec":                "/lib/svc/method/rpc-bind start",
				"general/entity_stability":  "Uncommitted",
			},
		},
		{
			name: "multiple values",
			out:  "config/nameserver net_address 10.22.33.44 10.44.33.11\n",
			want: map[string]string{"config/nameserver": "10.22.33.44 10.44.33.11"},
		},
		{
			name: "empty string and escaped quotes",
			out: "config/domain astring \"\"\n" +
				"config/quoted astring \\\"\\\"\n",
			want: map[string]string{"config/domain": "", "config/quoted": `""`},
		},
		{
			name: "escaped newline, backslash and metacharacters",
			out:  "config/banner astring line\\ one\\\nline\\ two\nstop/exec astring a\\\\b\\;\\&\\|\n",
			want: map[string]string{"config/banner": "line one\nline two", "stop/exec": `a\b;&|`},
		},
		{
			name: "nested property group and no trailing newline",
			out:  "pga/pgb/property astring 123",
			want: map[string]string{"pga/pgb/property": "123"},
		},
		{
			name: "no output",
			out:  "",
			want: map[string]string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseSvcprop(tt.out)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// Synthetic: malformed output; no target showed this.
func TestParseSvcpropMalformed(t *testing.T) {
	_, err := ParseSvcprop("config/local_only\n")
	assert.Error(t, err)

	_, err = ParseSvcprop("config/local_only boolean true\\")
	assert.Error(t, err)
}
