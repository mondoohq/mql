// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package eos

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseLoggingConfig_Full(t *testing.T) {
	cfg := `!
logging on
logging host 192.168.100.201
logging host 192.168.100.202 514
logging host 192.168.100.203 601 protocol tcp
logging vrf MGMT host 10.9.9.9 514
logging trap informational
logging console errors
logging monitor debugging
logging buffered 10000 informational
logging persistent 32768
logging source-interface Management1
logging facility local6
logging format timestamp high-resolution
logging format hostname fqdn
logging format rfc5424
logging synchronous
!
`
	c := ParseLoggingConfig(cfg)
	assert.True(t, c.Enabled)
	assert.Equal(t, "informational", c.TrapSeverity)
	assert.Equal(t, "errors", c.ConsoleSeverity)
	assert.Equal(t, "debugging", c.MonitorSeverity)
	assert.Equal(t, "informational", c.BufferedSeverity)
	assert.Equal(t, 10000, c.BufferedSize)
	assert.True(t, c.PersistentEnabled)
	assert.Equal(t, 32768, c.PersistentSize)
	assert.Equal(t, "Management1", c.SourceInterface)
	assert.Equal(t, "local6", c.Facility)
	assert.Equal(t, "high-resolution", c.TimestampFormat)
	assert.Equal(t, "fqdn", c.HostnameFormat)
	assert.True(t, c.Rfc5424Format)
	assert.True(t, c.Synchronous)

	require.Len(t, c.Hosts, 4)
	// Port and protocol fall back to what EOS uses when the line omits them,
	// and a line naming no routing instance uses the default one.
	assert.Equal(t, LoggingHost{Host: "192.168.100.201", Port: 514, Protocol: "udp", VRF: "default"}, c.Hosts[0])
	assert.Equal(t, LoggingHost{Host: "192.168.100.202", Port: 514, Protocol: "udp", VRF: "default"}, c.Hosts[1])
	assert.Equal(t, LoggingHost{Host: "192.168.100.203", Port: 601, Protocol: "tcp", VRF: "default"}, c.Hosts[2])
	assert.Equal(t, LoggingHost{Host: "10.9.9.9", Port: 514, Protocol: "udp", VRF: "MGMT"}, c.Hosts[3])
}

// Synthetic: EOS accepts `logging vrf default host X` and `logging host X` for
// the same collector, so a `no` line written one way removes a host
// configured the other way; no target showed this.
func TestParseLoggingConfig_DefaultVrfSpelledOut(t *testing.T) {
	c := ParseLoggingConfig(`logging vrf default host 10.0.0.1
logging host 10.0.0.2
no logging vrf default host 10.0.0.2
`)
	require.Len(t, c.Hosts, 1)
	assert.Equal(t, LoggingHost{Host: "10.0.0.1", Port: 514, Protocol: "udp", VRF: "default"}, c.Hosts[0])
}

func TestParseLoggingConfig_NoConfig(t *testing.T) {
	// A device with no logging lines still logs (EOS default), but ships
	// nothing off-box — which is the finding callers care about.
	c := ParseLoggingConfig("")
	assert.True(t, c.Enabled)
	assert.Empty(t, c.Hosts)
	// Severities stay empty rather than being filled with a guessed default.
	assert.Empty(t, c.TrapSeverity)
	assert.Empty(t, c.ConsoleSeverity)
	assert.Empty(t, c.MonitorSeverity)
	assert.False(t, c.PersistentEnabled)
	// With no `logging format hostname`, messages carry the bare hostname.
	assert.Equal(t, "hostname", c.HostnameFormat)
}

func TestParseLoggingConfig_Disabled(t *testing.T) {
	cfg := `no logging on
no logging console
no logging monitor
no logging buffered
`
	c := ParseLoggingConfig(cfg)
	assert.False(t, c.Enabled)
	assert.Equal(t, "disabled", c.ConsoleSeverity)
	assert.Equal(t, "disabled", c.MonitorSeverity)
	assert.Equal(t, "disabled", c.BufferedSeverity)
}

func TestParseLoggingConfig_ExplicitDisabledKeyword(t *testing.T) {
	// EOS also accepts `disabled` as the severity token itself.
	cfg := `logging trap disabled
logging buffered disabled
`
	c := ParseLoggingConfig(cfg)
	assert.Equal(t, "disabled", c.TrapSeverity)
	assert.Equal(t, "disabled", c.BufferedSeverity)
	assert.Equal(t, 0, c.BufferedSize)
}

func TestParseLoggingConfig_NegatedHostIsRemoved(t *testing.T) {
	// A config diff can add then remove a collector; the removal must win so
	// we never report a collector the device no longer ships to.
	cfg := `logging host 10.0.0.1
logging host 10.0.0.2
no logging host 10.0.0.1
`
	c := ParseLoggingConfig(cfg)
	require.Len(t, c.Hosts, 1)
	assert.Equal(t, "10.0.0.2", c.Hosts[0].Host)
}

func TestParseLoggingConfig_BufferedSeverityWithoutSize(t *testing.T) {
	cfg := `logging buffered warnings
`
	c := ParseLoggingConfig(cfg)
	assert.Equal(t, "warnings", c.BufferedSeverity)
	assert.Equal(t, 0, c.BufferedSize)
}

func TestParseLoggingConfig_VrfSourceInterface(t *testing.T) {
	cfg := `logging vrf MGMT source-interface Management1
`
	c := ParseLoggingConfig(cfg)
	assert.Equal(t, "Management1", c.SourceInterface)
}

func TestParseLoggingConfig_IgnoresInterfaceLoggingCommands(t *testing.T) {
	// `logging event ...` is a valid interface sub-command. Only top-level
	// lines are syslog configuration, so an indented block must not be able
	// to contribute a collector or a severity.
	cfg := `interface Ethernet1
   logging event link-status
   logging event congestion-drops
   logging host 10.6.6.6
   logging trap debugging
logging host 10.0.0.1
`
	c := ParseLoggingConfig(cfg)
	require.Len(t, c.Hosts, 1)
	assert.Equal(t, "10.0.0.1", c.Hosts[0].Host)
	assert.Empty(t, c.TrapSeverity)
}

func TestParseLoggingConfig_IgnoresUnrelatedLines(t *testing.T) {
	// "logging" appears inside other config contexts (ACL rules, BGP). Only
	// top-level `logging ...` lines belong to the syslog configuration.
	cfg := `router bgp 65001
   bgp log-neighbor-changes
ip access-list standard MGMT
   10 permit 10.0.0.0/8 log
logging host 10.0.0.1
`
	c := ParseLoggingConfig(cfg)
	require.Len(t, c.Hosts, 1)
	assert.Equal(t, "10.0.0.1", c.Hosts[0].Host)
}

// Measured: cEOS 4.33.8M, from the issue report. `show running-config all`
// renders no `logging monitor` line and renders the default hostname format
// as `no logging format hostname`.
func TestParseLoggingConfig_RunningConfigAllDefaults(t *testing.T) {
	c := ParseLoggingConfig(`logging trap warnings
logging console informational
no logging format hostname
`)
	assert.Empty(t, c.MonitorSeverity)
	assert.Equal(t, "hostname", c.HostnameFormat)
	assert.Equal(t, "warnings", c.TrapSeverity)
	assert.Equal(t, "informational", c.ConsoleSeverity)
}

// Synthetic: the two configurable hostname formats, and a later negation
// returning to the default; no target showed this.
func TestParseLoggingConfig_HostnameFormat(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  string
		want string
	}{
		{"fqdn", "logging format hostname fqdn\n", "fqdn"},
		{"ipv4", "logging format hostname ipv4\n", "ipv4"},
		{"negated after fqdn", "logging format hostname fqdn\nno logging format hostname\n", "hostname"},
		{"truncated line keeps the default", "logging format hostname\n", "hostname"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ParseLoggingConfig(tc.cfg).HostnameFormat)
		})
	}
}

// Measured: cEOS 4.33.8M, from the issue report (the `show logging` summary
// lines quoted there).
const showLoggingCEOS4338M = `Console logging: level informational
Monitor logging: level informational
Trap logging: level warnings
Hostname format: Hostname only
`

func TestParseMonitorSeverity_Measured(t *testing.T) {
	sev, ok := ParseMonitorSeverity(showLoggingCEOS4338M)
	require.True(t, ok)
	assert.Equal(t, "informational", sev)
}

// Synthetic: other levels, a disabled destination, indentation, and malformed
// output; no target showed these.
func TestParseMonitorSeverity_Synthetic(t *testing.T) {
	for _, tc := range []struct {
		name   string
		output string
		want   string
		ok     bool
	}{
		{"debugging", "Monitor logging: level debugging\n", "debugging", true},
		{"errors, indented", "Syslog logging: enabled\n    Monitor logging: level errors\n", "errors", true},
		{"disabled", "Monitor logging: disabled\n", "disabled", true},
		{"first line wins over the log buffer", "Monitor logging: level critical\nLog Buffer:\nMonitor logging: level debugging\n", "critical", true},
		{"buffered message is not a setting", "Dec  4 10:00:00 sw1 Cli: Monitor logging: level debugging\n", "", false},
		{"no monitor line", "Console logging: level informational\n", "", false},
		{"empty output", "", "", false},
		{"level without a token", "Monitor logging: level\n", "", false},
		{"unknown shape", "Monitor logging: something else entirely\n", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sev, ok := ParseMonitorSeverity(tc.output)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.want, sev)
		})
	}
}

func TestEffectiveMonitorSeverity(t *testing.T) {
	t.Run("configured line answers without asking the device", func(t *testing.T) {
		sev, err := EffectiveMonitorSeverity("errors", func() (string, error) {
			t.Fatal("show logging must not run when the running-config sets the level")
			return "", nil
		})
		require.NoError(t, err)
		assert.Equal(t, "errors", sev)
	})

	// Measured: cEOS 4.33.8M, from the issue report.
	t.Run("default read from show logging", func(t *testing.T) {
		sev, err := EffectiveMonitorSeverity("", func() (string, error) { return showLoggingCEOS4338M, nil })
		require.NoError(t, err)
		assert.Equal(t, "informational", sev)
	})

	// Synthetic: a refused command and output without the line are errors,
	// never an empty severity; no target showed this.
	t.Run("command failure is returned", func(t *testing.T) {
		refused := errors.New("refused")
		_, err := EffectiveMonitorSeverity("", func() (string, error) { return "", refused })
		assert.ErrorIs(t, err, refused)
	})
	t.Run("output without a monitor line is an error", func(t *testing.T) {
		_, err := EffectiveMonitorSeverity("", func() (string, error) { return "Console logging: level errors\n", nil })
		assert.Error(t, err)
	})
}
