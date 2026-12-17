// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/powershell"
	"go.mondoo.com/mql/providers/os/resources/windows"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/syncx"
)

// firewallConn serves the two firewall scripts and counts the filter runs.
type firewallConn struct {
	shared.Connection
	rules      string
	filters    string
	filterErr  error
	filterRuns atomic.Int32
}

func (c *firewallConn) RunCommand(command string) (*shared.Command, error) {
	out := ""
	switch command {
	case powershell.Encode(windows.FIREWALL_RULES):
		out = c.rules
	case powershell.Encode(windows.FIREWALL_RULE_FILTERS):
		c.filterRuns.Add(1)
		if c.filterErr != nil {
			return nil, c.filterErr
		}
		out = c.filters
	default:
		return nil, errors.New("unexpected command")
	}
	return &shared.Command{Stdout: bytes.NewBufferString(out), Stderr: &bytes.Buffer{}}, nil
}

// firewallRules lists the rules on conn, keyed by InstanceID.
func firewallRules(t *testing.T, conn *firewallConn) map[string]*mqlWindowsFirewallRule {
	t.Helper()
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
	fw, err := CreateResource(runtime, "windows.firewall", map[string]*llx.RawData{})
	require.NoError(t, err)
	rules := fw.(*mqlWindowsFirewall).GetRules()
	require.NoError(t, rules.Error)
	res := make(map[string]*mqlWindowsFirewallRule, len(rules.Data))
	for _, r := range rules.Data {
		rule := r.(*mqlWindowsFirewallRule)
		res[rule.InstanceID.Data] = rule
	}
	return res
}

// Measured: Windows Server 2022, both scripts run elevated and cut down to
// eight rules; see windows/live_fixtures_test.go.
func liveFirewallConn(t *testing.T) *firewallConn {
	t.Helper()
	rules, err := os.ReadFile("windows/testdata/firewall-rules-2022.json")
	require.NoError(t, err)
	filters, err := os.ReadFile("windows/testdata/firewall-rule-filters-2022.json")
	require.NoError(t, err)
	return &firewallConn{rules: string(rules), filters: string(filters)}
}

// readFirewallConditions reads every condition of a rule and returns the
// responses the provider sends for them, keyed by field name.
func readFirewallConditions(r *mqlWindowsFirewallRule) map[string]*plugin.DataRes {
	list := types.Array(types.String)
	return map[string]*plugin.DataRes{
		"protocol":            r.GetProtocol().ToDataRes(types.String),
		"localPorts":          r.GetLocalPorts().ToDataRes(list),
		"remotePorts":         r.GetRemotePorts().ToDataRes(list),
		"icmpTypes":           r.GetIcmpTypes().ToDataRes(list),
		"localAddresses":      r.GetLocalAddresses().ToDataRes(list),
		"remoteAddresses":     r.GetRemoteAddresses().ToDataRes(list),
		"program":             r.GetProgram().ToDataRes(types.String),
		"serviceName":         r.GetServiceName().ToDataRes(types.String),
		"interfaceTypes":      r.GetInterfaceTypes().ToDataRes(list),
		"authorizedUsers":     r.GetAuthorizedUsers().ToDataRes(types.String),
		"authorizedComputers": r.GetAuthorizedComputers().ToDataRes(types.String),
	}
}

func TestFirewallRuleConditionsAreLazy(t *testing.T) {
	conn := liveFirewallConn(t)
	rules := firewallRules(t, conn)
	require.Len(t, rules, 8)

	winrm := rules["WINRM-HTTP-In-TCP"]
	require.NotNil(t, winrm)
	assert.Equal(t, int64(1), winrm.GetDirection().Data)
	assert.Equal(t, int32(0), conn.filterRuns.Load(), "listing rules must not read the filters")

	assert.Equal(t, []any{"5985"}, winrm.GetLocalPorts().Data)
	assert.Equal(t, int32(1), conn.filterRuns.Load())

	// Every field reads its own property of its own filter.
	rs := rules["CoreNet-ICMP6-RS-Out"]
	require.NotNil(t, rs)
	assert.Equal(t, "ICMPv6", rs.GetProtocol().Data)
	assert.Equal(t, []any{"RPC"}, rs.GetLocalPorts().Data)
	assert.Equal(t, []any{"Any"}, rs.GetRemotePorts().Data)
	assert.Equal(t, []any{"133"}, rs.GetIcmpTypes().Data)
	assert.Equal(t, []any{"Any"}, rs.GetLocalAddresses().Data)
	assert.Equal(t, []any{"LocalSubnet6", "ff02::2", "fe80::/64"}, rs.GetRemoteAddresses().Data)
	assert.Equal(t, "System", rs.GetProgram().Data)
	assert.Equal(t, "Any", rs.GetServiceName().Data)
	assert.Equal(t, []any{"Any"}, rs.GetInterfaceTypes().Data)
	assert.Equal(t, int32(1), conn.filterRuns.Load())
}

func TestFirewallRuleSecurityConditions(t *testing.T) {
	// Synthetic: distinct user and computer descriptors, so that swapping the
	// two fails; every captured rule reports Any for both.
	conn := &firewallConn{
		rules:   `[{"InstanceID":"r1"}]`,
		filters: `{"Security":[{"InstanceID":"r1","RemoteUser":"O:LSD:(A;;CC;;;BA)","RemoteMachine":"O:LSD:(A;;CC;;;DC)"}]}`,
	}
	rule := firewallRules(t, conn)["r1"]
	require.NotNil(t, rule)
	assert.Equal(t, "O:LSD:(A;;CC;;;BA)", rule.GetAuthorizedUsers().Data)
	assert.Equal(t, "O:LSD:(A;;CC;;;DC)", rule.GetAuthorizedComputers().Data)
}

// The executor reads fields of different rules concurrently. Run with -race.
func TestFirewallRuleFiltersRunOnce(t *testing.T) {
	read := func(conn *firewallConn) {
		var wg sync.WaitGroup
		for _, rule := range firewallRules(t, conn) {
			wg.Go(func() { readFirewallConditions(rule) })
		}
		wg.Wait()
	}

	t.Run("success", func(t *testing.T) {
		conn := liveFirewallConn(t)
		read(conn)
		assert.Equal(t, int32(1), conn.filterRuns.Load())
	})

	// Synthetic: the script fails as a whole; no target showed this. The rules
	// still list, every condition reports the error, and nothing is retried.
	t.Run("failure", func(t *testing.T) {
		conn := liveFirewallConn(t)
		conn.filterErr = errors.New("connection lost")
		read(conn)
		for id, rule := range firewallRules(t, conn) {
			for field, res := range readFirewallConditions(rule) {
				assert.Contains(t, res.Error, "connection lost", "%s %s", id, field)
			}
		}
		// Two scans (two runtimes), one run each.
		assert.Equal(t, int32(2), conn.filterRuns.Load())
	})
}

func TestFirewallRuleConditionPresence(t *testing.T) {
	// Synthetic: a rule without filter objects, and one whose filters carry no
	// values; no target showed either.
	conn := &firewallConn{
		rules: `[{"InstanceID":"absent"},{"InstanceID":"empty"}]`,
		filters: `{"Port":[{"InstanceID":"empty"}],"Address":[{"InstanceID":"empty"}],` +
			`"Application":[{"InstanceID":"empty"}],"Service":[{"InstanceID":"empty"}],` +
			`"InterfaceType":[{"InstanceID":"empty"}],"Security":[{"InstanceID":"empty"}]}`,
	}
	rules := firewallRules(t, conn)

	// An absent filter must reach MQL as null, not as an empty value. A
	// rule with no application filter reporting program "" would state as
	// fact that the rule is scoped to no program, and a check written as
	// program != "" would pass on a condition that was never read.
	for field, res := range readFirewallConditions(rules["absent"]) {
		assert.Empty(t, res.Error, field)
		require.NotNil(t, res.Data, field)
		assert.True(t, res.Data.IsNil(), field)
	}

	// A filter that is present but carries no value is a real, empty value.
	for field, res := range readFirewallConditions(rules["empty"]) {
		assert.Empty(t, res.Error, field)
		require.NotNil(t, res.Data, field)
		assert.False(t, res.Data.IsNil(), field)
	}
	assert.Equal(t, []any{}, rules["empty"].GetLocalPorts().Data)
}

func TestFirewallRuleRefusedFilters(t *testing.T) {
	// Measured: Windows Server 2022 pt-BR (10.0.20348), FIREWALL_RULE_FILTERS
	// run as a standard user, 2026-12-06, cut down to the CoreNet-DHCP-In rule.
	filters := `{"Port":[],"Address":[],` +
		`"Application":[{"InstanceID":"CoreNet-DHCP-In","Program":"C:\\Windows\\system32\\svchost.exe"}],` +
		`"Service":[{"InstanceID":"CoreNet-DHCP-In","Service":"dhcp"}],` +
		`"InterfaceType":[],` +
		`"Security":[{"InstanceID":"CoreNet-DHCP-In","RemoteUser":"Any","RemoteMachine":"Any"}],` +
		`"Errors":[{"Filter":"Port","Denied":true,"Message":"Acesso negado. "},` +
		`{"Filter":"Address","Denied":true,"Message":"Acesso negado. "},` +
		`{"Filter":"InterfaceType","Denied":true,"Message":"Acesso negado. "}]}`
	refused := []string{
		"protocol", "localPorts", "remotePorts", "icmpTypes",
		"localAddresses", "remoteAddresses", "interfaceTypes",
	}
	read := func(t *testing.T) map[string]*plugin.DataRes {
		conn := &firewallConn{rules: `[{"InstanceID":"CoreNet-DHCP-In"}]`, filters: filters}
		rule := firewallRules(t, conn)["CoreNet-DHCP-In"]
		require.NotNil(t, rule)
		res := readFirewallConditions(rule)
		// The collections that were read keep their values.
		assert.Equal(t, `C:\Windows\system32\svchost.exe`, rule.Program.Data)
		assert.Equal(t, "dhcp", rule.ServiceName.Data)
		assert.Equal(t, "Any", rule.AuthorizedUsers.Data)
		assert.Equal(t, "Any", rule.AuthorizedComputers.Data)
		return res
	}

	t.Run("v13 behavior keeps the conditions null", func(t *testing.T) {
		require.False(t, plugin.StructuredErrors())
		res := read(t)
		for _, field := range refused {
			assert.Empty(t, res[field].Error, field)
			assert.True(t, res[field].Data.IsNil(), field)
		}
	})

	t.Run("structured errors", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		res := read(t)
		for _, field := range refused {
			assert.Contains(t, res[field].Error, "Acesso negado.", field)
			require.NotNil(t, res[field].ErrorDetail, field)
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, res[field].ErrorDetail.Kind, field)
		}
	})
}

func TestFirewallFilterError(t *testing.T) {
	failed := map[string]windows.WindowsFirewallFilterError{
		windows.FirewallPortFilter:    {Filter: "Port", Denied: true, Message: "Acesso negado. "},
		windows.FirewallServiceFilter: {Filter: "Service", Denied: false, Message: "Invalid class"},
	}

	t.Run("v13 behavior keeps the conditions null", func(t *testing.T) {
		require.False(t, plugin.StructuredErrors())
		assert.NoError(t, firewallFilterError(failed, windows.FirewallPortFilter))
	})

	t.Run("structured errors", func(t *testing.T) {
		enableStructuredErrorsForTest(t)

		// A refused collection is Forbidden, whatever language the message is in.
		err := firewallFilterError(failed, windows.FirewallPortFilter)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
		assert.Contains(t, err.Error(), "Acesso negado.")

		// Any other failure is an error, but not a refusal.
		err = firewallFilterError(failed, windows.FirewallServiceFilter)
		require.Error(t, err)
		assert.False(t, errors.Is(err, llx.ErrForbidden))

		// A collection that was read reports its data.
		assert.NoError(t, firewallFilterError(failed, windows.FirewallApplicationFilter))
	})
}
