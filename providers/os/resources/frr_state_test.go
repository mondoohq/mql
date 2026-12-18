// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"errors"
	"strconv"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/frr"
	"go.mondoo.com/mql/utils/syncx"
)

// frrCmdConn answers a fixed set of commands, so the runtime accessors can
// be tested without a router.
type frrCmdConn struct {
	*mockConn
	out    map[string]string
	stderr map[string]string
	status map[string]int
	fail   map[string]bool
	// seen records every command in call order.
	seen []string
}

func (m *frrCmdConn) RunCommand(command string) (*shared.Command, error) {
	m.seen = append(m.seen, command)
	if m.fail[command] {
		return nil, errors.New("command not found")
	}
	return &shared.Command{
		Command:    command,
		Stdout:     bytes.NewBufferString(m.out[command]),
		Stderr:     bytes.NewBufferString(m.stderr[command]),
		ExitStatus: m.status[command],
	}, nil
}

func newFrrCmdConn() *frrCmdConn {
	return &frrCmdConn{
		mockConn: connWithPlatform("ubuntu"),
		out:      map[string]string{},
		stderr:   map[string]string{},
		status:   map[string]int{},
		fail:     map[string]bool{},
	}
}

func TestVtyshCommand(t *testing.T) {
	assert.Equal(t, `vtysh -c "show ip route json"`, vtyshCommand("show ip route json"))
	assert.Equal(t, `vtysh -c "show bgp vrf t-blue summary json"`,
		vtyshCommand("show bgp vrf t-blue summary json"))
}

func TestRunOutput(t *testing.T) {
	conn := newFrrCmdConn()
	conn.out["ip -j rule show"] = "[]"

	out, err := runOutput(conn, "ip -j rule show")
	require.NoError(t, err)
	assert.Equal(t, "[]", string(out))

	// A non-zero exit status is an error. A silent empty result would read
	// as a clean posture.
	conn.out["vtysh -c \"show vrf\""] = ""
	conn.stderr["vtysh -c \"show vrf\""] = "vtysh: not found"
	conn.status["vtysh -c \"show vrf\""] = 127
	_, err = runOutput(conn, "vtysh -c \"show vrf\"")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exit status 127")
	assert.Contains(t, err.Error(), "vtysh: not found")

	// A connection that cannot run commands at all is an error too.
	conn.fail["missing"] = true
	_, err = runOutput(conn, "missing")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot run")
}

func TestInitFrrRouteTable_Defaults(t *testing.T) {
	args, res, err := initFrrRouteTable(nil, map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Nil(t, res)
	assert.Equal(t, "", args["vrf"].Value)
	assert.Equal(t, "ipv4", args["afi"].Value)
	assert.Equal(t, int64(5000), args["limit"].Value)
	assert.Equal(t, "frr.routeTable/default/ipv4/limit/5000", args["__id"].Value)
}

func TestInitFrrRouteTable_Arguments(t *testing.T) {
	args, _, err := initFrrRouteTable(nil, map[string]*llx.RawData{
		"vrf":   llx.StringData("t-blue"),
		"afi":   llx.StringData("IPv6"),
		"limit": llx.IntData(10),
	})
	require.NoError(t, err)
	assert.Equal(t, "t-blue", args["vrf"].Value)
	assert.Equal(t, "ipv6", args["afi"].Value)
	assert.Equal(t, int64(10), args["limit"].Value)
	assert.Equal(t, "frr.routeTable/t-blue/ipv6/limit/10", args["__id"].Value)
}

// TestInitFrrRouteTable_Rejects covers the arguments that reach the vtysh
// command line. A VRF name from a query must not be able to change it.
func TestInitFrrRouteTable_Rejects(t *testing.T) {
	tests := []struct {
		name string
		args map[string]*llx.RawData
	}{
		{"command injection", map[string]*llx.RawData{"vrf": llx.StringData(`x"; reboot; "`)}},
		{"shell substitution", map[string]*llx.RawData{"vrf": llx.StringData("$(id)")}},
		{"space in name", map[string]*llx.RawData{"vrf": llx.StringData("a b")}},
		{"unknown address family", map[string]*llx.RawData{"afi": llx.StringData("ipv5")}},
		{"zero limit", map[string]*llx.RawData{"limit": llx.IntData(0)}},
		{"negative limit", map[string]*llx.RawData{"limit": llx.IntData(-1)}},
		{"wrong vrf type", map[string]*llx.RawData{"vrf": llx.IntData(1)}},
		{"wrong limit type", map[string]*llx.RawData{"limit": llx.StringData("many")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := initFrrRouteTable(nil, tc.args)
			require.Error(t, err)
		})
	}
}

func TestFrrRouteTableID(t *testing.T) {
	assert.Equal(t, "frr.routeTable/default/ipv4/limit/5000", frrRouteTableID("", "ipv4", 5000))
	assert.Equal(t, "frr.routeTable/cluster/ipv6/limit/10", frrRouteTableID("cluster", "ipv6", 10))
	assert.Equal(t, "default", vrfKey(""))
	assert.Equal(t, "cluster", vrfKey("cluster"))
	assert.NotEqual(t, frrRouteTableID("cluster", "ipv4", 10), frrRouteTableID("cluster", "ipv4", 100))
}

func TestValidateFrrLimitMatchesPlatformInt(t *testing.T) {
	maxInt := int64(^uint(0) >> 1)
	assert.NoError(t, validateFrrLimit("frr.routeTable", maxInt))
	assert.Error(t, validateFrrLimit("frr.routeTable", 0))
	if strconv.IntSize == 32 {
		assert.Error(t, validateFrrLimit("frr.routeTable", maxInt+1))
	}
}

func TestRouteTableResourcesWithDifferentLimitsAreNotReused(t *testing.T) {
	runtime := plugin.NewRuntime(nil, nil, false, nil, nil, nil, nil, nil)
	first, err := NewResource(runtime, "frr.routeTable", map[string]*llx.RawData{
		"vrf": llx.StringData("cluster"), "afi": llx.StringData("ipv4"), "limit": llx.IntData(10),
	})
	require.NoError(t, err)
	second, err := NewResource(runtime, "frr.routeTable", map[string]*llx.RawData{
		"vrf": llx.StringData("cluster"), "afi": llx.StringData("ipv4"), "limit": llx.IntData(100),
	})
	require.NoError(t, err)
	assert.NotSame(t, first, second)
	assert.NotEqual(t, first.MqlID(), second.MqlID())
}

// Synthetic: a rule list before and after an earlier rule at the same
// priority is removed; no target showed this. The id of a rule must not
// depend on its position, and two identical rules must still differ.
func TestFrrRuleIDsDoNotDependOnPosition(t *testing.T) {
	newRuntime := func() *plugin.Runtime {
		return plugin.NewRuntime(nil, nil, false, nil, nil, nil, nil, nil)
	}
	blue := frr.RoutingRule{Priority: 1000, L3mdev: true}
	tenant := frr.RoutingRule{Priority: 1000, Source: "10.0.0.0/8", Table: "1005", TableID: 1005}

	before, err := createFrrRules(newRuntime(), "frr.routingRules", []frr.RoutingRule{blue, tenant, tenant})
	require.NoError(t, err)
	after, err := createFrrRules(newRuntime(), "frr.routingRules", []frr.RoutingRule{tenant, tenant})
	require.NoError(t, err)

	id := func(r any) string { return r.(*mqlFrrRoutingRule).MqlID() }
	assert.Equal(t, id(before[1]), id(after[0]))
	assert.Equal(t, id(before[2]), id(after[1]))
	assert.NotEqual(t, id(before[1]), id(before[2]))
}

// Measured: openSUSE Leap 15.6, FRR 8.5.6 (frr-8.5.6-150500.4.36.1), as a
// user other than root, 2026-12-04. The packaged PAM policy allows only
// root. vtysh exits 0 and writes nothing to stdout.
const frrPAMRefusalStderr = "% Can't open configuration file /etc/frr/vtysh.conf due to 'Permission denied'.\n" +
	"vtysh_pam: Failure to initialize pam: Permission denied(6)vtysh_pam: Failed in account validation: Permission denied(6)"

// Measured: frrouting/frr:latest (FRR 8.4), as nobody, 2026-12-04. The
// same answer comes from a host whose daemons are stopped, so it is not
// classified as a refusal.
const frrNoDaemonsStderr = "% Can't open configuration file /etc/frr/vtysh.conf due to 'No such file or directory'.\n" +
	"Exiting: failed to connect to any daemons.\n" +
	"Hint: if this seems wrong, try running me as a privileged user!\n"

func frrCmdRuntime(conn shared.Connection) *plugin.Runtime {
	return &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
		Callback:   &providerCallbacks{},
	}
}

func TestRunOutput_VtyshRefusal(t *testing.T) {
	cmd := vtyshCommand("show evpn vni json")

	t.Run("pam refusal with exit 0 is forbidden", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.stderr[cmd] = frrPAMRefusalStderr
		_, err := runOutput(conn, cmd)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden), err.Error())
		assert.Contains(t, err.Error(), "vtysh_pam: Failure to initialize pam")
	})

	// Synthetic: a PAM refusal with a non-zero exit status; no target
	// showed this.
	t.Run("pam refusal with non-zero exit is forbidden", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.stderr[cmd] = frrPAMRefusalStderr
		conn.status[cmd] = 1
		_, err := runOutput(conn, cmd)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})

	t.Run("no daemons is an unclassified error", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.stderr[cmd] = frrNoDaemonsStderr
		conn.status[cmd] = 1
		_, err := runOutput(conn, cmd)
		require.Error(t, err)
		assert.False(t, errors.Is(err, llx.ErrForbidden))
		assert.Contains(t, err.Error(), "failed to connect to any daemons")
	})

	// Synthetic: a command that legitimately prints nothing while vtysh
	// warns about its own config; no target showed this.
	t.Run("empty output with an unrelated warning is not an error", func(t *testing.T) {
		conn := newFrrCmdConn()
		conn.stderr[cmd] = "% Can't open configuration file /etc/frr/vtysh.conf due to 'Permission denied'.\n"
		out, err := runOutput(conn, cmd)
		require.NoError(t, err)
		assert.Empty(t, out)
	})
}

func TestFrrRouteTable_VtyshRefusal(t *testing.T) {
	cmd := vtyshCommand("show ip route json")
	load := func(t *testing.T, conn *frrCmdConn) (*frr.RouteTable, error) {
		t.Helper()
		res, err := NewResource(frrCmdRuntime(conn), "frr.routeTable", map[string]*llx.RawData{})
		require.NoError(t, err)
		return res.(*mqlFrrRouteTable).load()
	}

	t.Run("refusal is forbidden with structured errors", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		conn := newFrrCmdConn()
		conn.stderr[cmd] = frrPAMRefusalStderr
		_, err := load(t, conn)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})

	t.Run("refusal keeps the empty table without structured errors", func(t *testing.T) {
		require.False(t, plugin.StructuredErrors())
		conn := newFrrCmdConn()
		conn.stderr[cmd] = frrPAMRefusalStderr
		table, err := load(t, conn)
		require.NoError(t, err)
		assert.Equal(t, int64(0), table.Total)
	})

	t.Run("empty output without a refusal is an empty table", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		table, err := load(t, newFrrCmdConn())
		require.NoError(t, err)
		assert.Equal(t, int64(0), table.Total)
	})

	t.Run("no daemons stays an unclassified error", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		conn := newFrrCmdConn()
		conn.stderr[cmd] = frrNoDaemonsStderr
		conn.status[cmd] = 1
		_, err := load(t, conn)
		require.Error(t, err)
		assert.False(t, errors.Is(err, llx.ErrForbidden))
	})

	// Measured: openSUSE Leap 15.6, FRR 8.5.6, as root, 2026-12-04 (one
	// prefix of the answer).
	t.Run("routes are read", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		conn := newFrrCmdConn()
		conn.out[cmd] = `{"172.17.0.0/16":[{"prefix":"172.17.0.0/16","prefixLen":16,"protocol":"connected","vrfId":0,"vrfName":"default","selected":true,"installed":true,"table":254,"nexthops":[{"flags":3,"fib":true,"directlyConnected":true,"interfaceIndex":11,"interfaceName":"eth0","active":true}]}]}`
		table, err := load(t, conn)
		require.NoError(t, err)
		assert.Equal(t, int64(1), table.Total)
	})
}

func TestFrrVrfs_VtyshRefusal(t *testing.T) {
	newConn := func() *frrVersionConn {
		conn := &frrVersionConn{frrCmdConn: newFrrCmdConn(), fs: afero.NewMemMapFs()}
		conn.stderr[vtyshCommand("show vrf")] = frrPAMRefusalStderr
		conn.out["ip -j link show type vrf"] = "[]"
		return conn
	}
	load := func(t *testing.T, conn *frrVersionConn) error {
		t.Helper()
		res, err := NewResource(frrCmdRuntime(conn), "frr", map[string]*llx.RawData{})
		require.NoError(t, err)
		_, err = res.(*mqlFrr).loadVRFs()
		return err
	}

	t.Run("refusal is forbidden with structured errors", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		assert.True(t, errors.Is(load(t, newConn()), llx.ErrForbidden))
	})

	t.Run("refusal keeps the kernel view without structured errors", func(t *testing.T) {
		require.False(t, plugin.StructuredErrors())
		assert.NoError(t, load(t, newConn()))
	})
}
