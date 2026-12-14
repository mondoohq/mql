// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"
)

func newIpadmPropertyTestResource(t *testing.T, protocol, name, stdout string) (*mqlSolarisIpadmProperty, error) {
	t.Helper()
	return newIpadmPropertyTestCommand(t, protocol, name, &mock.Command{Stdout: stdout})
}

func newIpadmPropertyTestCommand(t *testing.T, protocol, name string, result *mock.Command) (*mqlSolarisIpadmProperty, error) {
	t.Helper()
	cmd := "ipadm show-prop -c -o PROTO,PROPERTY,CURRENT,PERSISTENT,DEFAULT,POSSIBLE -p " + name + " " + protocol
	conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "solaris"}},
		mock.WithData(&mock.TomlData{Commands: map[string]*mock.Command{cmd: result}}))
	require.NoError(t, err)
	rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
	res, err := NewResource(rt, "solaris.ipadm.property", map[string]*llx.RawData{
		"protocol": llx.StringData(protocol),
		"name":     llx.StringData(name),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlSolarisIpadmProperty), nil
}

func TestSolarisIpadmPropertyAlias(t *testing.T) {
	// Solaris 11.4 SRU 86 accepts _send_redirects and prints send-redirects.
	p, err := newIpadmPropertyTestResource(t, "ipv4", "_send_redirects", "ipv4:send-redirects:off:off:on:on,off\n")
	require.NoError(t, err)
	assert.Equal(t, "_send_redirects", p.Name.Data)
	assert.Equal(t, "ipv4", p.Protocol.Data)
	assert.Equal(t, "off", p.Current.Data)
	assert.Equal(t, "on", p.Default.Data)
	assert.True(t, p.Exists.Data)
	id, err := p.id()
	require.NoError(t, err)
	assert.Equal(t, "solaris.ipadm.property/ipv4/_send_redirects", id)
}

func TestSolarisIpadmPropertyExactMatch(t *testing.T) {
	p, err := newIpadmPropertyTestResource(t, "tcp", "_conn_req_max_q", "tcp:_conn_req_max_q0:4096::4096:1-4294967295\ntcp:_conn_req_max_q:128:1024:128:1-4294967295\n")
	require.NoError(t, err)
	assert.Equal(t, "_conn_req_max_q", p.Name.Data)
	assert.Equal(t, "128", p.Current.Data)
	assert.Equal(t, "1024", p.Persistent.Data)
	assert.True(t, p.Exists.Data)
}

func TestSolarisIpadmPropertyNotFound(t *testing.T) {
	// More than one row and none named as asked: no way to pick one.
	_, err := newIpadmPropertyTestResource(t, "tcp", "_conn_req_max", "tcp:_conn_req_max_q0:4096::4096:1-4294967295\ntcp:_conn_req_max_q:128::128:1-4294967295\n")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")

	_, err = newIpadmPropertyTestResource(t, "tcp", "_conn_req_max_q", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestSolarisIpadmPropertyUnknown(t *testing.T) {
	assertMissing := func(t *testing.T, p *mqlSolarisIpadmProperty) {
		t.Helper()
		assert.False(t, p.Exists.Data)
		assert.Equal(t, "_forward_src_routed", p.Name.Data)
		assert.True(t, p.Current.IsNull())
		assert.True(t, p.Persistent.IsNull())
		assert.True(t, p.Default.IsNull())
		assert.Equal(t, []any{}, p.Possible.Data)
		id, err := p.id()
		require.NoError(t, err)
		assert.Equal(t, "solaris.ipadm.property/ipv6/_forward_src_routed", id)
	}

	t.Run("exit 1", func(t *testing.T) {
		// Measured: Solaris 11.4 SRU 97, mql#13639, 2026-12-08. Stderr and
		// exit code as reported; the stdout row is Synthetic from "current ?".
		p, err := newIpadmPropertyTestCommand(t, "ipv6", "_forward_src_routed", &mock.Command{
			Stdout:     "ipv6:_forward_src_routed:?:?:?:?\n",
			Stderr:     "ipadm: warning: cannot get property '_forward_src_routed' for 'ipv6': Unknown property\n",
			ExitStatus: 1,
		})
		require.NoError(t, err)
		assertMissing(t, p)
	})

	t.Run("not a valid property", func(t *testing.T) {
		// Measured: Solaris 11.4.86, OCI, 2026-12-10, with no_such_prop on
		// tcp; the name is swapped for the one under test.
		p, err := newIpadmPropertyTestCommand(t, "ipv6", "_forward_src_routed", &mock.Command{
			Stderr:     "ipadm: warning: '_forward_src_routed' is not a valid property; ignoring\nipadm: no valid protocol properties specified\n",
			ExitStatus: 1,
		})
		require.NoError(t, err)
		assertMissing(t, p)
	})
}

func TestSolarisIpadmPropertyCommandErrors(t *testing.T) {
	// Measured: Solaris 11.4.86, OCI, 2026-12-10. Empty stdout, exit 1.
	_, err := newIpadmPropertyTestCommand(t, "ipv7", "forwarding", &mock.Command{
		Stderr:     "ipadm: invalid protocol 'ipv7' specified\n",
		ExitStatus: 1,
	})
	require.Error(t, err)
	assert.NotErrorIs(t, err, llx.ErrForbidden)

	// Synthetic: libipadm status string for IPADM_EAUTH; no target showed this.
	_, err = newIpadmPropertyTestCommand(t, "tcp", "_conn_req_max_q", &mock.Command{
		Stderr:     "ipadm: Insufficient user authorizations\n",
		ExitStatus: 1,
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrForbidden)
}
