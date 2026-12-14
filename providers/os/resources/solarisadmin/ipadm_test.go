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

func readFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return string(b)
}

func findProp(props []IpadmProperty, iface, proto, name string) *IpadmProperty {
	for i := range props {
		p := &props[i]
		if p.Interface == iface && p.Protocol == proto && p.Name == name {
			return p
		}
	}
	return nil
}

func TestParseShowProp(t *testing.T) {
	// Measured: Solaris 11.4.86, OCI, 2026-12-07. `ipadm show-prop -c -o
	// PROTO,PROPERTY,CURRENT,PERSISTENT,DEFAULT,POSSIBLE` as root; the
	// parsable output leaves an unset cell empty, it never prints "--".
	props, err := ParseShowProp(readFixture(t, "ipadm-show-prop.txt"))
	require.NoError(t, err)
	require.Len(t, props, 66)

	fwd := findProp(props, "", "ipv4", "forwarding")
	require.NotNil(t, fwd)
	require.NotNil(t, fwd.Current)
	assert.Equal(t, "off", *fwd.Current)
	assert.Nil(t, fwd.Persistent, "an empty PERSISTENT cell is not set")
	require.NotNil(t, fwd.Default)
	assert.Equal(t, "off", *fwd.Default)
	assert.Equal(t, []string{"on", "off"}, fwd.Possible)

	ports := findProp(props, "", "tcp", "extra-priv-ports")
	require.NotNil(t, ports)
	assert.Equal(t, "2049,4045,20048", *ports.Current, "a list value stays one string")
	assert.Equal(t, []string{"1-65535"}, ports.Possible, "a range is one item")

	cong := findProp(props, "", "tcp", "cong-enabled")
	require.NotNil(t, cong)
	assert.Equal(t, "newreno,cubic,dctcp,highspeed,vegas", *cong.Current)
	assert.Equal(t, "newreno,cubic,dctcp,highspeed,vegas", *cong.Persistent)
	assert.Equal(t, []string{"newreno", "cubic", "dctcp", "highspeed", "vegas"}, cong.Possible)

	ignore := findProp(props, "", "dhcpv4", "param-ignore-list")
	require.NotNil(t, ignore)
	assert.Nil(t, ignore.Current, "an empty CURRENT cell is null")
	assert.Nil(t, ignore.Default)
	assert.Equal(t, []string{}, ignore.Possible)

	req := findProp(props, "", "dhcpv4", "param-request-list")
	require.NotNil(t, req)
	assert.Equal(t, []string{}, req.Possible, "an empty POSSIBLE cell is unbounded")
}

func TestParseShowPropPrivate(t *testing.T) {
	// Measured: Solaris 11.4.86, OCI, 2026-12-07. `ipadm show-prop -c -o ...
	// -p _conn_req_max_q tcp` and `-p _respond_to_echo_broadcast ip`; the
	// full list leaves both out.
	props, err := ParseShowProp("tcp:_conn_req_max_q:128::128:1-4294967295\n")
	require.NoError(t, err)
	require.Len(t, props, 1)
	assert.Equal(t, "_conn_req_max_q", props[0].Name)
	assert.Equal(t, "128", *props[0].Current)
	assert.Nil(t, props[0].Persistent)

	props, err = ParseShowProp("ip:_respond_to_echo_broadcast:1::1:0,1\n")
	require.NoError(t, err)
	assert.Equal(t, "ip", props[0].Protocol)
	assert.Equal(t, []string{"0", "1"}, props[0].Possible)

	// Measured: the same host after `ipadm set-prop -p _conn_req_max_q=4096 tcp`.
	props, err = ParseShowProp("tcp:_conn_req_max_q:4096:4096:128:1-4294967295\n")
	require.NoError(t, err)
	assert.Equal(t, "4096", *props[0].Current)
	assert.Equal(t, "4096", *props[0].Persistent)

	// Measured: a property ipadm does not know on the protocol prints only
	// warnings to stderr and nothing to stdout (exit 1 on 11.4.86,
	// 2026-12-10; see TestIpadmUnknownProperty).
	props, err = ParseShowProp("")
	require.NoError(t, err)
	assert.Empty(t, props)
}

func TestParseShowIfprop(t *testing.T) {
	// Measured: Solaris 11.4.86, OCI, 2026-12-07. `ipadm show-ifprop -c -o
	// IFNAME,PROTO,PROPERTY,CURRENT,PERSISTENT,DEFAULT,POSSIBLE` as root.
	props, err := ParseShowIfprop(readFixture(t, "ipadm-show-ifprop.txt"))
	require.NoError(t, err)
	require.Len(t, props, 22)

	fwd := findProp(props, "net0", "ipv4", "forwarding")
	require.NotNil(t, fwd)
	assert.Equal(t, "off", *fwd.Current)
	assert.Nil(t, fwd.Persistent)

	mtu := findProp(props, "lo0", "ipv6", "mtu")
	require.NotNil(t, mtu)
	assert.Equal(t, "8252", *mtu.Current)
	assert.Equal(t, []string{"1280-8252"}, mtu.Possible)

	lso := findProp(props, "net0", "ipv4", "lso")
	require.NotNil(t, lso)
	assert.Nil(t, lso.Current, "lso reports no current value on this interface")
	assert.Equal(t, []string{"on", "off"}, lso.Possible)
}

func TestParseShowPropPlaceholders(t *testing.T) {
	// Synthetic: ipadm(8) documents "--" (not set) and "?" (unknown) cells;
	// the parsable output of the measured host printed neither.
	props, err := ParseShowProp("ipv4:x:?:--:--:--\n")
	require.NoError(t, err)
	assert.Nil(t, props[0].Current)
	assert.Nil(t, props[0].Persistent)
	assert.Nil(t, props[0].Default)
	assert.Equal(t, []string{}, props[0].Possible)
}

func TestParseShowPropFieldCount(t *testing.T) {
	// Measured: an interface row (show-ifprop layout) read as a protocol row.
	_, err := ParseShowProp("net0:ipv4:forwarding:off::off:on,off\n")
	assert.Error(t, err)
}

func TestSplitParsable(t *testing.T) {
	// Synthetic: ipadm(8) escapes a literal colon as \: and a backslash as \;
	// no measured property value held either.
	assert.Equal(t, []string{"ipv6", "hostmodel", "fe80\\:1", ""}, SplitParsable(`ipv6:hostmodel:fe80\\\:1:`))
	assert.Equal(t, []string{"a:b", "c"}, SplitParsable(`a\:b:c`))
	assert.Equal(t, []string{"x"}, SplitParsable("x"))
}

func TestIpadmUnknownProperty(t *testing.T) {
	// Measured: Solaris 11.4.86, OCI, 2026-12-10. `ipadm show-prop -c -o
	// ... -p no_such_prop tcp`, empty stdout, exit 1.
	assert.True(t, IpadmUnknownProperty("ipadm: warning: 'no_such_prop' is not a valid property; ignoring\nipadm: no valid protocol properties specified\n"))
	// Measured: Solaris 11.4 SRU 97, mql#13639, 2026-12-08.
	assert.True(t, IpadmUnknownProperty("ipadm: warning: cannot get property '_forward_src_routed' for 'ipv6': Unknown property\n"))
	// Synthetic: the bare libipadm status string for IPADM_PROP_UNKNOWN
	// (illumos libipadm.c ipadm_errors), case folded; no target showed this.
	assert.True(t, IpadmUnknownProperty("ipadm: UNKNOWN PROPERTY"))

	// Measured: Solaris 11.4.86, OCI, 2026-12-10. `-p forwarding ipv7`,
	// empty stdout, exit 1.
	assert.False(t, IpadmUnknownProperty("ipadm: invalid protocol 'ipv7' specified\n"))
	// Synthetic: libipadm's IPADM_BAD_PROTOCOL and IPADM_EAUTH strings
	// (illumos libipadm.c ipadm_errors); no target showed these.
	assert.False(t, IpadmUnknownProperty("ipadm: Incorrect protocol family for operation\n"))
	assert.False(t, IpadmUnknownProperty("ipadm: Insufficient user authorizations\n"))
	assert.False(t, IpadmUnknownProperty(""))
}
