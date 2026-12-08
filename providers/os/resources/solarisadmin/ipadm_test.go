// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseShowProp(t *testing.T) {
	// Synthetic: rows of Examples 10 and 11 of ipadm(8), Oracle Solaris 11.4
	// Reference Manual, written in the colon-separated -c format the same
	// page specifies; no target showed this.
	out := `ipv4:forwarding:on:on:off:on,off
tcp:extra-priv-ports:2049,4045:--:2049,4045:1-65535
tcp:cong-enabled:newreno,cubic,highspeed,vegas:newreno,cubic,highspeed,vegas:newreno:newreno,cubic,highspeed,vegas
tcp:_conn_req_max_q:128:4096:128:1-4294967295
ipv4:_respond_to_echo_broadcast:?:--:--:--
`
	props, err := ParseShowProp(out)
	require.NoError(t, err)
	require.Len(t, props, 5)

	fwd := props[0]
	assert.Equal(t, "", fwd.Interface)
	assert.Equal(t, "ipv4", fwd.Protocol)
	assert.Equal(t, "forwarding", fwd.Name)
	require.NotNil(t, fwd.Current)
	assert.Equal(t, "on", *fwd.Current)
	require.NotNil(t, fwd.Persistent)
	assert.Equal(t, "on", *fwd.Persistent)
	require.NotNil(t, fwd.Default)
	assert.Equal(t, "off", *fwd.Default)
	assert.Equal(t, []string{"on", "off"}, fwd.Possible)

	ports := props[1]
	assert.Equal(t, "2049,4045", *ports.Current, "a list value stays one string")
	assert.Nil(t, ports.Persistent, "-- is not set")
	assert.Equal(t, []string{"1-65535"}, ports.Possible, "a range is one item")

	assert.Equal(t, []string{"newreno", "cubic", "highspeed", "vegas"}, props[2].Possible)

	q := props[3]
	assert.Equal(t, "_conn_req_max_q", q.Name)
	assert.Equal(t, "4096", *q.Persistent)

	unknown := props[4]
	assert.Nil(t, unknown.Current, "? is an unknown value")
	assert.Nil(t, unknown.Default, "-- is no default")
	assert.Equal(t, []string{}, unknown.Possible, "-- is unbounded")
}

func TestParseShowIfprop(t *testing.T) {
	// Synthetic: rows of Example 8 of ipadm(8), Oracle Solaris 11.4
	// Reference Manual, in the -c format; no target showed this.
	out := "net0:ipv4:forwarding:off:--:off:on,off\nnet0:ipv6:mtu:1400:1400:1500:1280-1500\n"
	props, err := ParseShowIfprop(out)
	require.NoError(t, err)
	require.Len(t, props, 2)
	assert.Equal(t, "net0", props[0].Interface)
	assert.Equal(t, "ipv4", props[0].Protocol)
	assert.Equal(t, "forwarding", props[0].Name)
	assert.Equal(t, "off", *props[0].Current)
	assert.Nil(t, props[0].Persistent)
	assert.Equal(t, "ipv6", props[1].Protocol)
	assert.Equal(t, "1400", *props[1].Persistent)
}

func TestParseShowPropFieldCount(t *testing.T) {
	// Synthetic: a row of the interface layout read as protocol properties.
	_, err := ParseShowProp("net0:ipv4:forwarding:off:--:off:on,off\n")
	assert.Error(t, err)
}

func TestSplitParsable(t *testing.T) {
	// Synthetic: ipadm(8) escapes a literal colon as \: and a backslash as \\.
	assert.Equal(t, []string{"ipv6", "hostmodel", "fe80\\:1", ""}, SplitParsable(`ipv6:hostmodel:fe80\\\:1:`))
	assert.Equal(t, []string{"a:b", "c"}, SplitParsable(`a\:b:c`))
	assert.Equal(t, []string{"x"}, SplitParsable("x"))
}
