// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func findRouteadm(opts []RouteadmOption, name string) *RouteadmOption {
	for i := range opts {
		if opts[i].Name == name {
			return &opts[i]
		}
	}
	return nil
}

func TestParseRouteadm(t *testing.T) {
	// Measured: Solaris 11.4.97.233.1 x86, OCI, 2026-12-15. `routeadm -p`
	// after `routeadm -e ipv4-forwarding`, `routeadm -u` and
	// `routeadm -s ipv4-routing-daemon-args="-s -q"`.
	opts, err := ParseRouteadm(readFixture(t, "routeadm-p.txt"))
	require.NoError(t, err)
	assert.Len(t, opts, 11)

	fwd := findRouteadm(opts, "ipv4-forwarding")
	require.NotNil(t, fwd)
	assert.Equal(t, "enabled", *fwd.Persistent)
	assert.Equal(t, "disabled", *fwd.Default)
	assert.Equal(t, "enabled", *fwd.Current)

	r6 := findRouteadm(opts, "ipv6-routing")
	require.NotNil(t, r6)
	assert.Equal(t, "disabled", *r6.Current)

	args := findRouteadm(opts, "ipv4-routing-daemon-args")
	require.NotNil(t, args)
	assert.Equal(t, "-s -q", *args.Persistent, "a quoted value keeps its spaces")
	assert.Equal(t, "", *args.Default, `"" is an empty value, not an absent one`)
	assert.Nil(t, args.Current, "daemon options have no current value")

	svcs := findRouteadm(opts, "routing-svcs")
	require.NotNil(t, svcs)
	assert.Equal(t, "route:default ripng:default", *svcs.Persistent)
}

func TestParseRouteadmPersistentDefault(t *testing.T) {
	// Synthetic: routeadm(8) prints persistent=default for an option left at
	// its default; no measured host showed this.
	opts, err := ParseRouteadm("ipv6-forwarding persistent=default default=disabled current=disabled\n")
	require.NoError(t, err)
	require.Len(t, opts, 1)
	assert.Nil(t, opts[0].Persistent)
	assert.Equal(t, "disabled", *opts[0].Default)
}

func TestParseRouteadmMalformed(t *testing.T) {
	// Synthetic: an unterminated quote and an item without "=".
	_, err := ParseRouteadm(`routing-svcs persistent="route:default` + "\n")
	assert.Error(t, err)
	_, err = ParseRouteadm("ipv4-routing enabled\n")
	assert.Error(t, err)
}

func TestParseKeyValuePairs(t *testing.T) {
	// Synthetic: quoted "default" stays a value; tabs separate items.
	pairs, err := ParseKeyValuePairs("a=\"default\"\tb=x=y  c=")
	require.NoError(t, err)
	require.Len(t, pairs, 3)
	assert.Equal(t, KeyValuePair{Key: "a", Value: "default", Quoted: true}, pairs[0])
	assert.Equal(t, KeyValuePair{Key: "b", Value: "x=y"}, pairs[1])
	assert.Equal(t, KeyValuePair{Key: "c", Value: ""}, pairs[2])
}
