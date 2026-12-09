// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package bind9

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListeners(t *testing.T) {
	// Measured: named-checkconf accepted this options block on BIND 9.18.39
	// and 9.20.30, 2026-12-09.
	stmts, err := Parse(`
directory "/var/cache/bind";
listen-on { any; };
listen-on port 853 tls local-tls { any; };
listen-on-v6 port 443 tls local-tls http local-http { any; };
`)
	require.NoError(t, err)
	got := Listeners(stmts)
	require.Len(t, got, 3)

	assert.Equal(t, Listener{Addresses: []string{"any"}}, got[0])
	assert.Equal(t, Listener{Port: 853, TLS: "local-tls", Addresses: []string{"any"}}, got[1])
	assert.Equal(t, Listener{IPv6: true, Port: 443, TLS: "local-tls", HTTP: "local-http", Addresses: []string{"any"}}, got[2])
}

func TestListenersProxyAndNone(t *testing.T) {
	// Synthetic: the 9.20 proxy modifier, an explicit `tls none`, and a list
	// with a negated entry. named-checkconf 9.20.30 accepts the line; no
	// server ran it.
	stmts, err := Parse(`listen-on port 5300 proxy plain tls none { !192.0.2.1; 10.0.0.0/8; };`)
	require.NoError(t, err)
	got := Listeners(stmts)
	require.Len(t, got, 1)
	assert.Equal(t, Listener{Port: 5300, Proxy: "plain", TLS: "none", Addresses: []string{"!192.0.2.1", "10.0.0.0/8"}}, got[0])

	assert.Nil(t, Listeners(nil))
}
