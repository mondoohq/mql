// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// A host probed for a domain dials its own address and asks for the domain.
func TestServerNamePinsTheAddress(t *testing.T) {
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	address, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	require.NoError(t, err)

	conf := &inventory.Config{Host: address, Options: map[string]string{OPTION_SERVER_NAME: "api.example.invalid"}}
	conn := NewHostConnection(1, &inventory.Asset{}, conf)
	assert.Equal(t, "api.example.invalid", conn.ServerName())
	assert.Equal(t, address, conn.FQDN())

	res, err := conn.Client(false).Get("http://api.example.invalid:" + port + "/")
	require.NoError(t, err)
	defer res.Body.Close()
	assert.Equal(t, "api.example.invalid:"+port, gotHost)
}

func TestServerNameDefaultsToTheTarget(t *testing.T) {
	conn := NewHostConnection(1, &inventory.Asset{}, &inventory.Config{Host: "example.com"})
	assert.Equal(t, "example.com", conn.ServerName())
}
