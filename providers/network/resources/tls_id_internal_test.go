// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func tlsFor(t *testing.T, address, domainName string) *mqlTls {
	t.Helper()
	sock := &mqlSocket{
		Protocol: plugin.TValue[string]{Data: "tcp", State: plugin.StateIsSet},
		Port:     plugin.TValue[int64]{Data: 443, State: plugin.StateIsSet},
		Address:  plugin.TValue[string]{Data: address, State: plugin.StateIsSet},
	}
	id, err := sock.id()
	require.NoError(t, err)
	sock.__id = id
	return &mqlTls{
		Socket:     plugin.TValue[*mqlSocket]{Data: sock, State: plugin.StateIsSet},
		DomainName: plugin.TValue[string]{Data: domainName, State: plugin.StateIsSet},
	}
}

// One host probed for two names keeps two results; a name target dialed by its
// own name keeps the id it always had.
func TestTlsIdCarriesTheServerName(t *testing.T) {
	a, err := tlsFor(t, "203.0.113.7", "api.example.com").id()
	require.NoError(t, err)
	b, err := tlsFor(t, "203.0.113.7", "www.example.com").id()
	require.NoError(t, err)
	assert.Equal(t, "tls+tcp://203.0.113.7:443+api.example.com", a)
	assert.NotEqual(t, a, b)

	own, err := tlsFor(t, "example.com", "example.com").id()
	require.NoError(t, err)
	assert.Equal(t, "tls+tcp://example.com:443", own)

	noName, err := tlsFor(t, "203.0.113.7", "").id()
	require.NoError(t, err)
	assert.Equal(t, "tls+tcp://203.0.113.7:443", noName)
}
