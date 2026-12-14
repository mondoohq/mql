// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/bind9"
)

func TestBind9OptionalBool(t *testing.T) {
	// Measured: the tls block named-checkconf 9.18.39 and 9.20.30 accepted,
	// with session-tickets set and prefer-server-ciphers left out.
	stmts, err := bind9.Parse(`
		protocols { TLSv1.3; };
		session-tickets no;
		remote-hostname "ns1.example.net";
	`)
	require.NoError(t, err)

	off := bind9OptionalBool(stmts, "session-tickets")
	assert.Equal(t, false, off.Value)

	absent := bind9OptionalBool(stmts, "prefer-server-ciphers")
	assert.Nil(t, absent.Value)

	// Synthetic: a block statement is not a yes/no value.
	assert.Nil(t, bind9OptionalBool(stmts, "protocols").Value)

	stmts, err = bind9.Parse(`prefer-server-ciphers yes;`)
	require.NoError(t, err)
	assert.Equal(t, true, bind9OptionalBool(stmts, "prefer-server-ciphers").Value)
}
