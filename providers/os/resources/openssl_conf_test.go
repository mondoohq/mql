// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFindOpensslConf(t *testing.T) {
	// Measured: fedora:43 and almalinux:9 have /etc/pki/tls/openssl.cnf, with
	// /etc/ssl/openssl.cnf a link to it; the Red Hat path is reported.
	fsys := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fsys, "/etc/pki/tls/openssl.cnf", []byte(""), 0o644))
	require.NoError(t, afero.WriteFile(fsys, "/etc/ssl/openssl.cnf", []byte(""), 0o644))
	assert.Equal(t, "/etc/pki/tls/openssl.cnf", findOpensslConf(fsys))

	// Measured: debian:13, alpine:3.22 and opensuse/leap:15.6 keep it in /etc/ssl.
	fsys = afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fsys, "/etc/ssl/openssl.cnf", []byte(""), 0o644))
	assert.Equal(t, "/etc/ssl/openssl.cnf", findOpensslConf(fsys))

	// Synthetic: Homebrew's openssl@3 on Apple Silicon.
	fsys = afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fsys, "/opt/homebrew/etc/openssl@3/openssl.cnf", []byte(""), 0o644))
	assert.Equal(t, "/opt/homebrew/etc/openssl@3/openssl.cnf", findOpensslConf(fsys))

	// Synthetic: nothing installed reports the first location, which does not exist.
	assert.Equal(t, "/etc/pki/tls/openssl.cnf", findOpensslConf(afero.NewMemMapFs()))
}
