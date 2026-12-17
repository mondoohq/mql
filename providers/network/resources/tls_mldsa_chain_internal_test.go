// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers/network/resources/tlsshake"
)

// The certificates here are synthetic: only the public key algorithm is set.
func TestPreferMLDSAChain(t *testing.T) {
	classical := []*x509.Certificate{{PublicKeyAlgorithm: x509.ECDSA}}
	mldsa := []*x509.Certificate{{PublicKeyAlgorithm: x509.MLDSA}}
	nonSni := []*x509.Certificate{{PublicKeyAlgorithm: x509.RSA}}
	refused := errors.New("remote error: tls: handshake failure")
	nonSniFailed := errors.New("no SNI")

	t.Run("without a second handshake the result is unchanged", func(t *testing.T) {
		certs, gotNonSni, nonSniErr, err := preferMLDSAChain(nil, classical, nonSni, nonSniFailed, nil)
		assert.Equal(t, classical, certs)
		assert.Equal(t, nonSni, gotNonSni)
		assert.Equal(t, nonSniFailed, nonSniErr)
		assert.NoError(t, err)
	})

	t.Run("a classical chain from both clients keeps the first one", func(t *testing.T) {
		other := []*x509.Certificate{{PublicKeyAlgorithm: x509.RSA}}
		certs, gotNonSni, _, err := preferMLDSAChain(&tlsshake.Handshake13{Certificates: other}, classical, nonSni, nil, nil)
		assert.Equal(t, classical, certs)
		assert.Equal(t, nonSni, gotNonSni)
		assert.NoError(t, err)
	})

	t.Run("an ML-DSA chain replaces the classical one", func(t *testing.T) {
		certs, gotNonSni, _, err := preferMLDSAChain(&tlsshake.Handshake13{Certificates: mldsa}, classical, nonSni, nil, nil)
		assert.Equal(t, mldsa, certs)
		assert.Equal(t, nonSni, gotNonSni)
		assert.NoError(t, err)
	})

	t.Run("the second handshake stands in when the first client was refused", func(t *testing.T) {
		for _, chain := range [][]*x509.Certificate{mldsa, classical} {
			certs, gotNonSni, nonSniErr, err := preferMLDSAChain(&tlsshake.Handshake13{Certificates: chain}, nil, nil, nil, refused)
			assert.Equal(t, chain, certs)
			assert.Empty(t, gotNonSni)
			assert.NotNil(t, gotNonSni)
			assert.NoError(t, nonSniErr)
			assert.NoError(t, err)
		}
	})

	t.Run("a second handshake without certificates changes nothing", func(t *testing.T) {
		certs, _, _, err := preferMLDSAChain(&tlsshake.Handshake13{}, nil, nil, nil, refused)
		assert.Nil(t, certs)
		assert.Equal(t, refused, err)
	})
}
