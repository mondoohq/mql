// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/gopcua/opcua/ua"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testCertificateDER(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

func decodePEMCommonNames(t *testing.T, data string) []string {
	t.Helper()
	names := []string{}
	rest := []byte(data)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		names = append(names, cert.Subject.CommonName)
	}
	return names
}

func TestDerCertificatesToPEM(t *testing.T) {
	// Synthetic: certificates generated here; the live opc-plc server sent a
	// single certificate, no server showed a chain.
	leaf := testCertificateDER(t, "server")
	ca := testCertificateDER(t, "ca")

	t.Run("single certificate", func(t *testing.T) {
		out, err := derCertificatesToPEM(leaf)
		require.NoError(t, err)
		assert.Equal(t, []string{"server"}, decodePEMCommonNames(t, out))
	})

	t.Run("chain concatenated back to back keeps order", func(t *testing.T) {
		out, err := derCertificatesToPEM(append(append([]byte{}, leaf...), ca...))
		require.NoError(t, err)
		assert.Equal(t, []string{"server", "ca"}, decodePEMCommonNames(t, out))
	})

	t.Run("no certificate", func(t *testing.T) {
		out, err := derCertificatesToPEM(nil)
		require.NoError(t, err)
		assert.Empty(t, out)
	})

	t.Run("truncated certificate", func(t *testing.T) {
		_, err := derCertificatesToPEM(leaf[:len(leaf)-10])
		assert.Error(t, err)
	})

	t.Run("not a sequence", func(t *testing.T) {
		// DER INTEGER 5
		_, err := derCertificatesToPEM([]byte{0x02, 0x01, 0x05})
		assert.Error(t, err)
	})
}

func TestEndpointIDs(t *testing.T) {
	// Measured: mcr.microsoft.com/iotedge/opc-plc:latest with --ut,
	// 2026-12-09. The server advertises each policy once per security mode on
	// the same URL and transport.
	const (
		url       = "opc.tcp://69ce4ee65bf5:50000/"
		transport = "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary"
		basic256  = "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
	)
	measured := []*ua.EndpointDescription{
		{EndpointURL: url, SecurityPolicyURI: basic256, SecurityMode: ua.MessageSecurityModeSignAndEncrypt, TransportProfileURI: transport},
		{EndpointURL: url, SecurityPolicyURI: basic256, SecurityMode: ua.MessageSecurityModeSign, TransportProfileURI: transport},
		{EndpointURL: url, SecurityPolicyURI: "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss", SecurityMode: ua.MessageSecurityModeSign, TransportProfileURI: transport},
		{EndpointURL: url, SecurityPolicyURI: "http://opcfoundation.org/UA/SecurityPolicy#None", SecurityMode: ua.MessageSecurityModeNone, TransportProfileURI: transport},
	}
	ids := endpointIDs(measured)
	require.Len(t, ids, len(measured))
	seen := map[string]bool{}
	for _, id := range ids {
		assert.NotEmpty(t, id)
		assert.False(t, seen[id], "duplicate id %q", id)
		seen[id] = true
	}

	// Synthetic: a server advertising the same combination twice, and a nil
	// entry; no target showed this.
	dup := []*ua.EndpointDescription{measured[0], nil, measured[0]}
	ids = endpointIDs(dup)
	require.Len(t, ids, 3)
	assert.Empty(t, ids[1])
	assert.NotEqual(t, ids[0], ids[2])
	assert.Equal(t, endpointIDs(measured)[0], ids[0])
}

func TestUserTokenTypeName(t *testing.T) {
	// Measured: opc-plc advertises Anonymous, UserName and Certificate tokens.
	assert.Equal(t, "Anonymous", userTokenTypeName(ua.UserTokenTypeAnonymous))
	assert.Equal(t, "UserName", userTokenTypeName(ua.UserTokenTypeUserName))
	assert.Equal(t, "Certificate", userTokenTypeName(ua.UserTokenTypeCertificate))
	// Synthetic: no target showed these.
	assert.Equal(t, "IssuedToken", userTokenTypeName(ua.UserTokenTypeIssuedToken))
	assert.Equal(t, "UserTokenType(7)", userTokenTypeName(ua.UserTokenType(7)))
}
