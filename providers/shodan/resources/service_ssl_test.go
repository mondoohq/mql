// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/shadowscatcher/shodan/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
)

// Synthetic: a host with TLS on TCP 443 and DTLS on UDP 443; no target showed
// this. Both banners share ip and port, so the transport must keep their tls
// and cert resources apart in the resource cache.
func TestBuildTlsResourceKeyedByTransport(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}

	tcp := &models.SSL{
		Versions: []string{"TLSv1.3", "-TLSv1.0"},
		Cipher:   models.SslCipher{Name: "TLS_AES_256_GCM_SHA384", Bits: 256, Version: "TLSv1.3"},
	}
	tcp.Cert.Subject.CN = "tcp.example.com"
	tcp.Cert.Fingerprint.SHA1 = "aaaa"

	udp := &models.SSL{
		Versions: []string{"DTLSv1.2"},
		Cipher:   models.SslCipher{Name: "ECDHE-RSA-AES128-GCM-SHA256", Bits: 128, Version: "DTLSv1.2"},
	}
	udp.Cert.Subject.CN = "udp.example.com"
	udp.Cert.Fingerprint.SHA1 = "bbbb"

	tcpRes, err := buildTlsResource(runtime, "192.0.2.1", 443, "tcp", tcp)
	require.NoError(t, err)
	udpRes, err := buildTlsResource(runtime, "192.0.2.1", 443, "udp", udp)
	require.NoError(t, err)

	assert.Equal(t, "TLS_AES_256_GCM_SHA384", tcpRes.CipherName.Data)
	assert.Equal(t, "ECDHE-RSA-AES128-GCM-SHA256", udpRes.CipherName.Data)
	assert.Equal(t, []any{"DTLSv1.2"}, udpRes.Versions.Data)
	assert.False(t, udpRes.Tlsv13.Data)

	require.NotNil(t, tcpRes.Cert.Data)
	require.NotNil(t, udpRes.Cert.Data)
	assert.Equal(t, "tcp.example.com", tcpRes.Cert.Data.SubjectCN.Data)
	assert.Equal(t, "udp.example.com", udpRes.Cert.Data.SubjectCN.Data)
}
