// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"encoding/xml"
	"os"
	"testing"

	"github.com/Ullaakut/nmap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHostScanName(t *testing.T) {
	tests := []struct {
		name      string
		addresses []nmap.Address
		expected  string
	}{
		{
			name:      "no addresses",
			addresses: nil,
			expected:  "",
		},
		{
			name:      "single ipv4",
			addresses: []nmap.Address{{Addr: "192.0.2.10", AddrType: "ipv4"}},
			expected:  "192.0.2.10",
		},
		{
			// A local-segment host commonly reports both an IPv4 and a MAC
			// address. We must return the scannable IPv4, never a joined
			// string or the MAC.
			name: "ipv4 plus mac prefers ipv4",
			addresses: []nmap.Address{
				{Addr: "192.0.2.10", AddrType: "ipv4"},
				{Addr: "AA:BB:CC:DD:EE:FF", AddrType: "mac", Vendor: "Acme"},
			},
			expected: "192.0.2.10",
		},
		{
			name: "mac listed first still prefers ipv4",
			addresses: []nmap.Address{
				{Addr: "AA:BB:CC:DD:EE:FF", AddrType: "mac"},
				{Addr: "192.0.2.10", AddrType: "ipv4"},
			},
			expected: "192.0.2.10",
		},
		{
			name: "no ipv4 falls back to ipv6",
			addresses: []nmap.Address{
				{Addr: "AA:BB:CC:DD:EE:FF", AddrType: "mac"},
				{Addr: "2001:db8::1", AddrType: "ipv6"},
			},
			expected: "2001:db8::1",
		},
		{
			name: "only mac falls back to the mac",
			addresses: []nmap.Address{
				{Addr: "AA:BB:CC:DD:EE:FF", AddrType: "mac"},
			},
			expected: "AA:BB:CC:DD:EE:FF",
		},
		{
			name: "skips empty addresses",
			addresses: []nmap.Address{
				{Addr: "", AddrType: "ipv4"},
				{Addr: "2001:db8::1", AddrType: "ipv6"},
			},
			expected: "2001:db8::1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, hostScanName(tt.addresses))
		})
	}
}

func TestSslCertPEM(t *testing.T) {
	t.Run("ssl-cert script output", func(t *testing.T) {
		// Measured: nmap 7.993 (macOS arm64), 2026-12-09, `nmap -sT -sV -n
		// --script ssl-cert` against `openssl s_server` with a self-signed
		// RSA 2048 certificate for CN nmap-rsa.test. The port element is the
		// scan's XML with the servicefp attribute and the fingerprint-strings
		// script removed.
		data, err := os.ReadFile("testdata/ssl-cert-port.xml")
		require.NoError(t, err)
		var port nmap.Port
		require.NoError(t, xml.Unmarshal(data, &port))

		got, err := sslCertPEM(port.Scripts)
		require.NoError(t, err)
		block, rest := pem.Decode([]byte(got))
		require.NotNil(t, block, "decoded PEM: %q", got)
		assert.Equal(t, "CERTIFICATE", block.Type)
		assert.Empty(t, rest)
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		assert.Equal(t, "nmap-rsa.test", cert.Subject.CommonName)
		assert.Equal(t, x509.SHA256WithRSA, cert.SignatureAlgorithm)
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		require.True(t, ok)
		assert.Equal(t, 2048, pub.N.BitLen())
	})

	t.Run("no scripts", func(t *testing.T) {
		// Synthetic: a port without a TLS service, where ssl-cert does not run.
		got, err := sslCertPEM(nil)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("ssl-cert without pem", func(t *testing.T) {
		// Synthetic: other scripts and an ssl-cert result without a pem element;
		// no target showed this.
		got, err := sslCertPEM([]nmap.Script{
			{ID: "http-title", Elements: []nmap.Element{{Key: "pem", Value: "not this one"}}},
			{ID: "ssl-cert", Elements: []nmap.Element{{Key: "sha1", Value: "5d1b0f39"}}},
		})
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("malformed script output", func(t *testing.T) {
		// Synthetic: an element value that is not valid XML text.
		_, err := sslCertPEM([]nmap.Script{
			{ID: "ssl-cert", Elements: []nmap.Element{{Key: "pem", Value: "&bogus;"}}},
		})
		assert.Error(t, err)
	})
}

// Measured: which targets nmap 7.992 scans with and without -6, 2026-12-23. A
// target of "-oN=/tmp/x" made it write that file.
func TestTargetOptions(t *testing.T) {
	args := func(target string) []string {
		opts, err := targetOptions(target)
		require.NoError(t, err)
		scanner, err := nmap.NewScanner(t.Context(), append(opts, nmap.WithBinaryPath("nmap"))...)
		require.NoError(t, err)
		return scanner.Args()
	}
	assert.Equal(t, []string{"10.213.77.4/31"}, args("10.213.77.4/31"))
	assert.Equal(t, []string{"db.example.com"}, args("db.example.com"))
	assert.Equal(t, []string{"fd00:dd77::5", "-6"}, args("fd00:dd77::5"))
	assert.Equal(t, []string{"fd00:dd77::/64", "-6"}, args("fd00:dd77::/64"))

	for _, target := range []string{"", "-oN=/tmp/x", "--script=x.nse"} {
		_, err := targetOptions(target)
		assert.Error(t, err, target)
	}
}
