// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package eos

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: two profiles with every directive the parser reads, including
// the `certificate requirement` lines that share a prefix with the directives
// that name files; no target showed this layout.
const sslProfilesConfig = `hostname sw1
!
management security
   password minimum length 12
   ssl profile EAPI
      tls versions 1.2 1.3
      cipher v1.0 ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384
      cipher v1.3 TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
      fips restrictions
      certificate eapi.crt key eapi.key
      certificate requirement hostname match
      trust certificate root-ca.crt
      trust certificate other-ca.crt
      trust certificate requirement basic-constraints ca true
      chain certificate issuing-ca.crt
      chain certificate requirement include root-ca
      crl root-ca.crl
   ssl profile legacy
      cipher-list HIGH:!aNULL:!MD5
!
management api http-commands
   protocol https ssl profile EAPI
   no shutdown
!
`

func TestParseSslProfiles(t *testing.T) {
	got := ParseSslProfiles(sslProfilesConfig)
	require.Len(t, got, 2)

	assert.Equal(t, SslProfile{
		Name:                    "EAPI",
		TlsVersions:             []string{"1.2", "1.3"},
		CipherList:              "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384",
		Tls13CipherSuites:       []string{"TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"},
		FipsRestrictions:        true,
		CertificateFile:         "eapi.crt",
		KeyFile:                 "eapi.key",
		TrustedCertificateFiles: []string{"root-ca.crt", "other-ca.crt"},
		ChainCertificateFiles:   []string{"issuing-ca.crt"},
		CrlFiles:                []string{"root-ca.crl"},
	}, got[0])

	// A profile that sets only the legacy cipher-list leaves everything else
	// empty, not defaulted.
	legacy := got[1]
	assert.Equal(t, "legacy", legacy.Name)
	assert.Equal(t, "HIGH:!aNULL:!MD5", legacy.CipherList)
	assert.Empty(t, legacy.TlsVersions)
	assert.NotNil(t, legacy.TlsVersions)
	assert.Empty(t, legacy.Tls13CipherSuites)
	assert.False(t, legacy.FipsRestrictions)
	assert.Empty(t, legacy.CertificateFile)
	assert.Empty(t, legacy.KeyFile)
	assert.Empty(t, legacy.TrustedCertificateFiles)
}

// Measured: vEOS 4.24.1.1F `show running-config all` (testdata/config). Its
// only `ssl profile` line is `no ssl profile` under `cvx`, which is no
// profile at all, and it binds none to eAPI.
func TestParseSslProfiles_NoneConfigured(t *testing.T) {
	raw, err := os.ReadFile("testdata/config")
	require.NoError(t, err)
	got := ParseSslProfiles(string(raw))
	assert.NotNil(t, got)
	assert.Empty(t, got)
	assert.Equal(t, "", EapiSslProfile(string(raw)))
}

func TestEapiSslProfile(t *testing.T) {
	assert.Equal(t, "EAPI", EapiSslProfile(sslProfilesConfig))
	// Synthetic: eAPI with plain HTTPS and no profile.
	assert.Equal(t, "", EapiSslProfile("management api http-commands\n   protocol https\n   no shutdown\n"))
}

func TestSplitCipherSuites(t *testing.T) {
	assert.Equal(t, []string{"A", "B", "C"}, splitCipherSuites("A:B C"))
	assert.Equal(t, []string{}, splitCipherSuites(""))
}

// Synthetic: names that would change the shell command the certificate read
// runs are refused before anything is sent to the device.
func TestSslCertificate_RefusesUnsafeNames(t *testing.T) {
	e := &Eos{}
	for _, name := range []string{"../etc/shadow", "a.crt; reboot", "$(id)", "", "-n"} {
		_, err := e.SslCertificate(name)
		assert.ErrorContains(t, err, "not a plain file name", name)
	}
	assert.True(t, certificateFileName.MatchString("eapi_server-1.crt"))
}
