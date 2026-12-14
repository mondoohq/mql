// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package haproxy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseBuildInfo(t *testing.T) {
	// Measured: `haproxy -vv` on the haproxy:3.2, 2.6, 2.4 and 1.8 images
	// and on Debian 12 (bookworm) with its haproxy package, 2026-12-11.
	cases := []struct {
		file        string
		version     string
		buildSSL    string
		runningSSL  string
		hasFeatures bool
		openssl     bool
		quic        bool
	}{
		{"vv-3.2.txt", "3.2.28-4a1fa39", "OpenSSL 3.5.9 29 Sep 2026", "OpenSSL 3.5.9 29 Sep 2026", true, true, true},
		{"vv-2.6.txt", "2.6.37-e3ea8ba", "OpenSSL 3.5.9 29 Sep 2026", "OpenSSL 3.5.9 29 Sep 2026", true, true, false},
		{"vv-2.4.txt", "2.4.36-3b892c605", "OpenSSL 3.5.6 7 Apr 2026", "OpenSSL 3.5.6 7 Apr 2026", true, true, false},
		{"vv-debian12.txt", "2.6.12-1+deb12u4", "OpenSSL 3.0.22 25 Aug 2026", "OpenSSL 3.0.22 25 Aug 2026", true, true, false},
		// 1.8 prints no feature list.
		{"vv-1.8.txt", "1.8.31-930270d", "OpenSSL 1.1.1n  15 Mar 2022", "OpenSSL 1.1.1n  15 Mar 2022", false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			b := readBuildInfo(t, tc.file)
			assert.Equal(t, tc.version, b.Version)
			assert.Equal(t, tc.buildSSL, b.BuildSSLLibrary)
			assert.Equal(t, tc.runningSSL, b.RunningSSLLibrary)
			if !tc.hasFeatures {
				assert.Nil(t, b.Features)
				return
			}
			require.NotNil(t, b.Features)
			assert.Equal(t, tc.openssl, b.Features["OPENSSL"])
			assert.Equal(t, tc.quic, b.Features["QUIC"])
			v, listed := b.Features["KQUEUE"]
			assert.True(t, listed)
			assert.False(t, v)
		})
	}
	assert.Nil(t, ParseBuildInfo("bash: haproxy: command not found"))
}

func TestOpenSSLVersionNumber(t *testing.T) {
	// The expected values are OPENSSL_VERSION_NUMBER of each release, from
	// OpenSSL's opensslv.h: 0xMNNFFPPS before 3.0 and 0xMNN00PP0 after.
	cases := []struct {
		lib  string
		want uint32
		ok   bool
	}{
		{"OpenSSL 3.5.9 29 Sep 2026", 0x30500090, true},
		{"OpenSSL 3.0.22 25 Aug 2026", 0x30000160, true},
		{"OpenSSL 1.1.1n  15 Mar 2022", 0x101010ef, true},
		{"OpenSSL 1.0.2u  20 Dec 2019", 0x1000215f, true},
		{"OpenSSL 0.9.8zh 3 Dec 2015", 0x0090821f, true},
		{"LibreSSL 3.8.2", 0, false},
		{"AWS-LC 1.48.0", 0, false},
	}
	for _, tc := range cases {
		got, ok := (&BuildInfo{BuildSSLLibrary: tc.lib}).openSSLVersionNumber()
		assert.Equal(t, tc.ok, ok, tc.lib)
		assert.Equal(t, tc.want, got, tc.lib)
	}
}

func TestParseOpenSSLVersionArg(t *testing.T) {
	// From the examples in the comment of openssl_version_parser(),
	// src/ssl_utils.c (haproxy 3.2.0).
	cases := map[string]uint32{
		"0.9.8zh":       0x0090821f,
		"1.0.2u":        0x1000215f,
		"3.0.0-alpha17": 0x30000000,
		"3.0.0-beta2":   0x30000002,
		"3.0.0-beta14":  0x3000000e,
		"3.0.0":         0x3000000f,
		"3.0":           0,
		"x":             0,
	}
	for in, want := range cases {
		assert.Equal(t, want, parseOpenSSLVersionArg(in), in)
	}
}

func TestCompareOpenSSLVersion(t *testing.T) {
	// Synthetic: a build without SSL compares as -2 (so
	// openssl_version_atleast is true, as in haproxy) and another library
	// can't be compared.
	cmp, ok := (&BuildInfo{}).compareOpenSSLVersion("1.1.1")
	assert.True(t, ok)
	assert.Equal(t, -2, cmp)
	_, ok = (&BuildInfo{BuildSSLLibrary: "LibreSSL 3.8.2"}).compareOpenSSLVersion("1.1.1")
	assert.False(t, ok)
	cmp, ok = (&BuildInfo{BuildSSLLibrary: "OpenSSL 3.5.9"}).compareOpenSSLVersion("bogus")
	assert.True(t, ok)
	assert.Equal(t, -3, cmp)
}
