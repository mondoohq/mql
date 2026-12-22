// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package domain

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDomainName(t *testing.T) {
	tests := map[string]Name{
		"https://google.com": {
			Host:                "google.com",
			EffectiveTLDPlusOne: "google.com",
			TLD:                 "com",
			IcannManagedTLD:     true,
			Labels:              []string{"google", "com"},
		},
		"https://mail.google.com": {
			Host:                "mail.google.com",
			EffectiveTLDPlusOne: "google.com",
			TLD:                 "com",
			IcannManagedTLD:     true,
			Labels:              []string{"mail", "google", "com"},
		},
		"https://blog.google": {
			Host:                "blog.google",
			EffectiveTLDPlusOne: "blog.google",
			TLD:                 "google",
			IcannManagedTLD:     true,
			Labels:              []string{"blog", "google"},
		},
		"https://hello.example": {
			Host:                "hello.example",
			EffectiveTLDPlusOne: "hello.example",
			TLD:                 "example",
			IcannManagedTLD:     false,
			Labels:              []string{"hello", "example"},
		},
		"https://hello.notpublicsuffix": {
			Host:                "hello.notpublicsuffix",
			EffectiveTLDPlusOne: "hello.notpublicsuffix",
			TLD:                 "notpublicsuffix",
			IcannManagedTLD:     false,
			Labels:              []string{"hello", "notpublicsuffix"},
		},
		"https://mondoo.com": {
			Host:                "mondoo.com",
			EffectiveTLDPlusOne: "mondoo.com",
			TLD:                 "com",
			IcannManagedTLD:     true,
			Labels:              []string{"mondoo", "com"},
		},
		"mondoo.com": {
			Host:                "mondoo.com",
			EffectiveTLDPlusOne: "mondoo.com",
			TLD:                 "com",
			IcannManagedTLD:     true,
			Labels:              []string{"mondoo", "com"},
		},
	}
	for k, expected := range tests {
		dn, err := Parse(k)
		require.NoError(t, err)
		assert.Equal(t, expected, dn, k)
	}
}

// An IP address has no domain. Parse returns it as the host instead of a URL
// parse error (IPv6: the last group read as a port) or a public suffix error
// (IPv4). Synthetic: documentation addresses (RFC 5737, RFC 3849); the error
// shapes were seen on address assets of a domain behind a CDN.
func TestDomainNameIPAddress(t *testing.T) {
	tests := map[string]Name{
		"192.0.2.1":                 {Host: "192.0.2.1"},
		"192.0.2.1:8443":            {Host: "192.0.2.1", Port: 8443},
		"[2001:db8::1]:443":         {Host: "2001:db8::1", Port: 443},
		"https://192.0.2.1:8443":    {Host: "192.0.2.1", Port: 8443},
		"2001:db8::25fc":            {Host: "2001:db8::25fc"},
		"[2001:db8::25fc]":          {Host: "2001:db8::25fc"},
		"https://[2001:db8::1]:443": {Host: "2001:db8::1", Port: 443},
	}
	for k, expected := range tests {
		dn, err := Parse(k)
		require.NoError(t, err, k)
		assert.Equal(t, expected, dn, k)
	}
}
