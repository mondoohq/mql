// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
)

// Measured: the ech parameter of the HTTPS records of crypto.cloudflare.com,
// tls-ech.dev and defo.ie, read with dig through 8.8.8.8, 2026-12-09.
const (
	echCloudflare = "AEX+DQBB4QAgACD16P09sG5B0ztcjloFK6X0YkKgHEpK53NV4rcx3aoJJgAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA="
	echTLSECHDev  = "AEn+DQBFKwAgACABWIHUGj4u+PIggYXcR5JF0gYk3dCRioBW8uJq9H4mKAAIAAEAAQABAANAEnB1YmxpYy50bHMtZWNoLmRldgAA"
	echDefo       = "AMD+DQA8dwAgACCeqLngg2Nbnfjzcfba7OC06SEa3OGGMOgYrhKdqqQIWAAEAAEAAQANY292ZXIuZGVmby5pZQAA/g0APFoAIAAgjW+kCufCd5GTUwi7OVfd0trgxeAc6s02/39idpIc/GEABAABAAEADWNvdmVyLmRlZm8uaWUAAP4NADwQACAAIG0HQXZKiM/9EF732AWfay4kOcHiXxmNCus3OQrA/9YjAAQAAQABAA1jb3Zlci5kZWZvLmllAAA="
)

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func TestParseECHConfigList(t *testing.T) {
	t.Run("cloudflare", func(t *testing.T) {
		// Measured: crypto.cloudflare.com, 2026-12-09.
		configs, err := parseECHConfigList(mustB64(t, echCloudflare))
		require.NoError(t, err)
		require.Len(t, configs, 1)
		c := configs[0]
		assert.True(t, c.known)
		assert.Equal(t, uint16(0xfe0d), c.version)
		assert.Equal(t, uint8(0xe1), c.configID)
		assert.Equal(t, uint16(0x0020), c.kemID)
		assert.Equal(t, []string{"HKDF-SHA256/AES-128-GCM"}, c.cipherSuites)
		assert.Equal(t, "cloudflare-ech.com", c.publicName)
		assert.Equal(t, uint8(0), c.maximumNameLength)
	})

	t.Run("two cipher suites and a maximum name length", func(t *testing.T) {
		// Measured: tls-ech.dev, 2026-12-09.
		configs, err := parseECHConfigList(mustB64(t, echTLSECHDev))
		require.NoError(t, err)
		require.Len(t, configs, 1)
		c := configs[0]
		assert.Equal(t, uint8(0x2b), c.configID)
		assert.Equal(t, []string{"HKDF-SHA256/AES-128-GCM", "HKDF-SHA256/ChaCha20Poly1305"}, c.cipherSuites)
		assert.Equal(t, "public.tls-ech.dev", c.publicName)
		assert.Equal(t, uint8(64), c.maximumNameLength)
	})

	t.Run("three configurations in one list", func(t *testing.T) {
		// Measured: defo.ie, 2026-12-09.
		configs, err := parseECHConfigList(mustB64(t, echDefo))
		require.NoError(t, err)
		require.Len(t, configs, 3)
		ids := []uint8{}
		for _, c := range configs {
			ids = append(ids, c.configID)
			assert.Equal(t, "cover.defo.ie", c.publicName)
			assert.Equal(t, uint16(0x0020), c.kemID)
		}
		assert.Equal(t, []uint8{0x77, 0x5a, 0x10}, ids)
	})

	t.Run("X-Wing and unregistered identifiers", func(t *testing.T) {
		// Synthetic: a post-quantum KEM and a suite with an unregistered KDF
		// and the export-only AEAD; no target showed this.
		// list(0x24) | fe0d len(0x20) | id 07 | kem 647a | pk len 4 | 4 bytes |
		// suites len 8 | 0001 0002 | 0099 ffff | max 20 | name "a.example" | ext 0
		configs, err := parseECHConfigList(mustHex(t,
			"0024"+"fe0d"+"0020"+"07"+"647a"+"0004"+"01020304"+
				"0008"+"00010002"+"0099ffff"+"20"+"09"+"612e6578616d706c65"+"0000"))
		require.NoError(t, err)
		require.Len(t, configs, 1)
		c := configs[0]
		assert.Equal(t, "X-Wing", hpkeName(hpkeKEMNames, c.kemID))
		assert.Equal(t, []string{"HKDF-SHA256/AES-256-GCM", "0x0099/Export-only"}, c.cipherSuites)
		assert.Equal(t, uint8(32), c.maximumNameLength)
		assert.Equal(t, "a.example", c.publicName)
	})

	t.Run("unknown version is kept and skipped over", func(t *testing.T) {
		// Synthetic: a draft version ahead of a known one; no target showed this.
		cf := mustB64(t, echCloudflare)[2:] // the single ECHConfig, without the list length
		inner := append(mustHex(t, "fe0a0003aabbcc"), cf...)
		list := append([]byte{byte(len(inner) >> 8), byte(len(inner))}, inner...)
		configs, err := parseECHConfigList(list)
		require.NoError(t, err)
		require.Len(t, configs, 2)
		assert.Equal(t, uint16(0xfe0a), configs[0].version)
		assert.False(t, configs[0].known)
		assert.True(t, configs[1].known)
		assert.Equal(t, "cloudflare-ech.com", configs[1].publicName)
	})

	malformed := map[string]string{
		// Synthetic: each covers one way the encoding can be broken.
		"truncated list":           "0045fe0d0041e1",
		"bytes after the list":     "0000ff",
		"contents length overrun":  "0004fe0d00ff",
		"odd cipher suite length":  "0014fe0d0010" + "01" + "0020" + "000101" + "0003000100" + "00" + "0161" + "0000",
		"empty public name":        "0014fe0d0010" + "01" + "0020" + "000101" + "000400010001" + "00" + "00" + "0000",
		"bytes after the contents": "0016fe0d0012" + "01" + "0020" + "000101" + "000400010001" + "00" + "0161" + "0000" + "ff",
	}
	for name, h := range malformed {
		t.Run(name, func(t *testing.T) {
			_, err := parseECHConfigList(mustHex(t, h))
			assert.Error(t, err)
		})
	}
}

func TestHpkeName(t *testing.T) {
	assert.Equal(t, "DHKEM(X25519, HKDF-SHA256)", hpkeName(hpkeKEMNames, 0x0020))
	assert.Equal(t, "ML-KEM-768", hpkeName(hpkeKEMNames, 0x0041))
	assert.Equal(t, "0x1234", hpkeName(hpkeKEMNames, 0x1234))
}

func TestEchParamValues(t *testing.T) {
	// Measured: the HTTPS record of crypto.cloudflare.com in the form the dns
	// params carry it, 2026-12-09.
	rdata := `1 . alpn="h2" ipv4hint="104.18.6.137,104.18.7.137" ech="` + echCloudflare + `" ipv6hint="2606:4700::6812:689,2606:4700::6812:789"`
	assert.Equal(t, []string{echCloudflare}, echParamValues(rdata))
	// Synthetic: an HTTPS record without ECH.
	assert.Empty(t, echParamValues(`1 . alpn="h3,h2"`))
}

func TestDnsEchConfigs(t *testing.T) {
	newDns := func() *mqlDns {
		return &mqlDns{
			MqlRuntime: &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}},
			Fqdn:       plugin.TValue[string]{Data: "example.com", State: plugin.StateIsSet},
		}
	}

	t.Run("configs from HTTPS and SVCB, identical ones once", func(t *testing.T) {
		// Synthetic: the measured cloudflare list in both an HTTPS and an SVCB
		// record, and the tls-ech.dev list in a second HTTPS record.
		params := map[string]any{
			"HTTPS": map[string]any{"rCode": "NOERROR", "rData": []any{
				`1 . alpn="h2" ech="` + echCloudflare + `"`,
				`2 . ech="` + echTLSECHDev + `"`,
			}},
			"SVCB": map[string]any{"rCode": "NOERROR", "rData": []any{
				`1 . ech="` + echCloudflare + `"`,
			}},
		}
		entries, err := newDns().echConfigs(params)
		require.NoError(t, err)
		require.Len(t, entries, 2)
		first := entries[0].(*mqlDnsEchConfig)
		assert.Equal(t, int64(0xfe0d), first.Version.Data)
		assert.Equal(t, int64(32), first.KemId.Data)
		assert.Equal(t, "DHKEM(X25519, HKDF-SHA256)", first.KemName.Data)
		assert.Equal(t, []any{"HKDF-SHA256/AES-128-GCM"}, first.CipherSuites.Data)
		assert.Equal(t, "cloudflare-ech.com", first.PublicName.Data)
		second := entries[1].(*mqlDnsEchConfig)
		assert.Equal(t, "public.tls-ech.dev", second.PublicName.Data)
		assert.Equal(t, int64(64), second.MaximumNameLength.Data)
	})

	t.Run("no ech parameter", func(t *testing.T) {
		// Synthetic: an HTTPS record without ECH, and a name without HTTPS records.
		entries, err := newDns().echConfigs(map[string]any{
			"HTTPS": map[string]any{"rCode": "NOERROR", "rData": []any{`1 . alpn="h3,h2"`}},
			"SVCB":  map[string]any{"rCode": "NXDOMAIN"},
		})
		require.NoError(t, err)
		assert.Empty(t, entries)
	})

	t.Run("failed lookup is an error", func(t *testing.T) {
		// Synthetic: SERVFAIL on the HTTPS lookup.
		_, err := newDns().echConfigs(map[string]any{"HTTPS": map[string]any{"rCode": "SERVFAIL"}})
		require.Error(t, err)
		assert.ErrorIs(t, err, llx.ErrTargetUnavailable)
		assert.Contains(t, err.Error(), "the HTTPS records of example.com")
	})

	t.Run("malformed list is an error", func(t *testing.T) {
		// Synthetic: a truncated ECHConfigList.
		_, err := newDns().echConfigs(map[string]any{"HTTPS": map[string]any{"rCode": "NOERROR", "rData": []any{
			`1 . ech="AEX+DQBB4QAg"`,
		}}})
		require.Error(t, err)
		assert.ErrorIs(t, err, llx.ErrMalformedData)
	})
}
