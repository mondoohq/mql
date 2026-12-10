// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package certificates

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCertificates(t *testing.T) {
	file := "./testdata/ca-bundle.crt"

	f, err := os.Open(file)
	require.NoError(t, err)

	certs, err := ParseCertsFromPEM(f)
	require.NoError(t, err)

	assert.Equal(t, 17, len(certs))
}

// mixedBundle is the 17-certificate good bundle with the real negative-serial
// EC-ACC root appended, mirroring the centos:7 trust store where a single
// unparseable root sat among 135 good ones.
func mixedBundle(t *testing.T) []byte {
	t.Helper()
	good, err := os.ReadFile("./testdata/ca-bundle.crt")
	require.NoError(t, err)
	bad, err := os.ReadFile("./testdata/negative-serial.crt")
	require.NoError(t, err)
	return append(good, bad...)
}

// One certificate the x509 parser rejects must not take the rest of the bundle
// with it: before this was fixed the whole list errored out with "x509:
// negative serial number" and every root-CA audit saw an empty trust store.
func TestParseCertsFromPEMPartial_SkipsUnparseableBlock(t *testing.T) {
	certs, skipped, err := ParseCertsFromPEMPartial(bytes.NewReader(mixedBundle(t)))
	require.NoError(t, err)
	assert.Equal(t, 17, len(certs))
	assert.Equal(t, 1, skipped)
}

// The lenient path has to stay lenient through the public entry point too.
func TestParseCertsFromPEM_SkipsUnparseableBlock(t *testing.T) {
	certs, err := ParseCertsFromPEM(bytes.NewReader(mixedBundle(t)))
	require.NoError(t, err)
	assert.Equal(t, 17, len(certs))
}

// A bundle in which nothing parses must still be an error. Returning an empty
// list would read as "no roots configured", which is a worse answer than a
// failure.
func TestParseCertsFromPEMPartial_AllBlocksBadIsAnError(t *testing.T) {
	bad, err := os.ReadFile("./testdata/negative-serial.crt")
	require.NoError(t, err)

	certs, skipped, err := ParseCertsFromPEMPartial(bytes.NewReader(bad))
	require.Error(t, err)
	assert.Empty(t, certs)
	assert.Equal(t, 1, skipped)
}

// Input carrying no certificate block at all is an error, not an empty store.
func TestParseCertsFromPEMPartial_NoCertificateBlocks(t *testing.T) {
	certs, skipped, err := ParseCertsFromPEMPartial(strings.NewReader("not a certificate at all"))
	require.Error(t, err)
	assert.Empty(t, certs)
	assert.Equal(t, 0, skipped)
}

// A clean bundle is unaffected by the skip logic.
func TestParseCertsFromPEMPartial_AllGood(t *testing.T) {
	f, err := os.Open("./testdata/ca-bundle.crt")
	require.NoError(t, err)
	defer f.Close()

	certs, skipped, err := ParseCertsFromPEMPartial(f)
	require.NoError(t, err)
	assert.Equal(t, 17, len(certs))
	assert.Equal(t, 0, skipped)
}

// badBase64Block is the block the Ubuntu 27.04 audit appended to a two
// certificate chain: its body is not base64, so pem.Decode passes over it as
// if it were not a block at all.
const badBase64Block = "-----BEGIN CERTIFICATE-----\nnotbase64!!\n-----END CERTIFICATE-----\n"

func TestParseCertsFromPEMPartial_CountsBlocksPemCannotDecode(t *testing.T) {
	good, err := os.ReadFile("./testdata/ca-bundle.crt")
	require.NoError(t, err)

	t.Run("invalid base64 after good certificates", func(t *testing.T) {
		// Measured: Ubuntu 27.04 daily 20261201, 2026-12-10; this block appended to a
		// good chain read unparseable 0 while openssl storeutl found 2 of 3 blocks.
		data := append(append([]byte{}, good...), badBase64Block...)
		certs, skipped, err := ParseCertsFromPEMPartial(bytes.NewReader(data))
		require.NoError(t, err)
		assert.Equal(t, 17, len(certs))
		assert.Equal(t, 1, skipped)
	})

	t.Run("invalid base64 between good certificates", func(t *testing.T) {
		// Synthetic: the corrupt block sits in the middle of the bundle; no target showed this.
		data := append([]byte(badBase64Block), good...)
		certs, skipped, err := ParseCertsFromPEMPartial(bytes.NewReader(data))
		require.NoError(t, err)
		assert.Equal(t, 17, len(certs))
		assert.Equal(t, 1, skipped)
	})

	t.Run("truncated block without an END line", func(t *testing.T) {
		// Synthetic: a block cut off before its END line, followed by good
		// certificates; pem.Decode skips the dangling BEGIN line.
		data := append([]byte("-----BEGIN CERTIFICATE-----\nMIIDGjCCAgKgAwIBAgIU\n"), good...)
		certs, skipped, err := ParseCertsFromPEMPartial(bytes.NewReader(data))
		require.NoError(t, err)
		assert.Equal(t, 17, len(certs))
		assert.Equal(t, 1, skipped)
	})

	t.Run("only an invalid base64 block", func(t *testing.T) {
		// Synthetic: nothing parses, so it stays an error, now naming the bad block.
		certs, skipped, err := ParseCertsFromPEMPartial(strings.NewReader(badBase64Block))
		require.Error(t, err)
		assert.Empty(t, certs)
		assert.Equal(t, 1, skipped)
	})

	t.Run("other block types are not counted", func(t *testing.T) {
		// Synthetic: a private key next to the certificates is not a skipped certificate.
		data := append([]byte("-----BEGIN PRIVATE KEY-----\nnotbase64!!\n-----END PRIVATE KEY-----\n"), good...)
		certs, skipped, err := ParseCertsFromPEMPartial(bytes.NewReader(data))
		require.NoError(t, err)
		assert.Equal(t, 17, len(certs))
		assert.Equal(t, 0, skipped)
	})
}
