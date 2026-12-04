// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/youmark/pkcs8"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"golang.org/x/crypto/ssh"
)

// pkcs8PEM marshals a private key to an unencrypted PKCS#8 PEM block.
func pkcs8PEM(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// opensshPEM marshals a private key to an OpenSSH-format PEM block. This is the
// default output of `ssh-keygen`, and unlike PKCS#8 it makes ParseRawPrivateKey
// return a *pointer* (e.g. *ed25519.PrivateKey), which the introspection
// switches must handle alongside the PKCS#8 value type.
func opensshPEM(t *testing.T, key any) string {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(key, "")
	require.NoError(t, err)
	return string(pem.EncodeToMemory(block))
}

// newPrivatekey builds a privatekey resource whose static pem field is set,
// so the computed publicKeyAlgorithm/publicKeyBits helpers can be exercised
// without a live connection.
func newPrivatekey(pemStr string) *mqlPrivatekey {
	return &mqlPrivatekey{
		Pem: plugin.TValue[string]{Data: pemStr, State: plugin.StateIsSet},
	}
}

func TestPrivatekeyPublicKeyIntrospection(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name          string
		pem           string
		wantAlgorithm string
		wantBits      int64
	}{
		{
			name:          "RSA-2048",
			pem:           pkcs8PEM(t, rsaKey),
			wantAlgorithm: "RSA",
			wantBits:      2048,
		},
		{
			name:          "ECDSA P-256",
			pem:           pkcs8PEM(t, ecKey),
			wantAlgorithm: "ECDSA",
			wantBits:      256,
		},
		{
			name:          "Ed25519",
			pem:           pkcs8PEM(t, edKey),
			wantAlgorithm: "Ed25519",
			wantBits:      256,
		},
		{
			// OpenSSH format yields a *ed25519.PrivateKey (pointer), unlike the
			// PKCS#8 case above which yields the value type. Both must resolve.
			name:          "Ed25519 (OpenSSH)",
			pem:           opensshPEM(t, edKey),
			wantAlgorithm: "Ed25519",
			wantBits:      256,
		},
	}

	// Synthetic: ML-DSA keys in PKCS#8, which crypto/x509 parses from Go 1.27;
	// no target showed one. Bits is the encoded public key size (FIPS 204).
	for _, p := range []struct {
		params mldsa.Parameters
		bits   int64
	}{
		{mldsa.MLDSA44(), 10496},
		{mldsa.MLDSA65(), 15616},
		{mldsa.MLDSA87(), 20736},
	} {
		key, err := mldsa.GenerateKey(p.params)
		require.NoError(t, err)
		tests = append(tests, struct {
			name          string
			pem           string
			wantAlgorithm string
			wantBits      int64
		}{p.params.String(), pkcs8PEM(t, key), "ML-DSA", p.bits})
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pk := newPrivatekey(tc.pem)

			algo, err := pk.publicKeyAlgorithm()
			require.NoError(t, err)
			require.Equal(t, tc.wantAlgorithm, algo)

			bits, err := pk.publicKeyBits()
			require.NoError(t, err)
			require.Equal(t, tc.wantBits, bits)
		})
	}
}

func TestPrivatekeyEncryptedLegacyPEM(t *testing.T) {
	// Legacy PEM encryption (`Proc-Type: 4,ENCRYPTED`) hides the key size but
	// the block type still names the algorithm. The size is null, not 0.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der := x509.MarshalPKCS1PrivateKey(rsaKey)
	//nolint:staticcheck // x509.EncryptPEMBlock is deprecated but still the
	// simplest way to produce an encrypted PEM fixture for this test.
	encBlock, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", der, []byte("secret"), x509.PEMCipherAES256)
	require.NoError(t, err)
	data := pem.EncodeToMemory(encBlock)

	require.True(t, keyEncrypted(data))

	pk := newPrivatekey(string(data))
	algo, err := pk.publicKeyAlgorithm()
	require.NoError(t, err)
	require.Equal(t, "RSA", algo)

	_, err = pk.publicKeyBits()
	require.NoError(t, err)
	require.True(t, pk.PublicKeyBits.IsNull())
}

func TestPrivatekeyEncryptedOpenSSH(t *testing.T) {
	// `ssh-keygen -N <passphrase>` writes an OpenSSH-format key whose PEM text
	// has no ENCRYPTED marker; the cipher name is inside the base64 body and
	// the public key is stored unencrypted next to it.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name     string
		key      any
		wantAlgo string
		wantBits int64
	}{
		{"Ed25519", edKey, "Ed25519", 256},
		{"RSA-3072", rsaKey, "RSA", 3072},
		{"ECDSA P-384", ecKey, "ECDSA", 384},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			block, err := ssh.MarshalPrivateKeyWithPassphrase(tc.key, "", []byte("secret"))
			require.NoError(t, err)
			data := pem.EncodeToMemory(block)
			require.NotContains(t, string(data), "ENCRYPTED")

			require.True(t, keyEncrypted(data))

			pk := newPrivatekey(string(data))
			algo, err := pk.publicKeyAlgorithm()
			require.NoError(t, err)
			require.Equal(t, tc.wantAlgo, algo)

			bits, err := pk.publicKeyBits()
			require.NoError(t, err)
			require.Equal(t, tc.wantBits, bits)
		})
	}
}

func TestPrivatekeyEncryptedPKCS8(t *testing.T) {
	// `openssl pkcs8 -topk8 -v2 aes256` writes an ENCRYPTED PRIVATE KEY block,
	// which x/crypto/ssh rejects as an unsupported key type. The body is
	// opaque to the parser, so random bytes stand in for the ciphertext.
	body := make([]byte, 128)
	_, err := rand.Read(body)
	require.NoError(t, err)
	data := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: body})

	require.True(t, keyEncrypted(data))

	pk := newPrivatekey(string(data))
	_, err = pk.publicKeyAlgorithm()
	require.NoError(t, err)
	require.True(t, pk.PublicKeyAlgorithm.IsNull())

	_, err = pk.publicKeyBits()
	require.NoError(t, err)
	require.True(t, pk.PublicKeyBits.IsNull())
}

func TestPrivatekeyUnencryptedNotReportedEncrypted(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	require.False(t, keyEncrypted([]byte(opensshPEM(t, edKey))))
	require.False(t, keyEncrypted([]byte(pkcs8PEM(t, rsaKey))))
	require.False(t, keyEncrypted([]byte("not a valid pem")))
}

// keyEncrypted mirrors how user.sshkeys derives the encrypted field.
func keyEncrypted(data []byte) bool {
	info, err := inspectPrivateKey(data)
	return err == nil && info.Encrypted
}

func TestPrivatekeySeededParseIsNotRepeated(t *testing.T) {
	// user.sshkeys inspects each key once and seeds the result; the accessors
	// must use it rather than parse the PEM again. The PEM here is garbage, so
	// a second parse would return an error instead of the seeded values.
	pk := newPrivatekey("not a valid pem")
	pk.seedParsedKey(privateKeyInfo{Encrypted: true, Algorithm: "Ed25519", Bits: 256}, nil)

	algo, err := pk.publicKeyAlgorithm()
	require.NoError(t, err)
	require.Equal(t, "Ed25519", algo)

	bits, err := pk.publicKeyBits()
	require.NoError(t, err)
	require.Equal(t, int64(256), bits)
}

func TestPrivatekeyGarbagePEM(t *testing.T) {
	pk := newPrivatekey("not a valid pem")

	_, err := pk.publicKeyAlgorithm()
	require.NoError(t, err)
	require.True(t, pk.PublicKeyAlgorithm.IsNull())

	_, err = pk.publicKeyBits()
	require.NoError(t, err)
	require.True(t, pk.PublicKeyBits.IsNull())
}

// explicitCurvePKCS8 is the shape `openssl genpkey -algorithm EC
// -pkeyopt ec_paramgen_curve:prime256v1` writes on RHEL 7 (OpenSSL 1.0.2,
// no named-curve encoding): the curve is spelled out as explicit
// parameters, which x/crypto and OpenSSH 7.4 both reject with
// "x509: unknown elliptic curve".
func explicitCurvePKCS8(t *testing.T) string {
	t.Helper()
	type algorithmIdentifier struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue
	}
	type pkcs8 struct {
		Version    int
		Algo       algorithmIdentifier
		PrivateKey []byte
	}
	type ecPrivateKey struct {
		Version    int
		PrivateKey []byte
	}
	// ECParameters ::= SEQUENCE { version, fieldID, curve, base, order, ... }
	params, err := asn1.Marshal(struct {
		Version int
		FieldID struct {
			FieldType asn1.ObjectIdentifier
			Prime     *big.Int
		}
	}{Version: 1, FieldID: struct {
		FieldType asn1.ObjectIdentifier
		Prime     *big.Int
	}{asn1.ObjectIdentifier{1, 2, 840, 10045, 1, 1}, elliptic.P256().Params().P}})
	require.NoError(t, err)
	inner, err := asn1.Marshal(ecPrivateKey{Version: 1, PrivateKey: make([]byte, 32)})
	require.NoError(t, err)
	der, err := asn1.Marshal(pkcs8{
		Algo: algorithmIdentifier{
			Algorithm:  asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1},
			Parameters: asn1.RawValue{FullBytes: params},
		},
		PrivateKey: inner,
	})
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func TestPrivatekeyUnparsableKeyIsNull(t *testing.T) {
	data := []byte(explicitCurvePKCS8(t))
	_, inspectErr := inspectPrivateKey(data)
	require.ErrorContains(t, inspectErr, "unknown elliptic curve")

	// as user.sshkeys builds it: inspected once, the result seeded
	pk := newPrivatekey(string(data))
	pk.seedParsedKey(inspectPrivateKey(data))
	_, err := pk.publicKeyAlgorithm()
	require.NoError(t, err)
	require.True(t, pk.PublicKeyAlgorithm.IsNull())
	_, err = pk.publicKeyBits()
	require.NoError(t, err)
	require.True(t, pk.PublicKeyBits.IsNull())

	// as privatekey(pem: ...) parses it on demand
	pk = newPrivatekey(string(data))
	_, err = pk.publicKeyAlgorithm()
	require.NoError(t, err)
	require.True(t, pk.PublicKeyAlgorithm.IsNull())
}

// privatekeyFromPath creates privatekey(path: path) on a mock connection
// holding files, the way a query does.
func privatekeyFromPath(t *testing.T, runtime *plugin.Runtime, path string) *mqlPrivatekey {
	t.Helper()
	raw, err := NewResource(runtime, "privatekey", map[string]*llx.RawData{"path": llx.StringData(path)})
	require.NoError(t, err)
	return raw.(*mqlPrivatekey)
}

func TestPrivatekeyFromPath(t *testing.T) {
	// Synthetic (generated): each key is generated when the test runs, in the
	// formats ssh-keygen and openssl write (legacy PEM with a passphrase,
	// OpenSSH with and without one, encrypted PKCS#8). Private keys are never
	// committed, not even for tests.
	tests := []struct {
		fixture   string
		make      func(t *testing.T) []byte
		encrypted bool
		algorithm string // "" means null
		bits      int64  // 0 means null
	}{
		{fixture: "rsa_pem_encrypted", make: rsaLegacyPEMEncrypted, encrypted: true, algorithm: "RSA"},
		{fixture: "ed25519_unencrypted", make: ed25519OpenSSH, encrypted: false, algorithm: "Ed25519", bits: 256},
		{fixture: "rsa_openssh_encrypted", make: rsaOpenSSHEncrypted, encrypted: true, algorithm: "RSA", bits: 3072},
		{fixture: "pkcs8_encrypted.pem", make: rsaPKCS8Encrypted, encrypted: true},
	}
	for _, tc := range tests {
		t.Run(tc.fixture, func(t *testing.T) {
			data := tc.make(t)
			path := "/home/alice/.ssh/" + tc.fixture
			runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{
				path: {Path: path, Content: string(data), StatData: mock.FileInfo{Mode: 0o600}},
			}})
			pk := privatekeyFromPath(t, runtime, path)

			pemData := pk.GetPem()
			require.NoError(t, pemData.Error)
			assert.Equal(t, string(data), pemData.Data)

			encrypted := pk.GetEncrypted()
			require.NoError(t, encrypted.Error)
			assert.False(t, encrypted.IsNull())
			assert.Equal(t, tc.encrypted, encrypted.Data)

			algo := pk.GetPublicKeyAlgorithm()
			require.NoError(t, algo.Error)
			if tc.algorithm == "" {
				assert.True(t, algo.IsNull(), "algorithm must be null, got %q", algo.Data)
			} else {
				assert.Equal(t, tc.algorithm, algo.Data)
			}

			bits := pk.GetPublicKeyBits()
			require.NoError(t, bits.Error)
			if tc.bits == 0 {
				assert.True(t, bits.IsNull(), "bits must be null, got %d", bits.Data)
			} else {
				assert.Equal(t, tc.bits, bits.Data)
			}
		})
	}
}

// rsaLegacyPEMEncrypted is an RSA key in the legacy PEM format with a
// passphrase, as ssh-keygen -m PEM -N writes it.
func rsaLegacyPEMEncrypted(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	//nolint:staticcheck // the deprecated legacy format is the input under test
	block, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key), []byte("secret"), x509.PEMCipherAES128)
	require.NoError(t, err)
	return pem.EncodeToMemory(block)
}

// ed25519OpenSSH is an unencrypted Ed25519 key in the OpenSSH format.
func ed25519OpenSSH(t *testing.T) []byte {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKey(key, "")
	require.NoError(t, err)
	return pem.EncodeToMemory(block)
}

// rsaOpenSSHEncrypted is a 3072-bit RSA key in the OpenSSH format with a
// passphrase, as ssh-keygen -t rsa -b 3072 -N writes it.
func rsaOpenSSHEncrypted(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, "", []byte("secret"))
	require.NoError(t, err)
	return pem.EncodeToMemory(block)
}

// rsaPKCS8Encrypted is an RSA key in encrypted PKCS#8, as
// openssl genpkey -aes-256-cbc writes it.
func rsaPKCS8Encrypted(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := pkcs8.MarshalPrivateKey(key, []byte("secret"), nil)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der})
}

// Synthetic: a path with no file names the path in the error of every field
// that needs the key.
func TestPrivatekeyFromPath_MissingFile(t *testing.T) {
	const path = "/home/alice/.ssh/id_missing"

	t.Run("v13 behavior", func(t *testing.T) {
		withStructuredErrors(t, false)
		pk := privatekeyFromPath(t, newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{}}), path)
		pemData := pk.GetPem()
		require.Error(t, pemData.Error)
		assert.Equal(t, "private key "+path+" does not exist", pemData.Error.Error())
		assert.False(t, errors.Is(pemData.Error, llx.ErrNotFound))
		assert.Equal(t, pemData.Error, pk.GetEncrypted().Error)
	})

	t.Run("structured errors", func(t *testing.T) {
		withStructuredErrors(t, true)
		pk := privatekeyFromPath(t, newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{}}), path)
		pemData := pk.GetPem()
		require.Error(t, pemData.Error)
		assert.Contains(t, pemData.Error.Error(), "private key "+path+" does not exist")
		assert.True(t, errors.Is(pemData.Error, llx.ErrNotFound), "a missing key file is NotFound")
		assert.True(t, errors.Is(pk.GetEncrypted().Error, llx.ErrNotFound))
		assert.True(t, errors.Is(pk.GetPublicKeyAlgorithm().Error, llx.ErrNotFound))
	})
}

// Synthetic: a key in a directory the scan cannot read is a refusal, in both
// modes (v13 failed these fields with "field was never set").
func TestPrivatekeyFromPath_Unreadable(t *testing.T) {
	const path = "/home/alice/.ssh/id_ed25519"
	for _, structured := range []bool{false, true} {
		withStructuredErrors(t, structured)
		runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{
			"/home/alice/.ssh": dirEntry("/home/alice/.ssh"),
			path:               {Path: path, Content: "-----BEGIN OPENSSH PRIVATE KEY-----\n", StatData: mock.FileInfo{Mode: 0o600}},
		}}, "/home/alice/.ssh")
		pk := privatekeyFromPath(t, runtime, path)
		pemData := pk.GetPem()
		require.Error(t, pemData.Error)
		assert.True(t, errors.Is(pemData.Error, llx.ErrForbidden), "structured=%v: %v", structured, pemData.Error)
		assert.True(t, errors.Is(pk.GetEncrypted().Error, llx.ErrForbidden), "structured=%v", structured)
	}
}

// Synthetic: user.sshkeys sets pem and encrypted when it creates the
// resource; those values are kept and the file is not read again.
func TestPrivatekeyPresetPemIsKept(t *testing.T) {
	const path = "/home/alice/.ssh/id_rsa"
	runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{}})
	raw, err := NewResource(runtime, "privatekey", map[string]*llx.RawData{
		"pem":       llx.StringData("preset"),
		"encrypted": llx.BoolData(true),
		"path":      llx.StringData(path),
	})
	require.NoError(t, err)
	pk := raw.(*mqlPrivatekey)
	require.NoError(t, pk.GetPem().Error)
	assert.Equal(t, "preset", pk.GetPem().Data)
	require.NoError(t, pk.GetEncrypted().Error)
	assert.True(t, pk.GetEncrypted().Data)
}
