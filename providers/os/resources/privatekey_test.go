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
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/youmark/pkcs8"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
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

// Measured: OpenSSH 9.6p1 (Ubuntu 24.04.5), 2026-12-08. Each key was
// generated with ssh-keygen: `-t rsa -b 3072`, `-t ecdsa -b 256` and
// `-t ed25519` with an empty passphrase, `-t ed25519` with a passphrase,
// `-t rsa -b 2048 -m PEM` with a passphrase, and the CA `-t ed25519`. The
// expected value is the second token of `ssh-keygen -lf` on the .pub. For
// the OpenSSH-format keys, encrypted or not, `ssh-keygen -lf` on the private
// key file with its .pub moved away printed the same; for the PEM key it
// failed ("is not a key file."). rsa_3072.pub is the id_rsa.pub ssh-keygen
// wrote, renamed because .gitignore ignores id_rsa.pub. Only the .pub files
// are in testdata/sshkeys: private keys are never committed, not even for
// tests.
var measuredSSHFingerprints = map[string]string{
	"rsa_3072.pub":             "SHA256:IdtODhDSwljNxinsQ0ttzCYvS8YXeqKYBCblDzOwPmo",
	"id_ecdsa.pub":             "SHA256:hipWP1yYCMBAkoHmPnjbu7HwRHRVnR1cQgnI87c4n8A",
	"id_ed25519.pub":           "SHA256://RiMDGqziRYy++X0AVzmFhVLty2QxwIJiJpKcpGxaA",
	"id_ed25519_encrypted.pub": "SHA256:RX8UGa/1Zmav1EV8IdyQ0rKDeFNATBEKe/Q0Uo/2/9g",
	"id_rsa_pem_encrypted.pub": "SHA256:9LzuiJo4yOyIkxZs1jBa9KKB817HlFfn7J4bM5iKGzE",
	"ca.pub":                   "SHA256:g3imQInFmNu/iVj2F6vSTwgZgRctIYer2D0KfhgWsz4",
}

// readTestPubKey reads a public key from testdata/sshkeys.
func readTestPubKey(t *testing.T, name string) (ssh.PublicKey, string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "sshkeys", name))
	require.NoError(t, err)
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	require.NoError(t, err)
	return pub, string(data)
}

// opensshHeaderOnly builds an openssh-key-v1 file around a public key, with
// random bytes where the private section goes, so it holds no private key.
// This is the layout ssh-keygen writes (PROTOCOL.key); ssh-keygen -lf on such
// a file, encrypted (aes256-ctr, bcrypt) or not, printed the fingerprint of
// the public key in its header (measured as above).
func opensshHeaderOnly(t *testing.T, pub ssh.PublicKey, encrypted bool) []byte {
	t.Helper()
	priv := make([]byte, 160)
	_, err := rand.Read(priv)
	require.NoError(t, err)
	hdr := struct {
		CipherName string
		KdfName    string
		KdfOpts    string
		NumKeys    uint32
		PubKey     []byte
		PrivKey    []byte
	}{"none", "none", "", 1, pub.Marshal(), priv}
	if encrypted {
		salt := make([]byte, 16)
		_, err := rand.Read(salt)
		require.NoError(t, err)
		hdr.CipherName, hdr.KdfName = "aes256-ctr", "bcrypt"
		hdr.KdfOpts = string(ssh.Marshal(struct {
			Salt   []byte
			Rounds uint32
		}{salt, 16}))
	}
	body := append([]byte(opensshKeyMagic), ssh.Marshal(hdr)...)
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: body})
}

// encryptedPEMNoKey is a legacy encrypted PEM RSA key, as
// ssh-keygen -m PEM -N writes it, whose body is random bytes. ssh-keygen -lf
// on such a file without a .pub prints "is not a key file." (measured as
// above).
func encryptedPEMNoKey(t *testing.T) []byte {
	t.Helper()
	body := make([]byte, 1200)
	_, err := rand.Read(body)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY",
		Headers: map[string]string{
			"Proc-Type": "4,ENCRYPTED",
			"DEK-Info":  "AES-128-CBC,0A1FD2D4EB7E567ED224BE66EFB17251",
		},
		Bytes: body,
	})
}

func TestPrivatekeyFingerprint_Measured(t *testing.T) {
	const dir = "/home/alice/.ssh/"
	tests := []struct {
		name   string
		pub    string // measured .pub in testdata/sshkeys
		key    func(t *testing.T, pub ssh.PublicKey) []byte
		hasPub bool // whether the .pub is beside the key
		source fpSource
	}{
		{
			name: "RSA 3072 unencrypted", pub: "rsa_3072.pub",
			key:    func(t *testing.T, pub ssh.PublicKey) []byte { return opensshHeaderOnly(t, pub, false) },
			source: fpSourceOpenSSHHeader,
		},
		{
			name: "ECDSA 256 unencrypted", pub: "id_ecdsa.pub",
			key:    func(t *testing.T, pub ssh.PublicKey) []byte { return opensshHeaderOnly(t, pub, false) },
			source: fpSourceOpenSSHHeader,
		},
		{
			name: "Ed25519 unencrypted", pub: "id_ed25519.pub",
			key:    func(t *testing.T, pub ssh.PublicKey) []byte { return opensshHeaderOnly(t, pub, false) },
			source: fpSourceOpenSSHHeader,
		},
		{
			// The clear header is read; the private section is not decrypted.
			name: "Ed25519 encrypted OpenSSH, no .pub", pub: "id_ed25519_encrypted.pub",
			key:    func(t *testing.T, pub ssh.PublicKey) []byte { return opensshHeaderOnly(t, pub, true) },
			source: fpSourcePassphraseHeader,
		},
		{
			name: "RSA encrypted PEM with .pub", pub: "id_rsa_pem_encrypted.pub",
			key:    func(t *testing.T, _ ssh.PublicKey) []byte { return encryptedPEMNoKey(t) },
			hasPub: true,
			source: fpSourcePubFile,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pub, pubLine := readTestPubKey(t, tc.pub)
			want := measuredSSHFingerprints[tc.pub]
			require.NotEmpty(t, want)

			path := dir + "id_key"
			files := map[string]*mock.MockFileData{
				path: {Path: path, Content: string(tc.key(t, pub)), StatData: mock.FileInfo{Mode: 0o600}},
			}
			if tc.hasPub {
				files[path+".pub"] = fileEntry(path+".pub", pubLine)
			}
			runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: files})
			conn := runtime.Connection.(shared.Connection)

			fp, source, err := publicKeyFingerprint(conn.FileSystem(), path, []byte(files[path].Content))
			require.NoError(t, err)
			assert.Equal(t, want, fp)
			assert.Equal(t, tc.source, source)

			// The same through the resource, created from a path.
			got := privatekeyFromPath(t, runtime, path).GetFingerprint()
			require.NoError(t, got.Error)
			assert.Equal(t, want, got.Data)
		})
	}
}

// Measured: ssh-keygen -lf on an encrypted PEM key without a .pub fails
// ("is not a key file."), so the field is a not-found error, never "".
func TestPrivatekeyFingerprint_EncryptedWithoutPub(t *testing.T) {
	const path = "/home/alice/.ssh/id_rsa"
	tests := []struct {
		name   string
		key    func(t *testing.T) []byte
		format string
	}{
		{name: "legacy PEM", key: encryptedPEMNoKey, format: "PEM"},
		// Synthetic: encrypted PKCS#8, as openssl genpkey -aes-256-cbc writes it.
		{name: "PKCS#8", key: rsaPKCS8Encrypted, format: "PKCS#8"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{
				path: {Path: path, Content: string(tc.key(t)), StatData: mock.FileInfo{Mode: 0o600}},
			}})
			fp := privatekeyFromPath(t, runtime, path).GetFingerprint()
			require.Error(t, fp.Error)
			assert.True(t, errors.Is(fp.Error, llx.ErrNotFound), "%v", fp.Error)
			assert.Contains(t, fp.Error.Error(), "encrypted "+tc.format+" key without a .pub file")
			assert.Empty(t, fp.Data)
		})
	}
}

// Synthetic: a key generated here, in each format the key parse reads (step
// 1, the key itself), gets the fingerprint of the authorized_keys line made
// from its public key. That join is what the field is for, and it fails if
// the hash is taken over anything but the public key in wire format.
func TestPrivatekeyFingerprint_JoinsAuthorizedKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name string
		key  any
		pem  string
	}{
		{name: "RSA PKCS#8", key: rsaKey, pem: pkcs8PEM(t, rsaKey)},
		{name: "RSA PKCS#1", key: rsaKey, pem: string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))},
		{name: "ECDSA P-384 OpenSSH", key: ecKey, pem: opensshPEM(t, ecKey)},
		{name: "Ed25519 OpenSSH", key: edKey, pem: opensshPEM(t, edKey)},
		{name: "Ed25519 PKCS#8", key: edKey, pem: pkcs8PEM(t, edKey)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := ssh.NewSignerFromKey(tc.key)
			require.NoError(t, err)
			line := string(ssh.MarshalAuthorizedKey(signer.PublicKey()))

			fp, source, err := publicKeyFingerprint(afero.NewMemMapFs(), "/home/alice/.ssh/id", []byte(tc.pem))
			require.NoError(t, err)
			assert.Equal(t, fpSourceKey, source)

			entry := &mqlAuthorizedkeysEntry{
				Type: plugin.TValue[string]{Data: signer.PublicKey().Type(), State: plugin.StateIsSet},
				Key:  plugin.TValue[string]{Data: strings.Fields(line)[1], State: plugin.StateIsSet},
			}
			want, err := entry.fingerprint()
			require.NoError(t, err)
			assert.Equal(t, want, fp)
		})
	}
}

// Synthetic: when the key file holds the public key, a .pub beside it that
// names another key is not read.
func TestPrivatekeyFingerprint_KeyBeforePub(t *testing.T) {
	pub, _ := readTestPubKey(t, "id_ed25519.pub")
	_, otherPub := readTestPubKey(t, "rsa_3072.pub")
	fs := afero.NewMemMapFs()
	const path = "/home/alice/.ssh/id_ed25519"
	require.NoError(t, afero.WriteFile(fs, path+".pub", []byte(otherPub), 0o644))

	fp, source, err := publicKeyFingerprint(fs, path, opensshHeaderOnly(t, pub, true))
	require.NoError(t, err)
	assert.Equal(t, measuredSSHFingerprints["id_ed25519.pub"], fp)
	assert.Equal(t, fpSourcePassphraseHeader, source)
}

// Synthetic: the .pub fallback is an answer only when it holds a key.
func TestPrivatekeyFingerprint_PubFileErrors(t *testing.T) {
	const path = "/home/alice/.ssh/id_rsa"

	t.Run("garbage .pub is malformed", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(fs, path+".pub", []byte("not a key\n"), 0o644))
		_, _, err := publicKeyFingerprint(fs, path, encryptedPEMNoKey(t))
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrMalformedData), "%v", err)
	})

	t.Run("a directory named .pub is no .pub", func(t *testing.T) {
		fs := afero.NewMemMapFs()
		require.NoError(t, fs.MkdirAll(path+".pub", 0o755))
		_, _, err := publicKeyFingerprint(fs, path, encryptedPEMNoKey(t))
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrNotFound), "%v", err)
	})

	t.Run("unreadable .pub is forbidden", func(t *testing.T) {
		runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{
			"/home/alice/.ssh": dirEntry("/home/alice/.ssh"),
		}}, "/home/alice/.ssh")
		fs := runtime.Connection.(shared.Connection).FileSystem()
		_, _, err := publicKeyFingerprint(fs, path, encryptedPEMNoKey(t))
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden), "%v", err)
	})
}

// Synthetic: content that is no key and has no .pub is malformed data, not
// "encrypted".
func TestPrivatekeyFingerprint_Undecodable(t *testing.T) {
	_, _, err := publicKeyFingerprint(afero.NewMemMapFs(), "/k", []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"))
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrMalformedData), "%v", err)
}

// Synthetic: user.sshkeys sets pem itself; fingerprint reads that value and
// does not read the key file again.
func TestPrivatekeyFingerprint_PresetPem(t *testing.T) {
	pub, _ := readTestPubKey(t, "id_ecdsa.pub")
	runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{}})
	raw, err := NewResource(runtime, "privatekey", map[string]*llx.RawData{
		"pem":  llx.StringData(string(opensshHeaderOnly(t, pub, false))),
		"path": llx.StringData("/home/alice/.ssh/id_ecdsa"),
	})
	require.NoError(t, err)
	fp := raw.(*mqlPrivatekey).GetFingerprint()
	require.NoError(t, fp.Error)
	assert.Equal(t, measuredSSHFingerprints["id_ecdsa.pub"], fp.Data)
}

// opensshHeaderForBlob builds an openssh-key-v1 file around a public
// key blob of any type, with zeros where the private section goes.
func opensshHeaderForBlob(blob []byte, encrypted bool) []byte {
	hdr := struct {
		CipherName string
		KdfName    string
		KdfOpts    string
		NumKeys    uint32
		PubKey     []byte
		PrivKey    []byte
	}{"none", "none", "", 1, blob, make([]byte, 64)}
	if encrypted {
		hdr.CipherName, hdr.KdfName = "aes256-ctr", "bcrypt"
		hdr.KdfOpts = string(ssh.Marshal(struct {
			Salt   []byte
			Rounds uint32
		}{make([]byte, 16), 16}))
	}
	body := append([]byte(opensshKeyMagic), ssh.Marshal(hdr)...)
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: body})
}

// Synthetic: only an encrypted PEM or PKCS#8 key is answered from the .pub
// beside it. Any other file that yields no key is an error, although a .pub
// of some other key sits next to it.
func TestPrivatekeyFingerprint_NoSiblingUnlessEncrypted(t *testing.T) {
	const path = "/home/alice/.ssh/id_key"
	_, otherPub := readTestPubKey(t, "rsa_3072.pub")

	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	// an EC key that spells out its curve parameters where the curve's name
	// belongs, as LibreSSL writes them
	explicitCurve, err := asn1.Marshal(struct {
		Version    int
		PrivateKey []byte
		Parameters struct{ Version int } `asn1:"explicit,tag:0"`
	}{1, make([]byte, 32), struct{ Version int }{1}})
	require.NoError(t, err)

	tests := []struct {
		name string
		key  string
		kind error
	}{
		{"empty file", "", llx.ErrMalformedData},
		{"PEM header only", "-----BEGIN RSA PRIVATE KEY-----\n", llx.ErrMalformedData},
		{"PEM body is no key", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte("not DER")})), llx.ErrMalformedData},
		{"truncated OpenSSH header", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n", llx.ErrMalformedData},
		{"a certificate, not a key", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: explicitCurve})), llx.ErrMalformedData},
		{"P-224 key, which SSH has no type for", pkcs8PEM(t, p224), llx.ErrNotApplicable},
		{"EC key with explicit curve parameters", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: explicitCurve})), llx.ErrNotApplicable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fs := afero.NewMemMapFs()
			require.NoError(t, afero.WriteFile(fs, path+".pub", []byte(otherPub), 0o644))
			fp, source, err := publicKeyFingerprint(fs, path, []byte(tc.key))
			require.Error(t, err)
			assert.True(t, errors.Is(err, tc.kind), "%v", err)
			assert.Empty(t, fp)
			assert.Equal(t, fpSourceNone, source)
		})
	}
}

// Synthetic: the .pub beside an encrypted key counts only as a regular file
// of a public key's size. A symbolic link is not followed, and a file that
// reports a small size is still read no further than the bound.
func TestPrivatekeyFingerprint_PubFileIsBoundedRegularFile(t *testing.T) {
	const path = "/home/alice/.ssh/id_rsa"
	_, pubLine := readTestPubKey(t, "id_rsa_pem_encrypted.pub")

	t.Run("symbolic link", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		require.NoError(t, afero.WriteFile(mem, path+".pub", []byte(pubLine), 0o644))
		fs := &typedFs{Fs: mem, lstat: map[string]os.FileMode{path + ".pub": os.ModeSymlink}}
		fp, _, err := publicKeyFingerprint(fs, path, encryptedPEMNoKey(t))
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrNotFound), "%v", err)
		assert.Empty(t, fp)
	})

	t.Run("larger than it reports", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		content := pubLine + strings.Repeat("#\n", maxPubKeyFileSize)
		require.NoError(t, afero.WriteFile(mem, path+".pub", []byte(content), 0o644))
		fs := &typedFs{Fs: mem, size: map[string]int64{path + ".pub": 0}}
		fp, _, err := publicKeyFingerprint(fs, path, encryptedPEMNoKey(t))
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrNotFound), "%v", err)
		assert.Empty(t, fp)
	})
}

// Synthetic: a key type golang.org/x/crypto/ssh does not know, in the clear
// header of an OpenSSH-format key, gets the fingerprint authorized_keys
// gives the same key: the hash of the public key as it stands.
func TestPrivatekeyFingerprint_UnknownTypeJoinsAuthorizedKey(t *testing.T) {
	const keyType = "ssh-mldsa44-ed25519"
	blob := ssh.Marshal(struct{ T, K string }{keyType, strings.Repeat("k", 1344)})
	want, err := newAuthorizedkeysEntry(keyType, base64.StdEncoding.EncodeToString(blob)).fingerprint()
	require.NoError(t, err)
	sum := sha256.Sum256(blob)
	require.Equal(t, "SHA256:"+base64.RawStdEncoding.EncodeToString(sum[:]), want)

	for _, encrypted := range []bool{false, true} {
		fp, source, err := publicKeyFingerprint(afero.NewMemMapFs(), "/home/alice/.ssh/id", opensshHeaderForBlob(blob, encrypted))
		require.NoError(t, err, "encrypted %v", encrypted)
		assert.Equal(t, want, fp)
		assert.Equal(t, fpSourceOpenSSHHeader, source)
	}
}

// Synthetic: a PuTTY key file (.ppk, format described in the PuTTY manual,
// appendix C) keeps the public key in the clear in Public-Lines, base64 of
// the SSH wire format, also when Encryption is set. No PuTTY wrote these.
func TestPrivatekeyFingerprint_PuTTY(t *testing.T) {
	pub, _ := readTestPubKey(t, "id_ed25519.pub")
	b64 := base64.StdEncoding.EncodeToString(pub.Marshal())
	ppk := func(encryption, eol string) []byte {
		lines := []string{
			"PuTTY-User-Key-File-3: ssh-ed25519",
			"Encryption: " + encryption,
			"Comment: test-only",
			"Public-Lines: 2",
			b64[:64],
			b64[64:],
			"Private-Lines: 1",
			"AAAA",
			"Private-MAC: 00",
			"",
		}
		return []byte(strings.Join(lines, eol))
	}
	for _, key := range [][]byte{ppk("none", "\n"), ppk("aes256-cbc", "\r\n")} {
		fp, source, err := publicKeyFingerprint(afero.NewMemMapFs(), "/home/alice/id.ppk", key)
		require.NoError(t, err)
		assert.Equal(t, measuredSSHFingerprints["id_ed25519.pub"], fp)
		assert.Equal(t, fpSourcePuTTY, source)
	}

	_, _, err := publicKeyFingerprint(afero.NewMemMapFs(), "/home/alice/id.ppk", []byte("PuTTY-User-Key-File-3: ssh-ed25519\nPublic-Lines: 4\nAAAA\n"))
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrMalformedData), "%v", err)
}
