// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readListeners(t *testing.T, file string) []Listener {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", file))
	require.NoError(t, err)
	var res []Listener
	require.NoError(t, json.Unmarshal(data, &res))
	return res
}

// Measured: Vault 2.2.2 in dev mode, 2026-12-01.
func TestServerConfig(t *testing.T) {
	cfg, err := newFixtureClient(t).ServerConfig(context.Background())
	require.NoError(t, err)

	assert.False(t, cfg.RawStorageEndpoint)
	assert.True(t, cfg.EnableUI)
	assert.False(t, cfg.IntrospectionEndpoint)
	require.NotNil(t, cfg.DisableMlock)
	assert.True(t, *cfg.DisableMlock)
	assert.Equal(t, "", cfg.LogLevel)
	assert.Equal(t, Seconds(0), cfg.MaxLeaseTTL)

	// The dev listener writes tls_disable as a JSON boolean.
	require.Len(t, cfg.Listeners, 1)
	l := cfg.Listeners[0]
	assert.Equal(t, "tcp", l.Type)
	assert.Equal(t, "127.0.0.1:8200", l.Address())
	disabled, err := l.TLSDisabled()
	require.NoError(t, err)
	assert.True(t, disabled)
	minVersion, err := l.TLSMinVersion()
	require.NoError(t, err)
	assert.Equal(t, "", minVersion, "a listener without TLS has no TLS version")
}

// Measured: OpenBao 2.7.3 in dev mode, 2026-12-01. OpenBao removed memory
// locking and does not send disable_mlock.
func TestServerConfigOpenBao(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "openbao-sys-config-state-sanitized.json"))
	require.NoError(t, err)
	var cfg ServerConfig
	require.NoError(t, decodeData(data, "sys/config/state/sanitized", &cfg))
	assert.Nil(t, cfg.DisableMlock)
	assert.True(t, cfg.EnableUI)
	require.Len(t, cfg.Listeners, 1)
}

// Measured: the listeners of one config file on Vault 2.2.2, Vault 1.15.6
// and OpenBao 2.7.3, 2026-12-01. The servers return each setting as it was
// written, so the same flag arrives as a string and as a boolean.
func TestListenerTLS(t *testing.T) {
	listeners := readListeners(t, "listeners-tls.json")
	require.Len(t, listeners, 3)

	tls13 := listeners[0]
	disabled, err := tls13.TLSDisabled()
	require.NoError(t, err)
	assert.False(t, disabled, "a listener with no tls_disable serves TLS")
	minVersion, err := tls13.TLSMinVersion()
	require.NoError(t, err)
	assert.Equal(t, "tls13", minVersion)
	noClientCerts, err := tls13.Bool("tls_disable_client_certs")
	require.NoError(t, err)
	assert.True(t, noClientCerts, `"true" as a string`)
	assert.Equal(t, "/c/c.pem", tls13.String("tls_cert_file"))
	assert.Empty(t, tls13.List("tls_cipher_suites"))

	plain := listeners[1]
	disabled, err = plain.TLSDisabled()
	require.NoError(t, err)
	assert.True(t, disabled, `tls_disable = "1"`)
	minVersion, err = plain.TLSMinVersion()
	require.NoError(t, err)
	assert.Equal(t, "", minVersion)
	assert.Equal(t, []string{"10.0.0.0/8"}, plain.List("x_forwarded_for_authorized_addrs"))

	defaults := listeners[2]
	disabled, err = defaults.TLSDisabled()
	require.NoError(t, err)
	assert.False(t, disabled, "tls_disable = false as a boolean")
	minVersion, err = defaults.TLSMinVersion()
	require.NoError(t, err)
	assert.Equal(t, "tls12", minVersion, "no tls_min_version means the default")
	assert.Equal(t, []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}, defaults.List("tls_cipher_suites"))
	assert.Equal(t, "false", defaults.Options()["tls_disable"])
}

// Synthetic: forms of a setting that no captured server used.
func TestListenerSettings(t *testing.T) {
	l := Listener{Type: "tcp", Settings: map[string]any{
		"address":           "0.0.0.0:8200",
		"tls_disable":       float64(1),
		"tls_cipher_suites": []any{"A", " B ", ""},
		"tls_min_version":   "tls11",
		"telemetry":         map[string]any{"unauthenticated_metrics_access": true},
		"bad":               "maybe",
	}}

	disabled, err := l.TLSDisabled()
	require.NoError(t, err)
	assert.True(t, disabled, "a number is true when it is not zero")
	assert.Equal(t, []string{"A", "B"}, l.List("tls_cipher_suites"))
	assert.Equal(t, "A, B ,", l.String("tls_cipher_suites"))

	_, err = l.Bool("bad")
	assert.Error(t, err, "a value Vault would refuse is an error, not false")

	opts := l.Options()
	assert.NotContains(t, opts, "telemetry", "nested blocks have no text form")
	assert.Equal(t, "1", opts["tls_disable"])

	unix := Listener{Type: "unix", Settings: map[string]any{"address": "/run/vault.sock"}}
	disabled, err = unix.TLSDisabled()
	require.NoError(t, err)
	assert.True(t, disabled, "a unix socket serves no TLS")
	minVersion, err := unix.TLSMinVersion()
	require.NoError(t, err)
	assert.Equal(t, "", minVersion)
}

// Measured: Vault 2.2.2 in dev mode, 2026-12-01.
func TestKeyStatusAndRotation(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	k, err := client.KeyStatus(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(1), k.Term)
	assert.Equal(t, "2026-12-01T14:12:47.359047002Z", k.InstallTime)
	require.NotNil(t, k.Encryptions)

	r, err := client.RotateConfig(ctx)
	require.NoError(t, err)
	assert.True(t, r.Enabled)
	assert.Equal(t, Seconds(720*3600), r.Interval, `"720h0m0s" as a Go duration`)
	assert.Equal(t, int64(3000000000), r.MaxOperations)
}

// Measured: Vault 2.2.2 in dev mode, 2026-12-01.
func TestTransitKeys(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	names, err := client.TransitKeyNames(ctx, "transit/")
	require.NoError(t, err)
	assert.Equal(t, []string{"app", "signing"}, names)

	app, err := client.TransitKey(ctx, "transit/", "app")
	require.NoError(t, err)
	assert.Equal(t, "aes256-gcm96", app.Type)
	assert.False(t, app.Exportable)
	assert.False(t, app.DeletionAllowed)
	assert.Equal(t, Seconds(0), app.AutoRotatePeriod)
	assert.Equal(t, int64(1), app.LatestVersion)
	assert.True(t, app.SupportsEncryption)
	unix, text := app.LatestVersionCreated()
	assert.Equal(t, int64(1796134371), unix, "a symmetric key lists its versions as Unix times")
	assert.Equal(t, "", text)

	signing, err := client.TransitKey(ctx, "transit/", "signing")
	require.NoError(t, err)
	assert.Equal(t, "ecdsa-p256", signing.Type)
	assert.True(t, signing.Exportable)
	assert.True(t, signing.AllowPlaintextBackup)
	assert.True(t, signing.DeletionAllowed)
	assert.Equal(t, Seconds(720*3600), signing.AutoRotatePeriod)
	assert.True(t, signing.SupportsSigning)
	assert.False(t, signing.SupportsEncryption)
	unix, text = signing.LatestVersionCreated()
	assert.Equal(t, int64(0), unix)
	assert.Equal(t, "2026-12-01T14:12:51.667062963Z", text, "an asymmetric key lists its versions as objects")
}

// Synthetic: a latest version that is not in the list of versions.
func TestTransitKeyMissingVersion(t *testing.T) {
	k := TransitKey{LatestVersion: 3, Versions: map[string]TransitKeyVersion{"1": {Unix: 10}}}
	unix, text := k.LatestVersionCreated()
	assert.Equal(t, int64(0), unix)
	assert.Equal(t, "", text)
}

// Measured: Vault 2.2.2 in dev mode, 2026-12-01.
func TestKVConfig(t *testing.T) {
	c, err := newFixtureClient(t).KVConfig(context.Background(), "kv2/")
	require.NoError(t, err)
	assert.Equal(t, int64(5), c.MaxVersions)
	assert.True(t, c.CasRequired)
	assert.Equal(t, Seconds(720*3600), c.DeleteVersionAfter)
}

// Measured: the keys of transit_pq/ on Vault 2.2.2 in dev mode, 2026-12-09:
// aes (aes256-gcm96), mac (hmac, key_size 64), rsa (rsa-3072), ed (ed25519)
// and signer (ecdsa-p256, rotated once; version 2 has a certificate chain of
// its own certificate and the EC root of pki_pq/ that signed its CSR).
func TestTransitKeyVersions(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	mac, err := client.TransitKey(ctx, "transit_pq/", "mac")
	require.NoError(t, err)
	assert.Equal(t, int64(64), mac.KeySize)
	assert.Equal(t, []string{"message-authentication"}, mac.KeyUsages)
	assert.Equal(t, "hmac", mac.LatestVersionType)
	assert.Empty(t, mac.VersionList(), "the server sends null for the versions of an hmac key")

	aes, err := client.TransitKey(ctx, "transit_pq/", "aes")
	require.NoError(t, err)
	assert.Zero(t, aes.KeySize, "the server sends key_size for hmac keys only")
	assert.Equal(t, []string{"aead-encryption"}, aes.KeyUsages)
	versions := aes.VersionList()
	require.Len(t, versions, 1)
	assert.Equal(t, int64(1), versions[0].Number)
	assert.NotZero(t, versions[0].Unix)
	assert.Empty(t, versions[0].Name, "a symmetric version is only a time")
	assert.Empty(t, versions[0].PublicKey)

	rsa, err := client.TransitKey(ctx, "transit_pq/", "rsa")
	require.NoError(t, err)
	assert.Equal(t, []string{"asymmetric-encryption", "digital-signature"}, rsa.KeyUsages)
	versions = rsa.VersionList()
	require.Len(t, versions, 1)
	assert.Equal(t, "rsa-3072", versions[0].Name)
	assert.Contains(t, versions[0].PublicKey, "-----BEGIN PUBLIC KEY-----")
	assert.Empty(t, versions[0].CertificateChain)

	ed, err := client.TransitKey(ctx, "transit_pq/", "ed")
	require.NoError(t, err)
	versions = ed.VersionList()
	require.Len(t, versions, 1)
	assert.Equal(t, "ed25519", versions[0].Name)
	assert.NotContains(t, versions[0].PublicKey, "BEGIN", "an ed25519 public key is base64, not PEM")

	signer, err := client.TransitKey(ctx, "transit_pq/", "signer")
	require.NoError(t, err)
	assert.Empty(t, signer.ParameterSet)
	assert.Empty(t, signer.HybridKeyTypePQC)
	versions = signer.VersionList()
	require.Len(t, versions, 2)
	assert.Equal(t, []int64{1, 2}, []int64{versions[0].Number, versions[1].Number})
	assert.Equal(t, "P-256", versions[0].Name)
	assert.Empty(t, versions[0].CertificateChain)
	assert.Equal(t, "2026-12-09T23:07:50.621156509Z", versions[1].CreationTime)
	assert.Equal(t, 2, strings.Count(versions[1].CertificateChain, "-----BEGIN CERTIFICATE-----"))
}

// Synthetic: the Enterprise fields of an ML-DSA and a hybrid key, as
// builtin/logical/transit/path_keys.go formats them; no server here had
// Enterprise. A version number that is not an integer is left out.
func TestTransitKeyEnterpriseFields(t *testing.T) {
	var k TransitKey
	require.NoError(t, json.Unmarshal([]byte(`{
		"type": "hybrid", "parameter_set": "65",
		"hybrid_key_type_pqc": "ml-dsa", "hybrid_key_type_ec": "ecdsa-p256",
		"keys": {"2": {"name": "hybrid", "creation_time": "2026-01-02T00:00:00Z"}, "1": {"name": "hybrid"}, "x": 5}
	}`), &k))
	assert.Equal(t, "65", k.ParameterSet)
	assert.Equal(t, "ml-dsa", k.HybridKeyTypePQC)
	assert.Equal(t, "ecdsa-p256", k.HybridKeyTypeEC)
	versions := k.VersionList()
	require.Len(t, versions, 2)
	assert.Equal(t, int64(1), versions[0].Number)
	assert.Equal(t, "2026-01-02T00:00:00Z", versions[1].CreationTime)
}
