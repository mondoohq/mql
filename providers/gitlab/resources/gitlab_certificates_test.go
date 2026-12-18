// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
)

func TestCertificateBundle(t *testing.T) {
	// Synthetic: generated certificates and PEM blocks; no target showed these.
	leaf := testCertificatePEM(t, time.Date(2027, 3, 4, 5, 6, 7, 0, time.UTC))
	ca := testCertificatePEM(t, time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC))
	keyBlock := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1, 2, 3}}))

	t.Run("empty data is an empty bundle", func(t *testing.T) {
		bundle, ok := certificateBundle("  \n")
		assert.True(t, ok)
		assert.Empty(t, bundle)
	})

	t.Run("a chain keeps every certificate in order", func(t *testing.T) {
		bundle, ok := certificateBundle(leaf + ca)
		require.True(t, ok)
		assert.Equal(t, leaf+ca, bundle)
	})

	t.Run("a private key next to the certificate is dropped", func(t *testing.T) {
		bundle, ok := certificateBundle(keyBlock + leaf)
		require.True(t, ok)
		assert.Equal(t, leaf, bundle)
		assert.NotContains(t, bundle, "PRIVATE KEY")
	})

	t.Run("data without a certificate block is malformed", func(t *testing.T) {
		_, ok := certificateBundle("not a certificate")
		assert.False(t, ok)
		_, ok = certificateBundle(keyBlock)
		assert.False(t, ok)
	})

	t.Run("CRLF line endings still decode", func(t *testing.T) {
		bundle, ok := certificateBundle(strings.ReplaceAll(leaf, "\n", "\r\n"))
		require.True(t, ok)
		assert.Equal(t, leaf, bundle)
	})
}

func TestSshKeyArgs(t *testing.T) {
	// Synthetic: keys generated with ssh-keygen for this test.
	tests := []struct {
		name      string
		key       string
		algorithm string
		bits      int64
	}{
		{"ed25519", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMS1pPfsxC868Iin1459Bjjra189LZE1A+Q9Q1IUNJXR", "ssh-ed25519", 256},
		{"rsa 3072", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDV5DJFLgfbMlxdvEUZTtUIK2DuysijqigRffWnJ+g789Sk18UDpjrZs54vtYHu3/ONu55EUSeNwDYZ++MDkZRNNnAJCVqKlCDvcZiq4mXioZkeoncO1ni0KwGrYReyySE+oS1M82Gv+gC9rAfrPIrwexMw1xxcuZzKhUba3VMd3UGLTwcDze4Seu4U7UmX4ft/Fg1jZ08g1/qHHv7NCKTh28aAf68QSISZS9JOqnjqm6wiqr+S53VTPTFVe172PvtK/MEDP7O5FiTPm3lLb/T0mqUPVWT7vooi3CrR41KuXDB5GX7RO+ne/kyshzjdz9211Lw8Ok5zxHXnzaddAOzymEZhRSYh+DIAPAn1aDmW0MY9iqcoTIcYRUVWTh6IY6QMBw+NSIBlZY/FunoX5YKoPF5Ew/bk0jkKFsyi+vBsIGLBHd+Jz+/rOUL4QoOR2n468grSrdCkU+76WsFn+gcg8v8xgSF0IDx4SoFpGHNg4SX32E3dYFZA/QcyKvCZ0tE= user@host", "ssh-rsa", 3072},
		{"ecdsa p384", "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBDC6Q3qMHbiwnj9fY0KF3tnQDF//92wiKsWpT9YbLeJFYWU4gD5UPEdUlHzjSjQ84j4aBAQc+H2ec/mqHJZbyIYiBMpBxVVHWePjnn451q3BFQwq8L0YKTFAVu2chX6yIA==", "ecdsa-sha2-nistp384", 384},
		{"unparseable", "not a key", "", 0},
		{"empty", "", "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			algorithm, bits := sshKeyArgs(tt.key)
			assert.Equal(t, tt.algorithm, algorithm.Value)
			assert.Equal(t, tt.bits, bits.Value)
		})
	}
}

func TestSshKeyFingerprint(t *testing.T) {
	// Synthetic: the keys of TestSshKeyArgs. Expected values are what
	// ssh-keygen -lf printed for each key.
	tests := []struct {
		name        string
		key         string
		fingerprint any
	}{
		{"ed25519", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMS1pPfsxC868Iin1459Bjjra189LZE1A+Q9Q1IUNJXR", "SHA256:40t7+Jm9YaH6oozVWuD+uIVQt3IBb+mTdOtI7zFR3iQ"},
		{"rsa 3072", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDV5DJFLgfbMlxdvEUZTtUIK2DuysijqigRffWnJ+g789Sk18UDpjrZs54vtYHu3/ONu55EUSeNwDYZ++MDkZRNNnAJCVqKlCDvcZiq4mXioZkeoncO1ni0KwGrYReyySE+oS1M82Gv+gC9rAfrPIrwexMw1xxcuZzKhUba3VMd3UGLTwcDze4Seu4U7UmX4ft/Fg1jZ08g1/qHHv7NCKTh28aAf68QSISZS9JOqnjqm6wiqr+S53VTPTFVe172PvtK/MEDP7O5FiTPm3lLb/T0mqUPVWT7vooi3CrR41KuXDB5GX7RO+ne/kyshzjdz9211Lw8Ok5zxHXnzaddAOzymEZhRSYh+DIAPAn1aDmW0MY9iqcoTIcYRUVWTh6IY6QMBw+NSIBlZY/FunoX5YKoPF5Ew/bk0jkKFsyi+vBsIGLBHd+Jz+/rOUL4QoOR2n468grSrdCkU+76WsFn+gcg8v8xgSF0IDx4SoFpGHNg4SX32E3dYFZA/QcyKvCZ0tE= user@host", "SHA256:Qu8a0HJztUsvZ1O/fLkGrTGsuiVh9Wx1B3IcWmnkwYc"},
		{"ecdsa p384", "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBDC6Q3qMHbiwnj9fY0KF3tnQDF//92wiKsWpT9YbLeJFYWU4gD5UPEdUlHzjSjQ84j4aBAQc+H2ec/mqHJZbyIYiBMpBxVVHWePjnn451q3BFQwq8L0YKTFAVu2chX6yIA==", "SHA256:GtVd5hk7U+SDJH7Bnz0PXgwDLnNRy1llhDE6Wcm5SkY"},
		{"unparseable", "not a key", nil},
		{"empty", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.fingerprint, sshKeyFingerprint(tt.key).Value)
		})
	}
}

// gitlab.user.sshKey.lastUsedAt reads last_used_at. A key that has never been
// used carries last_used_at: null and must stay nil, not a zero time.
func TestDecodeUserSSHKeyLastUsedAt(t *testing.T) {
	// Measured: gitlab.com, 2026-12-09. GET /user/keys returned id, title,
	// created_at, expires_at, last_used_at, key and usage_type. The values
	// here are synthetic, and the never-used key is too.
	var keys []*gitlab.SSHKey
	require.NoError(t, json.Unmarshal([]byte(`[
		{"id": 1, "title": "laptop", "key": "ssh-ed25519 AAAA", "last_used_at": "2026-11-30T08:00:00.000Z", "usage_type": "auth"},
		{"id": 2, "title": "unused", "key": "ssh-ed25519 AAAA", "last_used_at": null}
	]`), &keys))
	require.Len(t, keys, 2)
	require.NotNil(t, keys[0].LastUsedAt)
	assert.True(t, time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC).Equal(*keys[0].LastUsedAt))
	assert.Nil(t, keys[1].LastUsedAt)
}

// The certificate accessors read the PEM from certificate (attestation signing
// certificates) and external_auth_client_cert (application settings).
func TestDecodeCertificatePEMFields(t *testing.T) {
	// Synthetic: records as GitLab documents them, with a generated certificate.
	certPEM := testCertificatePEM(t, time.Date(2027, 3, 4, 5, 6, 7, 0, time.UTC))
	quoted, err := json.Marshal(certPEM)
	require.NoError(t, err)

	var signing []*gitlab.SigningCertificate
	require.NoError(t, json.Unmarshal([]byte(`[{"id": 7, "active": true, "certificate": `+string(quoted)+`}]`), &signing))
	require.Len(t, signing, 1)
	assert.Equal(t, certPEM, signing[0].Certificate)

	var settings gitlab.Settings
	require.NoError(t, json.Unmarshal([]byte(`{"external_auth_client_cert": `+string(quoted)+`, "external_auth_client_key": "secret"}`), &settings))
	assert.Equal(t, certPEM, settings.ExternalAuthClientCert)
}
