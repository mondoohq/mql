// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"golang.org/x/crypto/ssh"
)

// Measured: OpenSSH 9.6p1 (Ubuntu 24.04.5), 2026-12-08. testdata/sshkeys/
// authorized_keys was assembled from the .pub files beside it: id_ed25519.pub
// behind from= and no-port-forwarding, ca.pub behind cert-authority and
// principals=, id_ed25519-cert.pub (`ssh-keygen -s ca -I test-only-id -n alice
// id_ed25519.pub`), rsa_3072.pub (ssh-keygen wrote it as id_rsa.pub) and
// id_ecdsa.pub. The expected values are the second token of each line
// `ssh-keygen -lf authorized_keys` printed, which for the certificate is the
// certified key's fingerprint (ED25519-CERT).
func TestAuthorizedkeysEntryFingerprint_Measured(t *testing.T) {
	const path = "/home/alice/.ssh/authorized_keys"
	content, err := os.ReadFile(filepath.Join("testdata", "sshkeys", "authorized_keys"))
	require.NoError(t, err)
	runtime := newDeniedDirRuntime(t, &mock.TomlData{Files: map[string]*mock.MockFileData{
		path: fileEntry(path, string(content)),
	}})
	raw, err := NewResource(runtime, "authorizedkeys", map[string]*llx.RawData{"path": llx.StringData(path)})
	require.NoError(t, err)
	list := raw.(*mqlAuthorizedkeys).GetList()
	require.NoError(t, list.Error)

	want := []struct {
		line        int64
		fingerprint string
	}{
		{1, "SHA256://RiMDGqziRYy++X0AVzmFhVLty2QxwIJiJpKcpGxaA"}, // options and comment are not part of it
		{2, "SHA256:g3imQInFmNu/iVj2F6vSTwgZgRctIYer2D0KfhgWsz4"}, // cert-authority: the CA key
		{3, "SHA256://RiMDGqziRYy++X0AVzmFhVLty2QxwIJiJpKcpGxaA"}, // certificate: the certified key
		{4, "SHA256:IdtODhDSwljNxinsQ0ttzCYvS8YXeqKYBCblDzOwPmo"},
		{5, "SHA256:hipWP1yYCMBAkoHmPnjbu7HwRHRVnR1cQgnI87c4n8A"},
	}
	require.Len(t, list.Data, len(want))
	for i, w := range want {
		entry := list.Data[i].(*mqlAuthorizedkeysEntry)
		assert.Equal(t, w.line, entry.Line.Data)
		fp := entry.GetFingerprint()
		require.NoError(t, fp.Error, "line %d", w.line)
		assert.Equal(t, w.fingerprint, fp.Data, "line %d", w.line)
	}
	// The same key in a .pub and in authorized_keys has one fingerprint.
	assert.Equal(t, measuredSSHFingerprints["id_ed25519.pub"], want[0].fingerprint)
	assert.Equal(t, measuredSSHFingerprints["ca.pub"], want[1].fingerprint)
}

func newAuthorizedkeysEntry(keyType, key string) *mqlAuthorizedkeysEntry {
	return &mqlAuthorizedkeysEntry{
		Line: plugin.TValue[int64]{Data: 7, State: plugin.StateIsSet},
		Type: plugin.TValue[string]{Data: keyType, State: plugin.StateIsSet},
		Key:  plugin.TValue[string]{Data: key, State: plugin.StateIsSet},
	}
}

// Synthetic: a key that does not decode is malformed data naming the line,
// never an empty fingerprint.
func TestAuthorizedkeysEntryFingerprint_Malformed(t *testing.T) {
	tests := map[string]struct{ keyType, key string }{
		"not base64":                 {"ssh-ed25519", "%%%"},
		"empty":                      {"ssh-ed25519", ""},
		"truncated key":              {"ssh-ed25519", base64.StdEncoding.EncodeToString(ssh.Marshal(struct{ T string }{"ssh-ed25519"}))},
		"type differs from the blob": {"ssh-foo", base64.StdEncoding.EncodeToString(ssh.Marshal(struct{ T, K string }{"ssh-bar", "k"}))},
		"known type, undecodable":    {"ssh-rsa", base64.StdEncoding.EncodeToString(ssh.Marshal(struct{ T, K string }{"ssh-rsa", "junk"}))},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			fp, err := newAuthorizedkeysEntry(tc.keyType, tc.key).fingerprint()
			require.Error(t, err)
			assert.True(t, errors.Is(err, llx.ErrMalformedData), "%v", err)
			assert.Contains(t, err.Error(), "line 7")
			assert.Empty(t, fp)
		})
	}
}

// Synthetic: a key type golang.org/x/crypto/ssh does not know is hashed as
// ssh-keygen hashes every key, over its blob; no target showed such a key.
func TestAuthorizedkeysEntryFingerprint_UnknownType(t *testing.T) {
	const keyType = "ssh-mldsa44-ed25519@openssh.com"
	blob := ssh.Marshal(struct{ T, K string }{keyType, "public-part"})
	got, err := newAuthorizedkeysEntry(keyType, base64.StdEncoding.EncodeToString(blob)).fingerprint()
	require.NoError(t, err)
	sum := sha256.Sum256(blob)
	assert.Equal(t, "SHA256:"+base64.RawStdEncoding.EncodeToString(sum[:]), got)
}

// Synthetic: the fingerprint of a certificate is that of the key inside it,
// which cannot be read from a certificate of an unknown type. Hashing the
// certificate would give a value that joins nothing.
func TestAuthorizedkeysEntryFingerprint_UnknownCertificateType(t *testing.T) {
	const keyType = "ssh-mldsa44-ed25519-cert-v01@openssh.com"
	blob := ssh.Marshal(struct{ T, K string }{keyType, "certificate-body"})
	got, err := newAuthorizedkeysEntry(keyType, base64.StdEncoding.EncodeToString(blob)).fingerprint()
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrNotApplicable), "%v", err)
	assert.Empty(t, got)
}
