// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: the ssh-*.json answers in testdata, from Vault 2.2.2 in dev mode
// on 2026-12-10 (testdata/README.md). Each expected value is what that server
// was configured with.

func TestSSHCAPublicKey(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	key, ok, err := client.SSHCAPublicKey(ctx, "ssh-ed/")
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFEqFze4EAeH6ka2x76OQc484VYXKObsps9pf9g+RDV9", key, "the trailing newline is trimmed")

	key, ok, err = client.SSHCAPublicKey(ctx, "ssh-rsa")
	require.NoError(t, err)
	assert.True(t, ok)
	assert.True(t, strings.HasPrefix(key, "ssh-rsa AAAAB3NzaC1yc2E"))

	key, ok, err = client.SSHCAPublicKey(ctx, "ssh-noca/")
	require.NoError(t, err, "a mount without a CA key is not an error")
	assert.False(t, ok)
	assert.Empty(t, key)
}

// Synthetic: a 400 for another reason and a 404 stay errors.
func TestCANotConfigured(t *testing.T) {
	assert.True(t, caNotConfigured(&APIError{StatusCode: 400, Messages: []string{"keys haven't been configured yet"}}))
	assert.False(t, caNotConfigured(&APIError{StatusCode: 400, Messages: []string{"unsupported path"}}))
	assert.False(t, caNotConfigured(&APIError{StatusCode: 404, Messages: []string{"keys haven't been configured yet"}}))
	assert.False(t, caNotConfigured(assert.AnError))
}

func TestSSHRoles(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	names, err := client.SSHRoleNames(ctx, "ssh-rsa/")
	require.NoError(t, err)
	assert.Equal(t, []string{"hosts", "otp", "usha1"}, names)

	names, err = client.SSHRoleNames(ctx, "ssh-noca/")
	require.NoError(t, err, "a mount without roles answers 404")
	assert.Empty(t, names)

	users, err := client.SSHRole(ctx, "ssh-ed/", "users")
	require.NoError(t, err)
	assert.Equal(t, "users", users.Name)
	assert.Equal(t, "ca", users.KeyType)
	assert.Equal(t, "default", users.AlgorithmSigner)
	assert.Equal(t, SSHKeyLengths{"ed25519": {0}, "rsa": {3072, 4096}}, users.AllowedUserKeyLengths)
	assert.True(t, users.AllowUserCertificates)
	assert.False(t, users.AllowHostCertificates)
	assert.Equal(t, CommaList{"*"}, users.AllowedUsers)
	assert.Equal(t, CommaList{"permit-pty", "permit-port-forwarding"}, users.AllowedExtensions)
	assert.Equal(t, StringValueMap{"permit-pty": ""}, users.DefaultExtensions)
	assert.Equal(t, Seconds(1800), users.TTL)
	assert.Equal(t, Seconds(3600), users.MaxTTL)
	assert.Equal(t, Seconds(30), users.NotBeforeDuration)

	hosts, err := client.SSHRole(ctx, "ssh-rsa/", "hosts")
	require.NoError(t, err)
	assert.Equal(t, "rsa-sha2-512", hosts.AlgorithmSigner)
	assert.True(t, hosts.AllowHostCertificates)
	assert.True(t, hosts.AllowSubdomains)
	assert.Equal(t, CommaList{"example.com"}, hosts.AllowedDomains)
	assert.Empty(t, hosts.AllowedUserKeyLengths)
	assert.Equal(t, CommaList{}, hosts.AllowedExtensions)
	assert.Equal(t, Seconds(720*3600), hosts.TTL)

	usha1, err := client.SSHRole(ctx, "ssh-rsa/", "usha1")
	require.NoError(t, err)
	assert.Equal(t, "ssh-rsa", usha1.AlgorithmSigner)

	otp, err := client.SSHRole(ctx, "ssh-rsa/", "otp")
	require.NoError(t, err)
	assert.Equal(t, "otp", otp.KeyType)
	assert.Equal(t, "ubuntu", otp.DefaultUser)
	assert.Equal(t, CommaList{"10.0.0.0/8"}, otp.CIDRList)
	assert.Equal(t, CommaList{}, otp.ExcludeCIDRList)
	assert.Equal(t, int64(22), otp.Port)
	assert.Empty(t, otp.AlgorithmSigner, "an otp role has no signer")
}

// Synthetic: the single-number form of older servers, and values that are
// neither a number nor a list.
func TestSSHKeyLengthsUnmarshal(t *testing.T) {
	var l SSHKeyLengths
	require.NoError(t, json.Unmarshal([]byte(`{"rsa":2048,"ecdsa":[256, 384]}`), &l))
	assert.Equal(t, SSHKeyLengths{"rsa": {2048}, "ecdsa": {256, 384}}, l)

	l = nil
	require.NoError(t, json.Unmarshal([]byte(`null`), &l))
	assert.Nil(t, l)

	assert.Error(t, json.Unmarshal([]byte(`{"rsa":"big"}`), &l))
	assert.Error(t, json.Unmarshal([]byte(`{"rsa":["big"]}`), &l))
}

// Synthetic: spaces around entries and empty entries.
func TestCommaListUnmarshal(t *testing.T) {
	var l CommaList
	require.NoError(t, json.Unmarshal([]byte(`" alice, bob ,,"`), &l))
	assert.Equal(t, CommaList{"alice", "bob"}, l)
	require.NoError(t, json.Unmarshal([]byte(`""`), &l))
	assert.Equal(t, CommaList{}, l)
}

// Synthetic: a value that is not a string is kept as its JSON text.
func TestStringValueMapUnmarshal(t *testing.T) {
	var m StringValueMap
	require.NoError(t, json.Unmarshal([]byte(`{"force-command":"/bin/true","n":5}`), &m))
	assert.Equal(t, StringValueMap{"force-command": "/bin/true", "n": "5"}, m)
}
