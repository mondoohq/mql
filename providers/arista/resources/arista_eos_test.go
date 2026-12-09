// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
)

// TestInitAristaEosNtpKeepsGivenStatus covers the path the root ntp field
// takes: it has already read the status and passes it in, so init must not
// fetch it a second time or replace it. A nil runtime proves no device call is
// made, since one would dereference it.
func TestInitAristaEosNtpKeepsGivenStatus(t *testing.T) {
	args := map[string]*llx.RawData{"status": llx.StringData("synchronised")}
	got, res, err := initAristaEosNtp(nil, args)
	if err != nil {
		t.Fatalf("init returned an error: %v", err)
	}
	if res != nil {
		t.Fatalf("init returned a resource, want args only")
	}
	if v, _ := got["status"].Value.(string); v != "synchronised" {
		t.Fatalf("status = %q, want %q", v, "synchronised")
	}
}

// Synthetic: keys generated with `ssh-keygen -t ed25519` and
// `ssh-keygen -t rsa -b 2048` for this test; no device showed them.
const (
	testEd25519Key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILZPnNjPp1+iJirwYK6PV+TZ37BBrOt1vEPXoGsmiYou ops@jump"
	testRSAKey     = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDCQBxRYSlIeAKBhPn6wPujxU4AGbk8SNpQoq9BCUaeFs6HQmD1Lbo+3M8zZdWnE22k/Ww6fyJa3dZaFn05P2BvV4zGkrYLOq7/pyX9dvlVMtRhKgIAHaqbET7YMUO958tzY6iFEc0vyXxvPaekC5dKyDz8mFzXIdXBT6tzpwobcqV2o9U7a/EFEbwfemzxjRTCNXgs7eyjjE6BuMwWWcUsfU5jq7UFFRGnNp3nMiOC2qyAB/vO+bXkNeZ9rZxRlZP8uHNUv8faqavMvF4Th2YiWmktpM7pryfBiqJWAW5b5hAhgJC3IPvzmqtVwZ14OxCvqiVb3RcEG3dTRg+V4cyT legacy@host"
)

func testUser(name, primary string, secondary ...string) *mqlAristaEosUser {
	u := &mqlAristaEosUser{
		MqlRuntime: &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}},
		Name:       plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
		Sshkey:     plugin.TValue[string]{Data: primary, State: plugin.StateIsSet},
	}
	u.cacheSecondarySSHKeys = secondary
	return u
}

func TestUserSSHKeys_PrimaryAndSecondary(t *testing.T) {
	// Synthetic: a primary ed25519 key and a secondary 2048-bit RSA key.
	keys, err := testUser("admin", testEd25519Key, testRSAKey).sshKeys()
	require.NoError(t, err)
	require.Len(t, keys, 2)

	primary := keys[0].(*mqlAristaEosUserAuthorizedKey)
	assert.Equal(t, "ssh-ed25519", primary.Algorithm.Data)
	assert.Equal(t, int64(256), primary.Bits.Data)
	assert.Equal(t, "ops@jump", primary.Comment.Data)
	assert.Equal(t, testEd25519Key, primary.PublicKey.Data)
	assert.False(t, primary.Secondary.Data)

	secondary := keys[1].(*mqlAristaEosUserAuthorizedKey)
	assert.Equal(t, "ssh-rsa", secondary.Algorithm.Data)
	assert.Equal(t, int64(2048), secondary.Bits.Data)
	assert.Equal(t, "legacy@host", secondary.Comment.Data)
	assert.True(t, secondary.Secondary.Data)
}

func TestUserSSHKeys_NoKeyIsEmpty(t *testing.T) {
	// Synthetic: an account with a password and no SSH key.
	keys, err := testUser("ops", "").sshKeys()
	require.NoError(t, err)
	assert.Empty(t, keys)
}

func TestUserSSHKeys_SecondaryOnly(t *testing.T) {
	// Synthetic: only a secondary key is configured; it must still be listed.
	keys, err := testUser("ops", "", testRSAKey).sshKeys()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.True(t, keys[0].(*mqlAristaEosUserAuthorizedKey).Secondary.Data)
}

func TestUserSSHKeys_UnparseableKeyStaysVisible(t *testing.T) {
	// Synthetic: a truncated key the parser rejects keeps its text with an
	// empty algorithm and 0 bits instead of being dropped.
	keys, err := testUser("admin", "ssh-rsa AAAAB3Nza admin@host").sshKeys()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	k := keys[0].(*mqlAristaEosUserAuthorizedKey)
	assert.Equal(t, "ssh-rsa AAAAB3Nza admin@host", k.PublicKey.Data)
	assert.Empty(t, k.Algorithm.Data)
	assert.Equal(t, int64(0), k.Bits.Data)
}

// The same key on two accounts, or as primary and secondary of one, is two
// records and must not share a cache key.
func TestAuthorizedKeyIDsAreDistinct(t *testing.T) {
	a := authorizedKeyArgs("alice", testRSAKey, false)["__id"].Value
	b := authorizedKeyArgs("bob", testRSAKey, false)["__id"].Value
	c := authorizedKeyArgs("alice", testRSAKey, true)["__id"].Value
	assert.NotEqual(t, a, b)
	assert.NotEqual(t, a, c)
}
