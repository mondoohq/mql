// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package keyring

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestDeleteRemovesTheSecret(t *testing.T) {
	ctx := context.Background()
	v := NewEncryptedFile(t.TempDir(), "test", "test-only")
	_, err := v.Set(ctx, &vault.Secret{Key: "token", Data: []byte("s3cret")})
	require.NoError(t, err)

	_, err = v.Delete(ctx, &vault.SecretID{Key: "token"})
	require.NoError(t, err)

	_, err = v.Get(ctx, &vault.SecretID{Key: "token"})
	assert.Error(t, err)

	_, err = v.Delete(ctx, &vault.SecretID{Key: "token"})
	assert.ErrorIs(t, err, vault.NotFoundError, "deleting a missing secret says so")
}
