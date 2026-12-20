// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCosTokenProvider(t *testing.T) {
	// Synthetic: the COS signer needs an oauth provider type and a Bearer token type.
	v, err := cosTokenProvider{token: func() (string, error) { return "tok", nil }}.Retrieve()
	require.NoError(t, err)
	assert.Equal(t, "oauth", v.ProviderType)
	assert.Equal(t, "Bearer", v.TokenType)
	assert.Equal(t, "tok", v.AccessToken)

	// Synthetic: an empty token or a failing token source is an error.
	_, err = cosTokenProvider{token: func() (string, error) { return "", nil }}.Retrieve()
	assert.Error(t, err)
	_, err = cosTokenProvider{token: func() (string, error) { return "", errors.New("boom") }}.Retrieve()
	assert.ErrorContains(t, err, "boom")
}
