// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cmd

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecretValue(t *testing.T) {
	v, err := secretValue([]string{"id", "inline"}, strings.NewReader("ignored"))
	require.NoError(t, err)
	assert.Equal(t, "inline", string(v))

	v, err = secretValue([]string{"id", "-"}, strings.NewReader("from-stdin\n"))
	require.NoError(t, err)
	assert.Equal(t, "from-stdin", string(v))

	v, err = secretValue([]string{"id"}, strings.NewReader("multi\nline\r\n"))
	require.NoError(t, err)
	assert.Equal(t, "multi\nline", string(v), "only the final newline is dropped")

	_, err = secretValue([]string{"id"}, strings.NewReader(""))
	assert.Error(t, err)
}
