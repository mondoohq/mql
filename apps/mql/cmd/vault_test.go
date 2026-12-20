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

	// One line ending is dropped, whichever kind it is, and no more than
	// one: a value may itself end in a newline.
	for in, want := range map[string]string{
		"value\n":     "value",
		"value\r\n":   "value",
		"value\r":     "value",
		"value\n\n":   "value\n",
		"value\r\n\n": "value\r\n",
		"value":       "value",
	} {
		v, err = secretValue([]string{"id"}, strings.NewReader(in))
		require.NoError(t, err)
		assert.Equal(t, want, string(v), "stdin %q", in)
	}

	_, err = secretValue([]string{"id"}, strings.NewReader(""))
	assert.Error(t, err)
	_, err = secretValue([]string{"id"}, strings.NewReader("\n"))
	assert.Error(t, err, "a line ending alone is no value")
}
