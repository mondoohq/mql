// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build darwin

package resources

import (
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The test process reads its own environment through kern.procargs2, which
// macOS allows for the caller's own processes without root. The kernel
// reports the environment the process started with, which is what os.Environ
// holds as long as nothing has changed it.
func TestDarwinProcessEnvironOwnProcess(t *testing.T) {
	start := os.Environ()
	require.NotEmpty(t, start)
	raw := darwinProcessEnviron(int64(os.Getpid()))
	require.NotEmpty(t, raw)

	got := map[string]bool{}
	for _, entry := range bytes.Split(raw, []byte{0}) {
		got[string(entry)] = true
	}
	for _, kv := range start {
		assert.True(t, got[kv], "missing %q", kv)
	}

	// parseEnviron keeps HOME, which the owner check relies on.
	env := parseEnviron(raw)
	assert.Equal(t, os.Getenv("HOME"), env["HOME"])
}
