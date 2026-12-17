// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build darwin

package resources

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The test process reads its own environment through kern.procargs2, which
// macOS allows for the caller's own processes without root.
func TestDarwinProcessEnvironOwnProcess(t *testing.T) {
	home := os.Getenv("HOME")
	if home == "" {
		t.Skip("HOME is not set in the test environment")
	}
	env := parseEnviron(darwinProcessEnviron(int64(os.Getpid())))
	assert.Equal(t, home, env["HOME"])
}
