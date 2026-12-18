// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package uptime

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/local"
)

func TestNativeUptimeMatchesPowerShell(t *testing.T) {
	w := &Windows{conn: local.NewConnection(0, &inventory.Config{}, &inventory.Asset{})}

	start := time.Now()
	want, err := w.powershellDuration()
	require.NoError(t, err)
	got, err := nativeWindowsUptime()
	require.NoError(t, err)

	// The native read comes second, so it is ahead by at most the time both took.
	assert.InDelta(t, want.Seconds(), got.Seconds(), time.Since(start).Seconds()+1)
}
