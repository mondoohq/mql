// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package date

import (
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/local"
)

func TestDynamicTimeZoneInformationLayout(t *testing.T) {
	assert.Equal(t, uintptr(432), unsafe.Sizeof(dynamicTimeZoneInformation{}))
	assert.Equal(t, uintptr(172), unsafe.Offsetof(dynamicTimeZoneInformation{}.TimeZoneKeyName))
}

func TestNativeDateMatchesPowerShell(t *testing.T) {
	w := &Windows{conn: local.NewConnection(0, &inventory.Config{}, &inventory.Asset{})}

	start := time.Now()
	want, err := w.powershellGet()
	require.NoError(t, err)
	got, err := w.nativeGet()
	require.NoError(t, err)

	assert.Equal(t, want.Timezone, got.Timezone)
	assert.Equal(t, want.WindowsTimezone, got.WindowsTimezone)
	assert.Equal(t, want.UTCOffset, got.UTCOffset)
	assert.WithinDuration(t, *want.Time, *got.Time, time.Since(start)+time.Second)
}
