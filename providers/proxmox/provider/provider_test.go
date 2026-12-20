// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: a host URL as passed to --host; no target is needed.
func TestPlatformIDs(t *testing.T) {
	assert.Equal(t, []string{
		"//platformid.api.mondoo.app/runtime/proxmox/host/https://192.168.1.10:8006",
		"//platformid.api.mondoo.com/runtime/proxmox/host/https://192.168.1.10:8006",
	}, platformIDs("https://192.168.1.10:8006"))
}
