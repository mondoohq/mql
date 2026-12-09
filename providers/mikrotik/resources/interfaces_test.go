// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBridgeArgsAutoMtu(t *testing.T) {
	// Measured: RouterOS 7.23.2 CHR bridge br-lab, which reports mtu=auto and
	// actual-mtu=1500 (testdata/live/interface-bridge.json)
	args := bridgeArgs(liveRows(t, "interface-bridge.json")[0])

	assert.Nil(t, args["mtu"].Value)
	assert.Equal(t, int64(1500), args["actualMtu"].Value)
}
