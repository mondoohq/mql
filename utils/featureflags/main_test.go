// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMaxIdx(t *testing.T) {
	assert.Equal(t, 0, maxIdx(features{}))
	// The indexes have a gap and are not in order.
	assert.Equal(t, 5, maxIdx(features{Features: []*feature{{Idx: 1}, {Idx: 5}, {Idx: 2}}}))
}
