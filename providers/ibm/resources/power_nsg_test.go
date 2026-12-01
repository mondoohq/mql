// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCidrsOpenToInternet(t *testing.T) {
	// Synthetic: each case covers a spelling of a rule's remote CIDR list,
	// not a value read from a workspace.
	assert.True(t, cidrsOpenToInternet([]any{"0.0.0.0/0"}))
	assert.True(t, cidrsOpenToInternet([]any{" ::/0"}))
	assert.True(t, cidrsOpenToInternet([]any{defaultAddressGroupCidr}), "the default network address group")
	assert.True(t, cidrsOpenToInternet([]any{"0.0.0.0/1", "128.0.0.0/1"}), "halves in one address group")
	assert.True(t, cidrsOpenToInternet([]any{"10.0.0.0/8", "0.0.0.0/1"}))
	assert.False(t, cidrsOpenToInternet([]any{"10.0.0.0/8"}))
	assert.False(t, cidrsOpenToInternet([]any{"10.0.0.0/8", "192.168.0.0/16"}))
	assert.False(t, cidrsOpenToInternet([]any{}), "a group or interface remote has no CIDR blocks")
	assert.False(t, cidrsOpenToInternet([]any{1, nil}), "non-string entries are ignored")
}
