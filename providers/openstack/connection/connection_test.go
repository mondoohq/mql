// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/tokens"
	"github.com/stretchr/testify/assert"
)

func TestAuthenticatedUserID(t *testing.T) {
	// Synthetic: a Keystone v3 token body trimmed to the fields read here.
	withUser := tokens.CreateResult{}
	withUser.Body = map[string]any{"token": map[string]any{
		"user": map[string]any{"id": "u-123", "name": "admin", "domain": map[string]any{"id": "default"}},
	}}
	assert.Equal(t, "u-123", authenticatedUserID(withUser))

	// Synthetic: a token body that names no user.
	noUser := tokens.CreateResult{}
	noUser.Body = map[string]any{"token": map[string]any{}}
	assert.Empty(t, authenticatedUserID(noUser))

	// No auth result at all.
	assert.Empty(t, authenticatedUserID(nil))
}
