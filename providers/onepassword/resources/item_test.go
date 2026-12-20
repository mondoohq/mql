// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers/onepassword/connection"
)

// Synthetic: the item states of the Connect API schema.
func TestItemState(t *testing.T) {
	// Synthetic: https://i.1password.com/media/1password-connect/1password-connect-api_1.8.1.yaml
	// documents state as ARCHIVED or DELETED and absent for active items.
	assert.Equal(t, "ACTIVE", ItemState(""))
	assert.Equal(t, "ARCHIVED", ItemState("ARCHIVED"))
	assert.Equal(t, "DELETED", ItemState("DELETED"))
}

// Synthetic: URL objects of the Connect API reference, plus one without an href.
func TestItemURLs(t *testing.T) {
	// Synthetic: URL objects from https://www.1password.dev/connect/api-reference,
	// plus one without an href.
	urls := []connection.ItemURL{
		{Label: "website", Primary: true, Href: "https://example.com"},
		{Label: "empty"},
		{Href: "https://login.example.com"},
	}
	assert.Equal(t, []any{"https://example.com", "https://login.example.com"}, itemURLs(urls))
	assert.Equal(t, []any{}, itemURLs(nil))
}
