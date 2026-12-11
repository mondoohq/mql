// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"

	"github.com/openai/openai-go/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: invite shapes from the Admin API reference; no live organization
// was checked.
func TestInviteProjectGrants(t *testing.T) {
	inv := decodeJSON[openai.Invite](t, `{
		"id": "invite-abc", "email": "new@example.com", "role": "reader",
		"status": "pending",
		"projects": [
			{"id": "proj_b", "role": "owner"},
			{"id": "proj_a", "role": "member"}
		]
	}`)
	g := inviteProjectGrants(inv.Projects)
	assert.Equal(t, []string{"proj_b", "proj_a"}, g.ids)
	assert.Equal(t, map[string]any{"proj_b": "owner", "proj_a": "member"}, g.roles)

	// an invite to the organization only grants no project and reads as an
	// empty set, not a null one
	none := inviteProjectGrants(decodeJSON[openai.Invite](t, `{"id": "invite-def", "projects": []}`).Projects)
	assert.Empty(t, none.ids)
	assert.Equal(t, map[string]any{}, none.roles)

	// an entry without a project id names nothing to resolve
	blank := inviteProjectGrants([]openai.InviteProject{{ID: "", Role: "member"}, {ID: "proj_c", Role: "member"}})
	assert.Equal(t, []string{"proj_c"}, blank.ids)
	assert.Equal(t, map[string]any{"proj_c": "member"}, blank.roles)
}

// Synthetic: a server that refuses every request; no live organization was
// checked.
func TestUsersRefusal(t *testing.T) {
	t.Run("without structured errors a 403 reads as an empty list", func(t *testing.T) {
		setStructuredErrors(t, false)
		r := &mqlOpenai{MqlRuntime: newRefusingRuntime(t, http.StatusForbidden)}
		res, err := r.users()
		require.NoError(t, err)
		assert.Equal(t, []any{}, res)
	})

	t.Run("with structured errors a 403 is Forbidden", func(t *testing.T) {
		setStructuredErrors(t, true)
		r := &mqlOpenai{MqlRuntime: newRefusingRuntime(t, http.StatusForbidden)}
		res, err := r.users()
		require.Error(t, err)
		assert.Nil(t, res)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})

	t.Run("with structured errors a 401 is Unauthenticated", func(t *testing.T) {
		setStructuredErrors(t, true)
		r := &mqlOpenai{MqlRuntime: newRefusingRuntime(t, http.StatusUnauthorized)}
		_, err := r.users()
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrUnauthenticated))
	})
}
