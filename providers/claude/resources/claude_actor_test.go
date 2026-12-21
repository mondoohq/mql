// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestResolveActor(t *testing.T) {
	type target struct{ id string }
	const null = plugin.StateIsNull | plugin.StateIsSet
	found := func(id string) (*target, bool, error) { return &target{id: id}, true, nil }
	mustNotRun := func(string) (*target, bool, error) {
		return nil, false, errors.New("the list must not be read")
	}

	// Synthetic: an id of the wanted kind resolves and leaves the field alone.
	field := plugin.TValue[*target]{}
	got, err := resolveActor("user_01", userActorPrefix, &field, found)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "user_01", got.id)
	assert.Zero(t, field.State)

	// Synthetic: an actor of another kind, and an absent one, read null without
	// reading the list, which the credential may not be allowed to do.
	for _, id := range []string{"svac_01", "apikey_01", ""} {
		field = plugin.TValue[*target]{}
		got, err = resolveActor(id, userActorPrefix, &field, mustNotRun)
		require.NoError(t, err, id)
		assert.Nil(t, got, id)
		assert.Equal(t, null, field.State, id)
	}

	// Synthetic: a member who has left is no longer listed.
	field = plugin.TValue[*target]{}
	got, err = resolveActor("user_02", userActorPrefix, &field, func(string) (*target, bool, error) { return nil, false, nil })
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.Equal(t, null, field.State)

	// Synthetic: a refused list is an error, not a missing actor.
	field = plugin.TValue[*target]{}
	_, err = resolveActor("user_01", userActorPrefix, &field, mustNotRun)
	require.Error(t, err)
	assert.Zero(t, field.State)
}
