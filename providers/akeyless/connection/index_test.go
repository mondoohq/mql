// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPathKey(t *testing.T) {
	// Synthetic: references name objects with or without the leading slash.
	assert.Equal(t, PathKey("/a/b"), PathKey("a/b"))
	assert.NotEqual(t, PathKey("/a/b"), PathKey("/a/c"))
	assert.Equal(t, "", PathKey("/"))
}

func TestIndexFirstListedWinsAndListsOnce(t *testing.T) {
	// Synthetic: two elements share a key, one has no key.
	calls := 0
	list := func() ([]Target, error) {
		calls++
		return []Target{{Name: "/t/a", Type: "first"}, {Name: "t/a", Type: "second"}, {Name: "", Type: "blank"}}, nil
	}
	keys := func(t *Target) []string { return []string{PathKey(t.Name)} }
	var x index[Target]
	m, err := x.get(list, keys)
	require.NoError(t, err)
	assert.Equal(t, "first", m["t/a"].Type)
	assert.NotContains(t, m, "", "an empty key is never indexed")
	_, err = x.get(list, keys)
	require.NoError(t, err)
	assert.Equal(t, 1, calls)
}

func TestIndexRetriesAfterListError(t *testing.T) {
	// Synthetic: a failed list call is an error on the lookup, never an
	// empty index, and the next lookup asks the list again.
	var x index[Role]
	boom := errors.New("refused")
	keys := func(r *Role) []string { return []string{r.Name} }
	_, err := x.get(func() ([]Role, error) { return nil, boom }, keys)
	assert.ErrorIs(t, err, boom)
	m, err := x.get(func() ([]Role, error) { return []Role{{Name: "r"}}, nil }, keys)
	require.NoError(t, err)
	assert.Contains(t, m, "r")
}

// seeded returns a connection whose list caches already hold the given
// lists, so the lookups run without an API.
func seeded(targets []Target, items []Item, gateways []Gateway) *AkeylessConnection {
	c := &AkeylessConnection{}
	c.targets.set(targets)
	c.items.set(items)
	c.gateways.set(gateways)
	return c
}

func TestTargetByName(t *testing.T) {
	// Synthetic: lookup by path, with or without the leading slash.
	c := seeded([]Target{{Name: "/t/a"}, {Name: "/t/b"}}, nil, nil)
	ctx := context.Background()
	got, err := c.TargetByName(ctx, "t/b")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "/t/b", got.Name)
	got, err = c.TargetByName(ctx, "/t/c")
	require.NoError(t, err)
	assert.Nil(t, got)
	got, err = c.TargetByName(ctx, "")
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestItemByRef(t *testing.T) {
	one, two, missing := int64(1), int64(2), int64(9)
	c := seeded(nil, []Item{{ID: &one, Name: "/k1"}, {ID: &two, Name: "/k2"}}, nil)
	ctx := context.Background()
	// Synthetic: an ID wins over the name, and an unknown ID finds nothing
	// even when the name would match.
	got, err := c.ItemByRef(ctx, &two, "")
	require.NoError(t, err)
	assert.Equal(t, "/k2", got.Name)
	got, err = c.ItemByRef(ctx, &missing, "/k1")
	require.NoError(t, err)
	assert.Nil(t, got)
	got, err = c.ItemByRef(ctx, nil, "k1")
	require.NoError(t, err)
	assert.Equal(t, "/k1", got.Name)
	got, err = c.ItemByRef(ctx, nil, "/nope")
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestGatewayByID(t *testing.T) {
	// Synthetic: a gateway without an ID is never found by ID.
	seven := int64(7)
	c := seeded(nil, nil, []Gateway{{ClusterName: "no-id"}, {ID: &seven, ClusterName: "gw"}})
	got, err := c.GatewayByID(context.Background(), 7)
	require.NoError(t, err)
	assert.Equal(t, "gw", got.ClusterName)
	got, err = c.GatewayByID(context.Background(), 0)
	require.NoError(t, err)
	assert.Nil(t, got)
}
