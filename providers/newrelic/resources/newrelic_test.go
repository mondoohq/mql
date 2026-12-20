// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

type lookupItem struct{ id, name string }

// Synthetic: an in-memory list exercising every branch of the lookup; no live
// account showed this.
func TestInitFromCache(t *testing.T) {
	items := []lookupItem{{"1", "alpha"}, {"2", "beta"}, {"3", "beta"}}
	built := 0
	lookup := func(args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
		return initFromCache(nil, args, "newrelic.thing", []string{"id", "name"},
			func(*plugin.Runtime) ([]lookupItem, error) { return items, nil },
			func(i lookupItem, key string) string {
				if key == "name" {
					return i.name
				}
				return i.id
			},
			func(i lookupItem) (plugin.Resource, error) {
				built++
				return &mqlNewrelicRole{Id: plugin.TValue[string]{Data: i.id}}, nil
			})
	}

	t.Run("selects by id", func(t *testing.T) {
		_, res, err := lookup(map[string]*llx.RawData{"id": llx.StringData("2")})
		require.NoError(t, err)
		assert.Equal(t, "2", res.(*mqlNewrelicRole).Id.Data)
	})

	t.Run("every argument must match", func(t *testing.T) {
		_, res, err := lookup(map[string]*llx.RawData{"id": llx.StringData("3"), "name": llx.StringData("beta")})
		require.NoError(t, err)
		assert.Equal(t, "3", res.(*mqlNewrelicRole).Id.Data)

		_, res, err = lookup(map[string]*llx.RawData{"id": llx.StringData("1"), "name": llx.StringData("beta")})
		require.Error(t, err)
		assert.Nil(t, res)
	})

	t.Run("no match is not found", func(t *testing.T) {
		_, res, err := lookup(map[string]*llx.RawData{"id": llx.StringData("9")})
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Contains(t, err.Error(), `newrelic.thing with id "9" not found`)
	})

	t.Run("two matches are ambiguous, not the first one", func(t *testing.T) {
		_, res, err := lookup(map[string]*llx.RawData{"name": llx.StringData("beta")})
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Contains(t, err.Error(), "more than one")
	})

	t.Run("no selection argument", func(t *testing.T) {
		_, res, err := lookup(map[string]*llx.RawData{})
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Contains(t, err.Error(), "needs id or name")
	})

	t.Run("a non-string argument is refused", func(t *testing.T) {
		_, _, err := lookup(map[string]*llx.RawData{"id": llx.IntData(2)})
		require.Error(t, err)
	})

	t.Run("complete args take the fast path", func(t *testing.T) {
		before := built
		args := map[string]*llx.RawData{"__id": llx.StringData("x"), "id": llx.StringData("9"), "name": llx.StringData("z")}
		got, res, err := lookup(args)
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.Equal(t, args, got)
		assert.Equal(t, before, built)
	})

	t.Run("a failed list is returned", func(t *testing.T) {
		sentinel := errors.New("list failed")
		_, _, err := initFromCache(nil, map[string]*llx.RawData{"id": llx.StringData("1")}, "newrelic.thing", []string{"id"},
			func(*plugin.Runtime) ([]lookupItem, error) { return nil, sentinel },
			func(i lookupItem, _ string) string { return i.id },
			func(lookupItem) (plugin.Resource, error) { return nil, nil })
		assert.ErrorIs(t, err, sentinel)
	})
}

// Synthetic: organization payload shape from the organization query; no live
// account showed this.
func TestInitNewrelicOrganization(t *testing.T) {
	runtime := newRoutedRuntime(t, 1234567, map[string]string{
		"organization { id name }": `{"data":{"actor":{"organization":{"id":"org-1","name":"Example Org"}}}}`,
	})

	_, res, err := initNewrelicOrganization(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "Example Org", res.(*mqlNewrelicOrganization).Name.Data)

	_, res, err = initNewrelicOrganization(runtime, map[string]*llx.RawData{"id": llx.StringData("org-2")})
	require.Error(t, err, "another organization is not visible to the key")
	assert.Nil(t, res)
}

// Synthetic: a record without an account ID listed for the connected account;
// no live account showed this.
func TestAccountScope(t *testing.T) {
	runtime := newRoutedRuntime(t, 1234567, nil)

	scope, err := accountScope(runtime, 7654321)
	require.NoError(t, err)
	assert.Equal(t, "7654321", scope)

	scope, err = accountScope(runtime, 0)
	require.NoError(t, err)
	assert.Equal(t, "1234567", scope, "a record without an account is scoped to the connected one")
}

// Synthetic: duplicate keys in one list; no live account showed this.
func TestIndexByFirstRecordWins(t *testing.T) {
	items := []lookupItem{{"1", "alpha"}, {"2", "beta"}, {"1", "gamma"}}
	byID := indexBy(items, func(i *lookupItem) string { return i.id })
	require.Len(t, byID, 2)
	assert.Equal(t, "alpha", byID["1"].name, "a linear scan returns the first match, the index has to agree")
	assert.Same(t, &items[1], byID["2"], "the index points into the cached slice instead of copying")
}

// Synthetic: records carrying several keys; no live account showed this.
func TestGroupByKeepsListOrder(t *testing.T) {
	items := []lookupItem{{"1", "a"}, {"2", "b"}, {"3", "a"}}
	byName := groupBy(items, func(i *lookupItem) []string { return one(i.name) })
	require.Len(t, byName["a"], 2)
	assert.Equal(t, "1", byName["a"][0].id)
	assert.Equal(t, "3", byName["a"][1].id)
	assert.Len(t, byName["b"], 1)
	assert.Empty(t, byName["missing"])

	none := groupBy(items, func(*lookupItem) []string { return nil })
	assert.Empty(t, none, "a record with no key is indexed under none")
}

// Synthetic: two domains; no live account showed this.
func TestFlattenDomainUsers(t *testing.T) {
	domains := []apiAuthDomain{
		{ID: "d1", Users: apiUsersPage{Users: []apiUser{{domainID: "d1"}, {domainID: "d1"}}}},
		{ID: "d2"},
		{ID: "d3", Users: apiUsersPage{Users: []apiUser{{domainID: "d3"}}}},
	}
	users := flattenDomainUsers(domains)
	require.Len(t, users, 3)
	assert.Equal(t, "d3", users[2].domainID)
	assert.Equal(t, 3, cap(users), "the flattened list is allocated once at its final size")
}
