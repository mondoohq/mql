// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestTimeDataZeroIsNull(t *testing.T) {
	// Synthetic: an absent timestamp decodes to the zero time and must read null, not year 1.
	assert.Equal(t, llx.NilData, timeData(time.Time{}))
	assert.Equal(t, llx.NilData, stringData(""))
	assert.Equal(t, "x", stringData("x").Value)
}

func TestIdentityArgs(t *testing.T) {
	id, name, identity, err := identityArgs("heroku.app", map[string]*llx.RawData{"name": llx.StringData("my-app")})
	require.NoError(t, err)
	assert.Equal(t, "", id)
	assert.Equal(t, "my-app", name)
	assert.Equal(t, "my-app", identity)

	_, _, identity, err = identityArgs("heroku.app", map[string]*llx.RawData{"id": llx.StringData("id-1"), "name": llx.StringData("my-app")})
	require.NoError(t, err)
	assert.Equal(t, "id-1", identity)

	_, _, _, err = identityArgs("heroku.app", map[string]*llx.RawData{})
	assert.Error(t, err)
}

// Synthetic: lookups by id and by name over a cached list.
func TestIdentityIndex(t *testing.T) {
	type item struct{ id, name string }
	list := []any{item{"id-1", "one"}, item{"id-2", "two"}, item{"id-3", "one"}}
	idName := func(x any) (string, string) { return x.(item).id, x.(item).name }
	x := newIdentityIndex(list, idName)

	assert.Equal(t, item{"id-2", "two"}, x.find("id-2", ""))
	// The first item with a name wins, as a list scan would.
	assert.Equal(t, item{"id-1", "one"}, x.find("", "one"))
	// An id wins over a name: a name match must not stand in for a missing id.
	assert.Nil(t, x.find("id-9", "one"))
	assert.Nil(t, x.find("", ""))
}

// Synthetic: the index over a root list is built once; a lookup in a list
// that changed afterwards still answers from the first build.
func TestFindInListBuildsIndexOnce(t *testing.T) {
	type item struct{ id, name string }
	root := &mqlHeroku{}
	calls := 0
	idName := func(x any) (string, string) {
		calls++
		return x.(item).id, x.(item).name
	}
	list := []any{item{"id-1", "one"}, item{"id-2", "two"}}
	assert.Equal(t, item{"id-1", "one"}, root.findInList("k", list, "id-1", "", idName))
	assert.Equal(t, item{"id-2", "two"}, root.findInList("k", list, "", "two", idName))
	assert.Equal(t, 2, calls)
	// Another kind has its own index.
	assert.Nil(t, root.findInList("other", []any{}, "id-1", "", idName))
}

func TestRootListsAndStackReferences(t *testing.T) {
	env := setupTestEnv(t)
	env.serveJSON("GET /apps", appsJSON)
	env.serveJSON("GET /stacks", stacksJSON)

	root := env.root(t)
	apps := root.GetApps()
	require.NoError(t, apps.Error)
	require.Len(t, apps.Data, 2)

	web := apps.Data[0].(*mqlHerokuApp)
	assert.Equal(t, "web", web.Name.Data)
	assert.Equal(t, "eu", web.Region.Data)
	assert.True(t, web.AcmEnabled.Data)
	// Synthetic: internal_routing is null outside a Private Space; it reads null, not false.
	assert.True(t, web.InternalRouting.IsNull())
	assert.Equal(t, "cedar", web.Generation.Data)

	// The app's stack resolves to the instance in the stack list, which
	// carries the state the app list does not.
	stack := web.GetStack()
	require.NoError(t, stack.Error)
	assert.Equal(t, "heroku-20", stack.Data.Name.Data)
	assert.Equal(t, "deprecated", stack.Data.State.Data)
	assert.Same(t, root.GetStacks().Data[0], stack.Data)

	buildStack := web.GetBuildStack()
	require.NoError(t, buildStack.Error)
	assert.Equal(t, "public", buildStack.Data.State.Data)
	assert.True(t, buildStack.Data.IsDefault.Data)
	assert.False(t, stack.Data.IsDefault.Data)

	hobby := apps.Data[1].(*mqlHerokuApp)
	assert.True(t, hobby.MaintenanceEnabled.Data)
	// Absent values read null, not an empty string or year 1.
	assert.True(t, hobby.WebUrl.IsNull())
	assert.True(t, hobby.ReleasedAt.IsNull())
	team := hobby.GetTeam()
	require.NoError(t, team.Error)
	assert.True(t, team.IsNull())
	space := hobby.GetSpace()
	require.NoError(t, space.Error)
	assert.True(t, space.IsNull())
}

func TestInitAppByName(t *testing.T) {
	env := setupTestEnv(t)
	env.serveJSON("GET /apps", appsJSON)

	res, err := NewResource(env.Runtime, "heroku.app", map[string]*llx.RawData{"name": llx.StringData("hobby")})
	require.NoError(t, err)
	assert.Equal(t, "app-2", res.(*mqlHerokuApp).Id.Data)

	// An app the list does not carry is read by its identity; a 404 is an error naming it.
	env.serveError("GET /apps/missing", 404, "not_found")
	_, err = NewResource(env.Runtime, "heroku.app", map[string]*llx.RawData{"name": llx.StringData("missing")})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "heroku.app missing not found")
}

// A stack the stack list no longer carries is built from the reference. Two
// references that carry only a name must not share one cache entry.
func TestStackRefOutsideTheList(t *testing.T) {
	env := setupTestEnv(t)
	env.serveJSON("GET /stacks", stacksJSON)

	// Synthetic: retired stacks referenced by name only; no target showed this.
	a, err := stackRef(env.Runtime, "", "cedar-14")
	require.NoError(t, err)
	b, err := stackRef(env.Runtime, "", "heroku-16")
	require.NoError(t, err)
	assert.NotEqual(t, a.MqlID(), b.MqlID())
	assert.Equal(t, "cedar-14", a.Name.Data)
	assert.Equal(t, "heroku-16", b.Name.Data)
	assert.True(t, a.Id.IsNull())
	assert.True(t, a.State.IsNull())

	none, err := stackRef(env.Runtime, "", "")
	require.NoError(t, err)
	assert.Nil(t, none)
}

// Synthetic: a key that may not list stacks; no target showed this.
func TestStackRefListRefused(t *testing.T) {
	env := setupTestEnv(t)
	env.serveError("GET /stacks", http.StatusForbidden, "forbidden")

	s, err := stackRef(env.Runtime, "stack-1", "heroku-24")
	require.NoError(t, err)
	assert.Equal(t, "heroku-24", s.Name.Data, "what the app says about its stack is kept")
	require.NoError(t, s.GetName().Error)
	assert.ErrorIs(t, s.GetState().Error, llx.ErrForbidden)
	assert.ErrorIs(t, s.GetIsDefault().Error, llx.ErrForbidden)
	assert.ErrorIs(t, s.GetCreatedAt().Error, llx.ErrForbidden)
	assert.ErrorIs(t, s.GetUpdatedAt().Error, llx.ErrForbidden)
}
