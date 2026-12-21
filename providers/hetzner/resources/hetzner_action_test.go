// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestActionResourceDicts(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		assert.Equal(t, []any{}, actionResourceDicts(nil))
	})

	t.Run("renders id and type", func(t *testing.T) {
		got := actionResourceDicts([]*hcloud.ActionResource{
			{ID: 42, Type: hcloud.ActionResourceTypeServer},
			{ID: 7, Type: hcloud.ActionResourceTypeVolume},
		})
		assert.Equal(t, []any{
			map[string]any{"id": int64(42), "type": "server"},
			map[string]any{"id": int64(7), "type": "volume"},
		}, got)
	})

	// The dict-to-primitive converter only accepts int64. An int would fail
	// serialization at query time, long after this code ran.
	t.Run("ids are int64", func(t *testing.T) {
		got := actionResourceDicts([]*hcloud.ActionResource{{ID: 1, Type: hcloud.ActionResourceTypeZone}})
		require.Len(t, got, 1)
		entry := got[0].(map[string]any)
		_, ok := entry["id"].(int64)
		assert.True(t, ok, "id must be int64, got %T", entry["id"])
	})

	t.Run("skips nil entries", func(t *testing.T) {
		got := actionResourceDicts([]*hcloud.ActionResource{
			nil,
			{ID: 5, Type: hcloud.ActionResourceTypeFirewall},
		})
		assert.Equal(t, []any{map[string]any{"id": int64(5), "type": "firewall"}}, got)
	})
}

func TestActionsFrom(t *testing.T) {
	// A resource whose action endpoint 404s no longer exists, which is the
	// same "nothing to list" answer paginate gives a missing collection.
	t.Run("not found is an empty history", func(t *testing.T) {
		got, err := actionsFrom(nil, func() ([]*hcloud.Action, error) {
			return nil, hcloud.Error{Code: hcloud.ErrorCodeNotFound}
		})
		require.NoError(t, err)
		assert.Equal(t, []any{}, got)
	})

	// A denial establishes nothing about what was done to the resource.
	// Reporting it as an empty history would assert an audit trail that was
	// never read, and every check over it would pass.
	t.Run("denial propagates", func(t *testing.T) {
		_, err := actionsFrom(nil, func() ([]*hcloud.Action, error) {
			return nil, hcloud.Error{Code: hcloud.ErrorCodeForbidden}
		})
		assert.Error(t, err)
	})

	t.Run("transport error propagates", func(t *testing.T) {
		_, err := actionsFrom(nil, func() ([]*hcloud.Action, error) {
			return nil, errors.New("connection reset")
		})
		assert.Error(t, err)
	})

	t.Run("no actions is an empty list", func(t *testing.T) {
		got, err := actionsFrom(nil, func() ([]*hcloud.Action, error) {
			return nil, nil
		})
		require.NoError(t, err)
		assert.Equal(t, []any{}, got)
	})
}

// The per-resource action clients are the only ones that still work:
// GET /actions has required an explicit ID list since 2025-01-30 and
// ActionClient.All is deprecated for that reason. This pins that every
// resource we expose an actions() accessor for really does carry one.
func TestPerResourceActionClientsExist(t *testing.T) {
	c := hcloud.NewClient(hcloud.WithToken("test"))

	assert.NotNil(t, c.Server.Action)
	assert.NotNil(t, c.Firewall.Action)
	assert.NotNil(t, c.LoadBalancer.Action)
	assert.NotNil(t, c.Volume.Action)
	assert.NotNil(t, c.Certificate.Action)
	assert.NotNil(t, c.Network.Action)
	assert.NotNil(t, c.PrimaryIP.Action)
	assert.NotNil(t, c.FloatingIP.Action)
	assert.NotNil(t, c.Image.Action)
	assert.NotNil(t, c.Zone.Action)
	assert.NotNil(t, c.StorageBox.Action)
}

// Synthetic: per-type answers standing in for the /<resource>/actions lists.
func fixedSource(resourceType string, ids ...int64) actionSource {
	return actionSource{resourceType, func(hcloud.ActionListOpts) ([]*hcloud.Action, error) {
		out := make([]*hcloud.Action, 0, len(ids))
		for _, id := range ids {
			out = append(out, &hcloud.Action{ID: id, Command: resourceType})
		}
		return out, nil
	}}
}

func failingSource(resourceType string, err error) actionSource {
	return actionSource{resourceType, func(hcloud.ActionListOpts) ([]*hcloud.Action, error) { return nil, err }}
}

func actionIDs(actions []*hcloud.Action) []int64 {
	out := make([]int64, 0, len(actions))
	for _, a := range actions {
		out = append(out, a.ID)
	}
	return out
}

func TestCollectProjectActions(t *testing.T) {
	t.Run("merges every type, keeps an action once, sorts by id", func(t *testing.T) {
		// attach_volume (id 5) is listed under both servers and volumes.
		got, err := collectProjectActions([]actionSource{
			fixedSource("server", 9, 5, 1),
			fixedSource("volume", 5, 3),
			fixedSource("firewall"),
		})
		require.NoError(t, err)
		assert.Equal(t, []int64{1, 3, 5, 9}, actionIDs(got))
		assert.Equal(t, "server", got[2].Command, "the first listing of a shared action wins")
	})

	t.Run("a type that is not provisioned contributes nothing", func(t *testing.T) {
		got, err := collectProjectActions([]actionSource{
			fixedSource("server", 1),
			failingSource("storage_box", hcloud.Error{Code: hcloud.ErrorCodeNotFound}),
			fixedSource("zone", 2),
		})
		require.NoError(t, err)
		assert.Equal(t, []int64{1, 2}, actionIDs(got))
	})

	t.Run("a denial on one type fails the list as forbidden", func(t *testing.T) {
		_, err := collectProjectActions([]actionSource{
			fixedSource("server", 1),
			failingSource("firewall", hcloud.Error{Code: hcloud.ErrorCodeForbidden, Message: "insufficient permissions"}),
		})
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
		assert.Contains(t, err.Error(), "firewall actions")
	})

	t.Run("a transport error fails the list unclassified", func(t *testing.T) {
		want := errors.New("connection reset")
		_, err := collectProjectActions([]actionSource{failingSource("server", want)})
		require.ErrorIs(t, err, want)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	})

	t.Run("no actions anywhere is an empty list", func(t *testing.T) {
		got, err := collectProjectActions([]actionSource{fixedSource("server")})
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

// The sources read the project-wide /<resource>/actions endpoints. Storage
// Boxes are served from a different API host than the endpoint option
// overrides, so that source is left out here.
func TestProjectActionSources(t *testing.T) {
	requested := map[string]bool{}
	runtime := initRuntime(t, nil, func(w http.ResponseWriter, r *http.Request) {
		requested[r.URL.Path] = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"actions":[{"id":1,"command":"x","status":"success","progress":100,"resources":[]}],` +
			`"meta":{"pagination":{"page":1,"per_page":50,"next_page":null}}}`))
	})

	sources := projectActionSources(conn(runtime).Client())
	types := []string{}
	cloud := []actionSource{}
	for _, s := range sources {
		types = append(types, s.resourceType)
		if s.resourceType != "storage_box" {
			cloud = append(cloud, s)
		}
	}
	assert.ElementsMatch(t, []string{
		"server", "firewall", "load_balancer", "volume", "certificate", "network",
		"primary_ip", "floating_ip", "image", "zone", "storage_box",
	}, types)

	got, err := collectProjectActions(cloud)
	require.NoError(t, err)
	assert.Equal(t, []int64{1}, actionIDs(got), "the same action id from every type is one action")

	assert.Equal(t, map[string]bool{
		"/servers/actions":        true,
		"/firewalls/actions":      true,
		"/load_balancers/actions": true,
		"/volumes/actions":        true,
		"/certificates/actions":   true,
		"/networks/actions":       true,
		"/primary_ips/actions":    true,
		"/floating_ips/actions":   true,
		"/images/actions":         true,
		"/zones/actions":          true,
	}, requested)
}

// The project list and a resource's own list build the same cached resource
// for the same action id.
func TestProjectActionsShareResources(t *testing.T) {
	runtime := initRuntime(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	a := &hcloud.Action{ID: 77, Command: "attach_volume", Status: hcloud.ActionStatusSuccess}
	first, err := newMqlHetznerAction(runtime, a)
	require.NoError(t, err)
	viaList, err := actionsFrom(runtime, func() ([]*hcloud.Action, error) { return []*hcloud.Action{a}, nil })
	require.NoError(t, err)
	require.Len(t, viaList, 1)
	assert.Same(t, first, viaList[0])
	assert.Equal(t, "hetzner.action/77", first.MqlID())
}
