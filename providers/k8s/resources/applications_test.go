// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"
)

// Measured fixture, see testdata/applications.yaml: redis/cache installed in
// namespaces team-a and team-b.
func TestAppsAreScopedByNamespace(t *testing.T) {
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Options: map[string]string{}}},
	}, manifest.WithManifestFile("./testdata/applications.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}
	o, err := CreateResource(runtime, "k8s", map[string]*llx.RawData{})
	require.NoError(t, err)

	apps := o.(*mqlK8s).GetApps()
	require.NoError(t, apps.Error)
	require.Len(t, apps.Data, 2)

	got := map[string]*mqlK8sApp{}
	for _, a := range apps.Data {
		app := a.(*mqlK8sApp)
		got[app.Namespace.Data] = app
	}
	require.Contains(t, got, "team-a")
	require.Contains(t, got, "team-b")
	assert.Equal(t, "7.2.4", got["team-a"].Version.Data)
	assert.Equal(t, []any{"primary"}, got["team-a"].Components.Data)
	assert.Equal(t, "7.4.1", got["team-b"].Version.Data)
	assert.Equal(t, []any{"replica"}, got["team-b"].Components.Data)
	assert.NotEqual(t, got["team-a"].__id, got["team-b"].__id)
}

func TestExtractApp(t *testing.T) {
	labels := func(name, instance, component string) map[string]any {
		return map[string]any{
			K8sApplicationName:      name,
			K8sApplicationInstance:  instance,
			K8sApplicationComponent: component,
		}
	}

	// Synthetic: two components of one install in the same namespace merge.
	t.Run("same namespace merges components", func(t *testing.T) {
		apps := map[string]k8sapp{}
		extractApp(apps, "ns", labels("redis", "cache", "replica"))
		extractApp(apps, "ns", labels("redis", "cache", "primary"))
		require.Len(t, apps, 1)
		app := apps["ns/redis/cache"]
		sort.Strings(app.components)
		assert.Equal(t, []string{"primary", "replica"}, app.components)
		assert.Equal(t, "ns", app.namespace)
	})

	// Synthetic: the name/instance boundary still separates keys.
	t.Run("name and instance do not run together", func(t *testing.T) {
		apps := map[string]k8sapp{}
		extractApp(apps, "ns", labels("ab", "c", ""))
		extractApp(apps, "ns", labels("a", "bc", ""))
		assert.Len(t, apps, 2)
	})

	// Synthetic: no app.kubernetes.io/name label, no app.
	t.Run("missing name", func(t *testing.T) {
		apps := map[string]k8sapp{}
		extractApp(apps, "ns", map[string]any{K8sApplicationInstance: "x"})
		assert.Empty(t, apps)
	})
}
