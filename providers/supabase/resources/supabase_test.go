// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/supabase/connection"
)

func newTestRuntime(t *testing.T, id uint32, options map[string]string, resources plugin.Resources[plugin.Resource]) *plugin.Runtime {
	t.Helper()
	conf := &inventory.Config{
		Id:          id,
		Type:        "supabase",
		Options:     options,
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "test-token")},
	}
	asset := &inventory.Asset{Connections: []*inventory.Config{conf}}
	conn, err := connection.NewSupabaseConnection(id, asset, conf)
	require.NoError(t, err)
	runtime := plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
	if resources != nil {
		// A discovered asset's runtime shares the resource cache of the
		// connection that discovered it (plugin.Service.AddRuntime).
		runtime.Resources = resources
	}
	return runtime
}

// A project asset must not reuse the discovery root's resource: its project
// list is narrowed to the asset's project only on a root of its own.
func TestRootResourceIsScopedPerConnection(t *testing.T) {
	root := newTestRuntime(t, 1, map[string]string{connection.OptionOrganization: "acme"}, nil)
	pass := newTestRuntime(t, 2, map[string]string{
		connection.OptionOrganization: "acme",
		connection.OptionOrgSlug:      "acme",
		connection.OptionProjectRef:   "passpasspasspasspass",
	}, root.Resources)
	fail := newTestRuntime(t, 3, map[string]string{
		connection.OptionOrganization: "acme",
		connection.OptionOrgSlug:      "acme",
		connection.OptionProjectRef:   "failfailfailfailfail",
	}, root.Resources)
	org := newTestRuntime(t, 4, map[string]string{
		connection.OptionOrganization: "acme",
		connection.OptionOrgSlug:      "acme",
	}, root.Resources)

	rootRes, err := getSupabase(root)
	require.NoError(t, err)
	passRes, err := getSupabase(pass)
	require.NoError(t, err)
	failRes, err := getSupabase(fail)
	require.NoError(t, err)
	orgRes, err := getSupabase(org)
	require.NoError(t, err)

	assert.Equal(t, "supabase/organization/acme", rootRes.MqlID())
	assert.Equal(t, "supabase/organization/acme/project/passpasspasspasspass", passRes.MqlID())
	assert.Equal(t, "supabase/organization/acme/project/failfailfailfailfail", failRes.MqlID())
	assert.Equal(t, "supabase/organization/acme", orgRes.MqlID())

	assert.NotSame(t, rootRes, passRes)
	assert.NotSame(t, passRes, failRes)
	// Each project asset's root reads through its own, scoped connection.
	assert.Same(t, pass, passRes.MqlRuntime)
	assert.Same(t, fail, failRes.MqlRuntime)
	// The organization asset has the same scope as a root narrowed to that
	// organization, so sharing that resource returns the same lists.
	assert.Same(t, rootRes, orgRes)

	unscoped := newTestRuntime(t, 5, map[string]string{}, nil)
	unscopedRes, err := getSupabase(unscoped)
	require.NoError(t, err)
	assert.Equal(t, "supabase", unscopedRes.MqlID())
}
