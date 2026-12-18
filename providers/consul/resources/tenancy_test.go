// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"testing"

	consulapi "github.com/hashicorp/consul/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestACLLinkPointers(t *testing.T) {
	// Synthetic: each pointer must address its own element, not a shared loop
	// variable that would make every default read as the last one
	links := []consulapi.ACLLink{{ID: "a", Name: "one"}, {ID: "b", Name: "two"}}
	ptrs := aclLinkPointers(links)
	require.Len(t, ptrs, 2)
	assert.Equal(t, "one", ptrs[0].Name)
	assert.Equal(t, "two", ptrs[1].Name)
	assert.Empty(t, aclLinkPointers(nil))
}

func TestNamespaceListDecode(t *testing.T) {
	// Synthetic: from https://developer.hashicorp.com/consul/api-docs/namespaces#list-all-namespaces
	client := newRoutedClient(t, map[string]routedResponse{
		"/v1/namespaces": {body: `[
		  {"Name":"default","Description":"Builtin Default Namespace","Partition":"default","CreateIndex":6,"ModifyIndex":6},
		  {"Name":"team-1","Description":"Example Namespace","Partition":"default",
		   "ACLs":{"PolicyDefaults":[{"ID":"77117cf6-d976-79b0-d63b-5a36ac69c8f1","Name":"node-read"}],
		           "RoleDefaults":[{"ID":"813bf8f2-bc2c-4e1d-a19f-0e4b7e8f2a29","Name":"ns-team-2-read"}]},
		   "Meta":{"foo":"bar"},"CreateIndex":55,"ModifyIndex":55}
		]`},
	})
	namespaces, _, err := client.Namespaces().List(nil)
	require.NoError(t, err)
	require.Len(t, namespaces, 2)
	assert.Nil(t, namespaces[0].ACLs)
	assert.Nil(t, namespaces[0].DeletedAt, "a live namespace has no deletion time")
	require.NotNil(t, namespaces[1].ACLs)
	policies := aclLinkPointers(namespaces[1].ACLs.PolicyDefaults)
	require.Len(t, policies, 1)
	assert.Equal(t, "node-read", policies[0].Name)
	assert.Equal(t, "bar", namespaces[1].Meta["foo"])
}

func TestEnterpriseEndpointsMissingOnCommunityEdition(t *testing.T) {
	// Synthetic: a Community Edition agent registers neither endpoint and
	// answers 404, which the resources turn into a not-applicable error
	client := newRoutedClient(t, map[string]routedResponse{})
	_, _, err := client.Namespaces().List(nil)
	require.Error(t, err)
	assert.True(t, isNotFound(err))

	_, _, err = client.Partitions().List(context.Background(), nil)
	require.Error(t, err)
	assert.True(t, isNotFound(err))
}

func TestPartitionListDecode(t *testing.T) {
	// Synthetic: from https://developer.hashicorp.com/consul/api-docs/admin-partitions#list-all-partitions
	client := newRoutedClient(t, map[string]routedResponse{
		"/v1/partitions": {body: `[
		  {"Name":"default","Description":"Builtin Default Partition","CreateIndex":6,"ModifyIndex":6},
		  {"Name":"na-west","Description":"Partition for North America West","DisableGossip":true,"CreateIndex":339,"ModifyIndex":339}
		]`},
	})
	partitions, _, err := client.Partitions().List(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, partitions, 2)
	assert.False(t, partitions[0].DisableGossip)
	assert.True(t, partitions[1].DisableGossip)
}

func TestPartitionScopesFor(t *testing.T) {
	// Synthetic: a Community Edition agent and an Enterprise agent with two
	// partitions; no target showed these.
	t.Run("community edition gets one unscoped scope", func(t *testing.T) {
		scopes := partitionScopesFor(false, []string{"ignored"})
		require.Len(t, scopes, 1)
		assert.Nil(t, scopes[0].queryOptions(true), "a Community Edition call carries no tenancy options")
	})

	t.Run("enterprise gets one scope per partition", func(t *testing.T) {
		scopes := partitionScopesFor(true, []string{"default", "eu"})
		require.Len(t, scopes, 2)
		assert.Equal(t, "default", scopes[0].partition)
		assert.Equal(t, "eu", scopes[1].partition)
	})

	t.Run("enterprise with no readable partition lists nothing", func(t *testing.T) {
		assert.Empty(t, partitionScopesFor(true, nil))
	})
}

func TestConsulScopeQueryOptions(t *testing.T) {
	// Synthetic: the options an Enterprise list call needs to see past the
	// default namespace of the token's own partition.
	scope := consulScope{enterprise: true, partition: "eu"}

	wildcard := scope.queryOptions(true)
	require.NotNil(t, wildcard)
	assert.Equal(t, "eu", wildcard.Partition)
	assert.Equal(t, "*", wildcard.Namespace)

	partitionOnly := scope.queryOptions(false)
	require.NotNil(t, partitionOnly)
	assert.Equal(t, "eu", partitionOnly.Partition)
	assert.Empty(t, partitionOnly.Namespace, "catalog nodes and peerings take no namespace")

	ns := scope.namespaceOptions("team-a")
	require.NotNil(t, ns)
	assert.Equal(t, "eu", ns.Partition)
	assert.Equal(t, "team-a", ns.Namespace)

	assert.Nil(t, consulScope{}.namespaceOptions("team-a"))
}
