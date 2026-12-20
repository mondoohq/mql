// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	registry "github.com/scaleway/scaleway-sdk-go/api/registry/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNamespaceArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/registry/ (List namespaces)
	var resp registry.ListNamespacesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"namespaces":[{
		"id": "7a8b1c2d-0000-4000-8000-000000000001",
		"name": "apps",
		"description": "",
		"organization_id": "d6b8c9a2-3f44-4c3f-9a33-3c0e1f6a7b21",
		"project_id": "b4bd99e0-b389-11ed-afa1-0242ac120002",
		"status": "ready",
		"status_message": "",
		"endpoint": "rg.fr-par.scw.cloud/apps",
		"is_public": true,
		"size": 524288000,
		"created_at": "2024-04-01T09:00:00Z",
		"updated_at": "2024-04-02T09:00:00Z",
		"image_count": 3,
		"region": "fr-par"
	}],"total_count":1}`), &resp))
	require.Len(t, resp.Namespaces, 1)

	args := namespaceArgs(resp.Namespaces[0])
	assert.Equal(t, "scaleway.registry.namespace/fr-par/7a8b1c2d-0000-4000-8000-000000000001", args["__id"].Value)
	assert.Equal(t, true, args["isPublic"].Value)
	assert.Equal(t, "rg.fr-par.scw.cloud/apps", args["endpoint"].Value)
	assert.Equal(t, "ready", args["status"].Value)
	assert.Equal(t, int64(524288000), args["sizeBytes"].Value)
	assert.Equal(t, int64(3), args["imageCount"].Value)
}

func TestImageIsPublic(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/registry/ (image visibility)
	var resp registry.ListImagesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"images":[
		{"id":"i1","name":"web","namespace_id":"ns","status":"ready","visibility":"inherit","size":1000,"tags":["latest","v1"],"region":"fr-par"},
		{"id":"i2","name":"debug","namespace_id":"ns","status":"ready","visibility":"public","size":1000,"tags":[],"region":"fr-par"},
		{"id":"i3","name":"secret-sauce","namespace_id":"ns","status":"ready","visibility":"private","size":1000,"tags":[],"region":"fr-par"}
	],"total_count":3}`), &resp))
	require.Len(t, resp.Images, 3)

	// In a private namespace only the explicitly public image is public.
	assert.Equal(t, false, imageArgs(resp.Images[0], false)["isPublic"].Value)
	assert.Equal(t, true, imageArgs(resp.Images[1], false)["isPublic"].Value)
	assert.Equal(t, false, imageArgs(resp.Images[2], false)["isPublic"].Value)
	// In a public namespace a private image stays private.
	assert.Equal(t, true, imageArgs(resp.Images[0], true)["isPublic"].Value)
	assert.Equal(t, false, imageArgs(resp.Images[2], true)["isPublic"].Value)

	args := imageArgs(resp.Images[0], false)
	assert.Equal(t, "inherit", args["visibility"].Value)
	assert.Equal(t, []any{"latest", "v1"}, args["tags"].Value)
	assert.Equal(t, "", imageVisibility(registry.ImageVisibilityVisibilityUnknown))
}

func TestGroupImagesByNamespace(t *testing.T) {
	// Synthetic: two namespaces in one region, and a nil entry.
	got := groupImagesByNamespace([]*registry.Image{
		{ID: "i1", NamespaceID: "ns-a"},
		{ID: "i2", NamespaceID: "ns-b"},
		{ID: "i3", NamespaceID: "ns-a"},
		nil,
	})
	require.Len(t, got["ns-a"], 2)
	assert.Equal(t, "i3", got["ns-a"][1].ID, "listing order is kept")
	assert.Len(t, got["ns-b"], 1)
	assert.Empty(t, got["ns-c"])
}
