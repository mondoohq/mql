// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package admission

import (
	"encoding/base64"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

func TestAdmissionProvider(t *testing.T) {
	manifestFile := "../shared/resources/testdata/admission-review.json"
	data, err := os.ReadFile(manifestFile)
	require.NoError(t, err)

	c, err := NewConnection(1, &inventory.Asset{Name: "K8s Admission review test-dep-5f65697f8d-fxclr", Connections: []*inventory.Config{{Options: map[string]string{}}}}, base64.StdEncoding.EncodeToString(data))
	require.NoError(t, err)
	require.NotNil(t, c)
	res, err := c.AdmissionReviews()
	require.NoError(t, err)
	assert.Len(t, res, 1)
	platform := c.Platform()
	require.NotNil(t, platform)
	assert.Equal(t, "Kubernetes Admission", platform.Title)
	assert.Equal(t, "k8s-admission", platform.Runtime)
	name := c.Name()
	require.NoError(t, err)
	assert.Equal(t, "K8s Admission review "+res[0].Request.Name, name)
}

func TestAdmissionAssetId(t *testing.T) {
	newConn := func(t *testing.T, data []byte) *Connection {
		t.Helper()
		c, err := NewConnection(1, &inventory.Asset{Name: "K8s Admission review", Connections: []*inventory.Config{{Options: map[string]string{}}}}, base64.StdEncoding.EncodeToString(data))
		require.NoError(t, err)
		return c.(*Connection)
	}

	t.Run("review with a request", func(t *testing.T) {
		// Synthetic: the admission review fixture shared with the manifest parser tests.
		data, err := os.ReadFile("../shared/resources/testdata/admission-review.json")
		require.NoError(t, err)
		c := newConn(t, data)

		id, err := c.AssetId()
		require.NoError(t, err)
		assert.Equal(t, "//platformid.api.mondoo.app/runtime/k8s/uid/7f187c8e-8b3f-4a26-ad92-a05dde709b1e", id)

		baseId, err := c.BasePlatformId()
		require.NoError(t, err)
		assert.Equal(t, id, baseId)
	})

	t.Run("review without a request", func(t *testing.T) {
		// Synthetic: malformed input, an AdmissionReview with no request.
		c := newConn(t, []byte(`{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview"}`))

		var err error
		require.NotPanics(t, func() { _, err = c.AssetId() })
		assert.EqualError(t, err, "admission review has no request")

		require.NotPanics(t, func() { _, err = c.BasePlatformId() })
		assert.EqualError(t, err, "admission review has no request")
	})

	t.Run("review with a request without uid", func(t *testing.T) {
		// Synthetic: a request without a uid would give every such review the same platform ID.
		c := newConn(t, []byte(`{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": {"name": "nginx", "namespace": "default", "operation": "CREATE"}}`))

		_, err := c.AssetId()
		assert.EqualError(t, err, "admission review request has no uid")
	})
}
