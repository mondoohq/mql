// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecretManifestRedaction(t *testing.T) {
	// Synthetic: a Secret shaped like `kubectl apply` output, see
	// testdata/secret-redaction.yaml.
	k8sObj, err := NewResource(newManifestRuntime(t, "./testdata/secret-redaction.yaml"), "k8s", nil)
	require.NoError(t, err)
	secrets := k8sObj.(*mqlK8s).GetSecrets()
	require.NoError(t, secrets.Error)
	require.Len(t, secrets.Data, 1)
	secret := secrets.Data[0].(*mqlK8sSecret)

	res := secret.GetManifest()
	require.NoError(t, res.Error)
	manifest, ok := res.Data.(map[string]any)
	require.True(t, ok)
	raw, err := json.Marshal(manifest)
	require.NoError(t, err)
	for _, value := range []string{"aHVudGVyMg==", "hunter2", "admin-user"} {
		assert.NotContains(t, string(raw), value)
	}

	assert.Equal(t, map[string]any{"password": "<redacted>"}, manifest["data"])
	assert.Equal(t, map[string]any{"username": "<redacted>"}, manifest["stringData"])
	assert.Equal(t, "Opaque", manifest["type"])

	annotations := manifest["metadata"].(map[string]any)["annotations"].(map[string]any)
	assert.Equal(t, "payments", annotations["team"])
	var lastApplied map[string]any
	require.NoError(t, json.Unmarshal([]byte(annotations[lastAppliedAnnotation].(string)), &lastApplied))
	assert.Equal(t, map[string]any{"password": "<redacted>"}, lastApplied["data"])
	assert.Equal(t, map[string]any{"username": "<redacted>"}, lastApplied["stringData"])
	assert.Equal(t, "db-credentials", lastApplied["metadata"].(map[string]any)["name"])

	ann := secret.GetAnnotations()
	require.NoError(t, ann.Error)
	assert.Equal(t, annotations[lastAppliedAnnotation], ann.Data[lastAppliedAnnotation])
	assert.Equal(t, "payments", ann.Data["team"])

	// the Secret itself is untouched, so fields that read values still work
	assert.Equal(t, []byte("hunter2"), secret.obj.Data["password"])
}

func TestRedactLastAppliedSecret(t *testing.T) {
	// Synthetic: annotation values a hand-edited object could carry.
	assert.Equal(t, "<redacted>", redactLastAppliedSecret("not json {"))
	assert.Equal(t, "<redacted>", redactLastAppliedSecret("null"))
	assert.Equal(t, `{"kind":"Secret"}`, redactLastAppliedSecret(`{"kind":"Secret"}`))
	assert.Equal(t, `{"data":{"a":"<redacted>","b":"<redacted>"}}`, redactLastAppliedSecret(`{"data":{"a":"eA==","b":"eQ=="}}`))
}
