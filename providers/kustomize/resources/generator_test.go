// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kustomizeTypes "sigs.k8s.io/kustomize/api/types"
)

func TestSecretGeneratorType(t *testing.T) {
	// Synthetic: generator declarations as kustomize parses them.
	rt := newTestRuntime()

	secrets, err := newMqlSecretGenerators(rt, "k", []kustomizeTypes.SecretArgs{
		{GeneratorArgs: kustomizeTypes.GeneratorArgs{Name: "tls"}, Type: "kubernetes.io/tls"},
		{GeneratorArgs: kustomizeTypes.GeneratorArgs{Name: "plain"}},
	})
	require.NoError(t, err)
	require.Len(t, secrets, 2)
	assert.Equal(t, "kubernetes.io/tls", secrets[0].(*mqlKustomizeGenerator).SecretType.Data)
	assert.Equal(t, "", secrets[1].(*mqlKustomizeGenerator).SecretType.Data)

	configMaps, err := newMqlConfigMapGenerators(rt, "k", []kustomizeTypes.ConfigMapArgs{
		{GeneratorArgs: kustomizeTypes.GeneratorArgs{Name: "cm"}},
	})
	require.NoError(t, err)
	require.Len(t, configMaps, 1)
	assert.Equal(t, "", configMaps[0].(*mqlKustomizeGenerator).SecretType.Data)
}
