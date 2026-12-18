// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers/helm/connection"
)

func TestRenderOptionsArgs(t *testing.T) {
	t.Run("overrides report keys, never values", func(t *testing.T) {
		args := renderOptionsArgs(connection.RenderOptions{
			ValueFiles:   []string{"values/prod.yaml", "https://user:token@config.example.com/v.yaml?sig=abc"},
			Values:       []string{"image.tag=1.2.3,replicaCount=3"},
			StringValues: []string{"auth.password=hunter2"},
			ReleaseName:  "rel",
			Namespace:    "team-a",
			KubeVersion:  "1.31.0",
			APIVersions:  []string{"monitoring.coreos.com/v1"},
			IsUpgrade:    true,
		})
		assert.Equal(t, "rel", args["releaseName"].Value)
		assert.Equal(t, "team-a", args["namespace"].Value)
		assert.Equal(t, "1.31.0", args["kubeVersion"].Value)
		assert.Equal(t, true, args["isUpgrade"].Value)
		assert.Equal(t, []any{"monitoring.coreos.com/v1"}, args["apiVersions"].Value)
		assert.Equal(t, []any{"values/prod.yaml", "https://config.example.com/v.yaml"}, args["valuesFiles"].Value)
		assert.Equal(t, []any{"image.tag", "replicaCount", "auth.password"}, args["setKeys"].Value)
		for _, v := range args {
			assert.NotContains(t, fmt.Sprint(v.Value), "hunter2")
		}
	})

	t.Run("no overrides gives empty lists", func(t *testing.T) {
		args := renderOptionsArgs(connection.RenderOptions{Namespace: "default"})
		assert.Equal(t, "default", args["namespace"].Value)
		assert.Equal(t, "", args["releaseName"].Value)
		assert.Equal(t, []any{}, args["valuesFiles"].Value)
		assert.Equal(t, []any{}, args["setKeys"].Value)
		assert.Equal(t, []any{}, args["apiVersions"].Value)
	})
}
