// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOwnerKindIsModeled(t *testing.T) {
	// Synthetic: owner reference apiVersion/kind pairs.
	cases := []struct {
		apiVersion string
		kind       string
		want       bool
	}{
		{"gateway.networking.k8s.io/v1", "Gateway", true},
		{"gateway.networking.k8s.io/v1beta1", "Gateway", true},
		{"networking.istio.io/v1", "Gateway", false},
		{"networking.istio.io/v1beta1", "Gateway", false},
		{"a/b/c", "Gateway", false},
		{"apps/v1", "ReplicaSet", true},
		{"v1", "Node", true},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, ownerKindIsModeled(c.apiVersion, c.kind), "%s %s", c.apiVersion, c.kind)
	}
}
