// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package inventory

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// The architecture key is spelled the same in claims and in finding
// identifiers; producers outside this module send the literal "arch".
func TestIdentifierArch(t *testing.T) {
	assert.Equal(t, "arch", IdentifierArch)
}

// Synthetic: an image asset carrying the edge to the workload that runs it.
func TestAnchoredEdgeChildCarriesParent(t *testing.T) {
	const workload = "//platformid.api.mondoo.app/runtime/k8s/uid/x/namespace/default/deployments/name/web"
	image := &Asset{}
	edge := AnchoredEdge(workload, AnchorK8sContainer, "deployment:default:web/app", RelationshipEvidence_RELATIONSHIP_EVIDENCE_RECORDED)
	require.NotNil(t, edge)
	require.NoError(t, edge.Validate())
	assert.True(t, edge.Traversable())
	image.Relationships = append(image.Relationships, edge)

	raw, err := proto.Marshal(image)
	require.NoError(t, err)
	var decoded Asset
	require.NoError(t, proto.Unmarshal(raw, &decoded))

	require.Len(t, decoded.Relationships, 1)
	got := decoded.Relationships[0]
	assert.Equal(t, []string{workload}, got.GetAsset().GetPlatformIds())
	assert.Empty(t, got.GetAsset().GetMrn())
	assert.Equal(t, "k8s.container", got.GetResourceType())
	assert.Equal(t, "deployment:default:web/app", got.GetResourceId())
	assert.Equal(t, RelationshipKindAnchored, got.GetKind())
	assert.Equal(t, RelationshipEvidence_RELATIONSHIP_EVIDENCE_RECORDED, got.GetEvidence())
}

// Synthetic: an edge without a parent or an anchor would not validate.
func TestAnchoredEdgeIncomplete(t *testing.T) {
	ev := RelationshipEvidence_RELATIONSHIP_EVIDENCE_RECORDED
	assert.Nil(t, AnchoredEdge("", AnchorK8sContainer, "pod:ns:p/c", ev))
	assert.Nil(t, AnchoredEdge("//platformid.api.mondoo.app/x", "", "pod:ns:p/c", ev))
	assert.Nil(t, AnchoredEdge("//platformid.api.mondoo.app/x", AnchorK8sContainer, "", ev))
}
