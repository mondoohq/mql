// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package inventory

// Names that tie assets of different producers together: a repository, the
// image built from it and the workload that runs the image. Every producer
// imports them from here, so an edge one producer writes joins the asset
// another one discovers.

// IdentifierArch is the key of the CPU architecture (a GOARCH value such as
// "amd64" or "arm64") wherever an image is identified by a digest that may be
// an image index: in a container-image claim (AssetClaimArch) and in a
// finding component's identifiers. With it, a digest of a multi-architecture
// index can be resolved to the one platform image that runs.
const IdentifierArch = AssetClaimArch

// Anchor resource types for relationships between assets. An anchor names a
// resource in the tree of the asset at the other end of the edge, and its id
// is that resource's id, so cross-asset traversal can resolve it.
const (
	// AnchorK8sContainer is a container of a Kubernetes workload. The id is
	// the k8s.container resource's id, "<kind>:<namespace>:<name>/<container>".
	AnchorK8sContainer = "k8s.container"
	// AnchorK8sInitContainer is an init container of a Kubernetes workload,
	// with an id of the same shape as AnchorK8sContainer.
	AnchorK8sInitContainer = "k8s.initContainer"
)

// AnchoredEdge is the relationship a child asset carries to the asset it
// hangs off: the parent is named by a platform id the child's producer
// computes from what it knows of the parent (a repository URL, a workload's
// kind, namespace and name), not by an MRN, and the anchor is the resource on
// the parent that the child belongs to. For example, an image a workload runs
// carries AnchoredEdge(workloadPlatformID, AnchorK8sContainer, containerID,
// RelationshipEvidence_RELATIONSHIP_EVIDENCE_RECORDED).
//
// The edge has the empty kind (RelationshipKindAnchored), so cross-asset
// traversal follows it. It returns nil when the parent id or the anchor is
// empty, because such an edge would not validate.
func AnchoredEdge(parentPlatformID, resourceType, resourceID string, evidence RelationshipEvidence) *AssetRelationship {
	if parentPlatformID == "" || resourceType == "" || resourceID == "" {
		return nil
	}
	return &AssetRelationship{
		Asset:        &Asset{PlatformIds: []string{parentPlatformID}},
		ResourceType: resourceType,
		ResourceId:   resourceID,
		Kind:         RelationshipKindAnchored,
		Evidence:     evidence,
	}
}
