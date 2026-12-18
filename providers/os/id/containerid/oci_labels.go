// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package containerid

import "strings"

// ProvenanceLabelKeys are the image config labels that say where an image
// comes from: its source repository, the revision it was built from, its
// website and its documentation
// (https://specs.opencontainers.org/image-spec/annotations/), plus the
// label-schema predecessor of org.opencontainers.image.source.
var ProvenanceLabelKeys = []string{
	"org.opencontainers.image.source",
	"org.opencontainers.image.revision",
	"org.opencontainers.image.url",
	"org.opencontainers.image.documentation",
	"org.label-schema.vcs-url",
}

// CopyProvenanceLabels copies the image config's provenance labels into
// assetLabels, so an image asset names its source repository and revision.
// Other image labels are left out: they are free-form and can be many. Empty
// values are skipped, and so is everything when assetLabels is nil.
func CopyProvenanceLabels(assetLabels, imageLabels map[string]string) {
	if assetLabels == nil {
		return
	}
	for _, k := range ProvenanceLabelKeys {
		if v := strings.TrimSpace(imageLabels[k]); v != "" {
			assetLabels[k] = v
		}
	}
}
