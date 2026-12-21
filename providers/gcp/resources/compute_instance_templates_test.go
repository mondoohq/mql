// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseRegionalInstanceTemplateURL(t *testing.T) {
	project, region, name, ok := parseRegionalInstanceTemplateURL("https://www.googleapis.com/compute/v1/projects/my-project/regions/us-central1/instanceTemplates/gke-pool-1")
	assert.True(t, ok)
	assert.Equal(t, "my-project", project)
	assert.Equal(t, "us-central1", region)
	assert.Equal(t, "gke-pool-1", name)

	_, _, _, ok = parseRegionalInstanceTemplateURL("https://compute.googleapis.com/compute/v1/projects/my-project/regions/us-central1/instanceTemplates/gke-pool-1")
	assert.True(t, ok)

	project, region, name, ok = parseRegionalInstanceTemplateURL("https://compute.googleapis.com/compute/beta/projects/my-project/regions/us-central1/instanceTemplates/gke-pool-1")
	assert.True(t, ok)
	assert.Equal(t, []string{"my-project", "us-central1", "gke-pool-1"}, []string{project, region, name})

	_, _, _, ok = parseRegionalInstanceTemplateURL("projects/my-project/regions/us-central1/instanceTemplates/gke-pool-1")
	assert.True(t, ok)

	_, _, _, ok = parseRegionalInstanceTemplateURL("https://www.googleapis.com/compute/v1/projects/my-project/global/instanceTemplates/tmpl-1")
	assert.False(t, ok)

	_, _, _, ok = parseRegionalInstanceTemplateURL("")
	assert.False(t, ok)
}
