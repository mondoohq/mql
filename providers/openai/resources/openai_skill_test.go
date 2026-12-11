// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/openai/openai-go/v4"
	"github.com/stretchr/testify/assert"
)

// Synthetic: shaped after openai-go v3.109.0 (skillversion.go); no live
// project was read.
func TestSkillVersionArgs(t *testing.T) {
	v := decodeJSON[openai.SkillVersion](t, `{
		"id": "skillver_0002",
		"object": "skill.version",
		"skill_id": "skill_0001",
		"version": "2",
		"name": "release notes",
		"description": "Drafts release notes",
		"created_at": 1764720000
	}`)

	args := skillVersionArgs(v)
	assert.Equal(t, "skill_0001/skillver_0002", args["__id"].Value)
	assert.Equal(t, "skillver_0002", args["id"].Value)
	assert.Equal(t, "2", args["version"].Value)
	assert.Equal(t, "release notes", args["name"].Value)
	assert.Equal(t, "Drafts release notes", args["description"].Value)
	assert.Equal(t, int64(1764720000), timeValue(t, args, "createdAt").Unix())
}
