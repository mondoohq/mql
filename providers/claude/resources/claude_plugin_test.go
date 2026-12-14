// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
)

// Synthetic: shares of one plugin with the organization, a group, and a
// member, shaped after the API reference. Each needs its own cache key, or
// the second share would report the first one's values.
func TestPluginShareArgsKeysAreDistinct(t *testing.T) {
	ids := map[any]bool{}
	for _, payload := range []string{
		`{"plugin_id": "plg_01", "target": {"type": "organization"}, "granted_at": "2026-11-01T00:00:00Z"}`,
		`{"plugin_id": "plg_01", "target": {"type": "rbac_group", "rbac_group_id": "grp_01"}}`,
		`{"plugin_id": "plg_01", "target": {"type": "organization_member", "user_id": "user_01"}}`,
		`{"plugin_id": "plg_01", "target": {"type": "rbac_group", "rbac_group_id": "grp_02"}}`,
	} {
		args := pluginShareArgs(decodeAPI[anthropic.BetaPluginShare](t, payload))
		ids[args["__id"].Value] = true
	}
	assert.Len(t, ids, 4)
}

// Synthetic: an unscanned version uploaded by no recorded actor, and a
// scanned one with a failing verdict.
func TestPluginVersionArgs(t *testing.T) {
	unscanned := decodeAPI[anthropic.BetaPluginVersion](t, `{
		"id": "plgv_01", "plugin_id": "plg_01", "type": "plugin_version",
		"components": null, "content_scan": null, "created_by": null,
		"display_name": null, "description": null, "manifest_version": null,
		"reach": null, "release_notes": null, "created_at": "2026-11-01T00:00:00Z"
	}`)
	args := pluginVersionArgs(unscanned)
	assert.Nil(t, args["contentScanStatus"].Value)
	assert.Nil(t, args["contentScanAssessment"].Value)
	assert.Nil(t, args["createdByType"].Value)
	assert.Nil(t, args["reach"].Value)
	// Components that were not enumerated are nil, unlike a version with none.
	assert.Nil(t, pluginVersionComponents(unscanned))

	scanned := decodeAPI[anthropic.BetaPluginVersion](t, `{
		"id": "plgv_02", "plugin_id": "plg_01",
		"components": [],
		"content_scan": {"status": "completed", "assessment": "fail", "reason": "credential-exposure"},
		"created_by": {"type": "user_actor", "user_id": "user_01"},
		"manifest_version": "1.4.0", "reach": "remote"
	}`)
	args = pluginVersionArgs(scanned)
	assert.Equal(t, "fail", args["contentScanAssessment"].Value)
	assert.Equal(t, "credential-exposure", args["contentScanReason"].Value)
	assert.Equal(t, "user_actor", args["createdByType"].Value)
	assert.Equal(t, "remote", args["reach"].Value)
	assert.NotNil(t, pluginVersionComponents(scanned))
	assert.Empty(t, pluginVersionComponents(scanned))
}
