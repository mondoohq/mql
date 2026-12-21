// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// Synthetic: --filters as the CLI hands it over.
func TestParseCLIFilters(t *testing.T) {
	filters := llx.MapPrimitive(map[string]*llx.Primitive{
		"label:env":         llx.StringPrimitive("prod,staging"),
		"exclude:label:tmp": llx.StringPrimitive("true"),
		"locations":         llx.StringPrimitive("fsn1"),
		"exclude:locations": llx.StringPrimitive("ash"),
		"tag:env":           llx.StringPrimitive("prod"),
		"regions":           llx.StringPrimitive("eu-central"),
	}, types.String)

	res, err := Init().ParseCLI(&plugin.ParseCLIReq{
		Connector: "hetzner",
		Flags: map[string]*llx.Primitive{
			"token":   llx.StringPrimitive("t"),
			"filters": filters,
		},
	})
	require.NoError(t, err)
	opts := res.Asset.Connections[0].Options
	assert.Equal(t, "prod,staging", opts["label:env"])
	assert.Equal(t, "true", opts["exclude:label:tmp"])
	assert.Equal(t, "fsn1", opts["locations"])
	assert.Equal(t, "ash", opts["exclude:locations"])
	assert.NotContains(t, opts, "tag:env", "keys the provider does not read are dropped")
	assert.NotContains(t, opts, "regions")
}
