// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/mqlr/lrcore"
)

func TestSanitizeComments(t *testing.T) {
	comments := []lrcore.CommentToken{
		{Text: ""},
		{Text: "// "},
		{Text: "// normal comment"},
		{Text: "// normal comment | delimiter"},
		{Text: `// normal comment \| pre-escaped delimiter`},
	}
	expected := []string{
		"",
		"",
		"normal comment",
		`normal comment \| delimiter`,
		`normal comment \| pre-escaped delimiter`,
	}

	actual := sanitizeComments(comments)
	assert.ElementsMatch(t, expected, actual)
}

// Synthetic: the resource page of an identity resource names its kind and
// gives each field's role; no target showed this. A page without an identity
// keeps its four columns, so every other page renders as before.
func TestRenderResourcePageIdentity(t *testing.T) {
	res, err := lrcore.Parse(`
option provider = "x"

// User account
x.user @identity("human") {
  // User ID
  id @identity_field("id") string
  // Notes
  notes string
}

// Bucket
x.bucket {
  // Bucket name
  name string
}
`)
	require.NoError(t, err)
	schema, err := lrcore.Schema(res)
	require.NoError(t, err)

	r := &lrSchemaRenderer{resourceHrefMap: map[string]bool{}}
	pages := map[string]string{}
	for _, resource := range res.Resources {
		pages[resource.ID] = r.renderResourcePage(resource, schema)
	}

	user := pages["x.user"]
	assert.Contains(t, user, "**Identity**: human\n")
	assert.Contains(t, user, "IDENTITY ROLE")
	assert.Regexp(t, `\|\s*id\s*\|[^\n]*\|\s*id\s*\|`, user, "the id field's row ends in its role")

	bucket := pages["x.bucket"]
	assert.NotContains(t, bucket, "**Identity**")
	assert.NotContains(t, bucket, "IDENTITY ROLE")
}
