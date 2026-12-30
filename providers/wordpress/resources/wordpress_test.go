// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/mqlr/lrcore"
	"go.mondoo.com/mql/providers/wordpress/connection"
)

// TestFieldNamesMatchSchema keeps connection.FieldNames in step with
// wordpress.lr: every data field of every resource must be listed, so a field
// added to the schema gets a value or an error on a live query instead of
// being empty. Fields that return resources (plugins(), themes()) are not data
// fields and are not listed.
func TestFieldNamesMatchSchema(t *testing.T) {
	// The schema is built from wordpress.lr itself, so the test needs no
	// generated file.
	raw, err := os.ReadFile("wordpress.lr")
	require.NoError(t, err)
	ast, err := lrcore.Parse(string(raw))
	require.NoError(t, err)
	schema, err := lrcore.Schema(ast)
	require.NoError(t, err)
	require.NotEmpty(t, schema.Resources)

	for name, res := range schema.Resources {
		var want []string
		for field, f := range res.Fields {
			// "\x1b" starts a resource type, also inside a list.
			if strings.Contains(f.Type, "\x1b") {
				continue
			}
			want = append(want, field)
		}
		got := slices.Clone(connection.FieldNames(name))
		slices.Sort(want)
		slices.Sort(got)
		assert.Equal(t, want, got, "connection.FieldNames(%q) does not match the data fields in wordpress.lr", name)
	}
	for _, name := range []string{ResourceWordpress, ResourceWordpressPlugin, ResourceWordpressTheme} {
		assert.NotEmpty(t, connection.FieldNames(name), "connection.FieldNames(%q) is empty", name)
		_, ok := schema.Resources[name]
		assert.True(t, ok, "%q is not a resource in wordpress.lr", name)
	}
}

// Synthetic: without an address and without a recording, every field says to
// give one.
func TestNoSite(t *testing.T) {
	args := fill(ResourceWordpress, nil, nil)
	for _, name := range connection.FieldNames(ResourceWordpress) {
		assert.ErrorIs(t, args[name].Error, errNoSite, name)
	}
}
