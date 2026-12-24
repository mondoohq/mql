// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRecordedFieldsMatchSchema keeps recordedFields in step with
// wordpress.lr: every data field of every resource must be listed, so a field
// added to the schema says "recorded only" on a live query instead of being
// empty. Fields that return a resource (config(), php(), ...) are not data
// fields and are not listed.
func TestRecordedFieldsMatchSchema(t *testing.T) {
	raw, err := os.ReadFile("wordpress.resources.json")
	require.NoError(t, err)
	var schema struct {
		Resources map[string]struct {
			Fields map[string]struct {
				Type string `json:"type"`
			} `json:"fields"`
		} `json:"resources"`
	}
	require.NoError(t, json.Unmarshal(raw, &schema))
	require.NotEmpty(t, schema.Resources)

	for name, res := range schema.Resources {
		var want []string
		for field, f := range res.Fields {
			// "\x1b" starts a resource type.
			if strings.HasPrefix(f.Type, "\x1b") {
				continue
			}
			want = append(want, field)
		}
		got := slices.Clone(recordedFields[name])
		slices.Sort(want)
		slices.Sort(got)
		assert.Equal(t, want, got, "recordedFields[%q] does not match the data fields in wordpress.lr", name)
	}
	for name := range recordedFields {
		_, ok := schema.Resources[name]
		assert.True(t, ok, "recordedFields names %q, which is not a resource in wordpress.lr", name)
	}
}
