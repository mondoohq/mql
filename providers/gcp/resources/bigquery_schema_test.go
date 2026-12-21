// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"cloud.google.com/go/bigquery"
	"github.com/stretchr/testify/assert"
)

func TestBigquerySchemaToDicts(t *testing.T) {
	schema := bigquery.Schema{
		{Name: "x", Type: bigquery.IntegerFieldType},
		{Name: "code", Type: bigquery.StringFieldType, Required: true, MaxLength: 10, Description: "a code"},
		{Name: "amount", Type: bigquery.NumericFieldType, Precision: 10, Scale: 2, RoundingMode: bigquery.RoundHalfEven},
		{
			Name: "tags", Type: bigquery.RecordFieldType, Repeated: true,
			PolicyTags: &bigquery.PolicyTagList{Names: []string{"projects/my-project/locations/us/taxonomies/1/policyTags/2"}},
			Schema:     bigquery.Schema{{Name: "key", Type: bigquery.StringFieldType}},
		},
	}

	assert.Equal(t, []any{
		map[string]any{"name": "x", "type": "INTEGER", "mode": "NULLABLE"},
		map[string]any{"name": "code", "type": "STRING", "mode": "REQUIRED", "maxLength": int64(10), "description": "a code"},
		map[string]any{"name": "amount", "type": "NUMERIC", "mode": "NULLABLE", "precision": int64(10), "scale": int64(2), "roundingMode": "ROUND_HALF_EVEN"},
		map[string]any{
			"name": "tags", "type": "RECORD", "mode": "REPEATED",
			"policyTags": map[string]any{"names": []any{"projects/my-project/locations/us/taxonomies/1/policyTags/2"}},
			"fields":     []any{map[string]any{"name": "key", "type": "STRING", "mode": "NULLABLE"}},
		},
	}, bigquerySchemaToDicts(schema))
}
