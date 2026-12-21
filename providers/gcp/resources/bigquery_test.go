// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"cloud.google.com/go/bigquery"
	"github.com/stretchr/testify/assert"
)

func TestBigquerySchemaToDicts(t *testing.T) {
	// Measured: empty table created with `bq mk --table ... x:INTEGER,code:STRING`,
	// 2026-12-21; `bq show` printed {"name":"x","type":"INTEGER"} and the
	// provider returned these keys.
	assert.Equal(t, []any{
		map[string]any{"name": "x", "type": "INTEGER", "mode": "NULLABLE"},
		map[string]any{"name": "code", "type": "STRING", "mode": "NULLABLE"},
	}, bigquerySchemaToDicts(bigquery.Schema{
		{Name: "x", Type: bigquery.IntegerFieldType},
		{Name: "code", Type: bigquery.StringFieldType},
	}))

	// Synthetic: every optional key, required and repeated modes, and nested
	// fields; no target showed this.
	schema := bigquery.Schema{
		{Name: "code", Type: bigquery.StringFieldType, Required: true, MaxLength: 10, Description: "a code", Collation: "und:ci", DefaultValueExpression: "'none'"},
		{Name: "amount", Type: bigquery.NumericFieldType, Precision: 10, Scale: 2, RoundingMode: bigquery.RoundHalfEven},
		{Name: "at", Type: bigquery.TimestampFieldType, TimestampPrecision: 12},
		{Name: "window", Type: bigquery.RangeFieldType, RangeElementType: &bigquery.RangeElementType{Type: bigquery.DateFieldType}},
		{
			Name: "tags", Type: bigquery.RecordFieldType, Repeated: true,
			PolicyTags: &bigquery.PolicyTagList{Names: []string{"projects/my-project/locations/us/taxonomies/1/policyTags/2"}},
			Schema:     bigquery.Schema{{Name: "key", Type: bigquery.StringFieldType}},
		},
		nil,
	}
	assert.Equal(t, []any{
		map[string]any{"name": "code", "type": "STRING", "mode": "REQUIRED", "maxLength": int64(10), "description": "a code", "collation": "und:ci", "defaultValueExpression": "'none'"},
		map[string]any{"name": "amount", "type": "NUMERIC", "mode": "NULLABLE", "precision": int64(10), "scale": int64(2), "roundingMode": "ROUND_HALF_EVEN"},
		map[string]any{"name": "at", "type": "TIMESTAMP", "mode": "NULLABLE", "timestampPrecision": int64(12)},
		map[string]any{"name": "window", "type": "RANGE", "mode": "NULLABLE", "rangeElementType": map[string]any{"type": "DATE"}},
		map[string]any{
			"name": "tags", "type": "RECORD", "mode": "REPEATED",
			"policyTags": map[string]any{"names": []any{"projects/my-project/locations/us/taxonomies/1/policyTags/2"}},
			"fields":     []any{map[string]any{"name": "key", "type": "STRING", "mode": "NULLABLE"}},
		},
	}, bigquerySchemaToDicts(schema))

	// Synthetic: a table without a schema.
	assert.Equal(t, []any{}, bigquerySchemaToDicts(nil))
}
