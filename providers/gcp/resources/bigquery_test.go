// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"cloud.google.com/go/bigquery"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/gcp/connection"
)

func TestAccessEntryCondition(t *testing.T) {
	// Synthetic: one principal holding a role unconditionally and under two
	// different conditions.
	plain := &bigquery.AccessEntry{Role: bigquery.ReaderRole, EntityType: bigquery.UserEmailEntity, Entity: "a@example.com"}
	until := &bigquery.AccessEntry{Role: bigquery.ReaderRole, EntityType: bigquery.UserEmailEntity, Entity: "a@example.com", Condition: &bigquery.Expr{
		Title: "until 2030", Expression: `request.time < timestamp("2030-01-01T00:00:00Z")`, Description: "temporary",
	}}
	other := &bigquery.AccessEntry{Role: bigquery.ReaderRole, EntityType: bigquery.UserEmailEntity, Entity: "a@example.com", Condition: &bigquery.Expr{
		Title: "until 2030", Expression: `request.time < timestamp("2031-01-01T00:00:00Z")`,
	}}

	title, expression, description := accessEntryCondition(until)
	assert.Equal(t, "until 2030", title)
	assert.Equal(t, `request.time < timestamp("2030-01-01T00:00:00Z")`, expression)
	assert.Equal(t, "temporary", description)

	title, expression, description = accessEntryCondition(plain)
	assert.Empty(t, title+expression+description)

	assert.Equal(t, "a@example.com", accessEntryKey(plain))
	assert.NotEqual(t, accessEntryKey(plain), accessEntryKey(until))
	assert.NotEqual(t, accessEntryKey(until), accessEntryKey(other))
}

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

// Synthetic: three datasets. One may be read, one is refused, one was deleted
// after it was listed.
func TestBigqueryDatasetsKeepsGoingPastARefusedDataset(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })

	service := func(t *testing.T) (*testEnv, *mqlGcpProjectBigqueryService) {
		env := setupTestEnv(t, []string{"https://www.googleapis.com/auth/bigquery"})
		serve := func(path string, status int, body string) {
			env.Mux.HandleFunc("/bigquery/v2/projects/"+testProjectId+path, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(body))
			})
		}
		ref := func(id string) string {
			return `{"datasetReference":{"projectId":"` + testProjectId + `","datasetId":"` + id + `"}}`
		}
		serve("/datasets", 200, `{"datasets":[`+ref("finance")+`,`+ref("gone")+`,`+ref("orders")+`]}`)
		serve("/datasets/finance", 403, `{"error":{"code":403,"message":"Access Denied: Dataset"}}`)
		serve("/datasets/gone", 404, `{"error":{"code":404,"message":"Not found: Dataset"}}`)
		serve("/datasets/orders", 200, `{"datasetReference":{"projectId":"`+testProjectId+`","datasetId":"orders"},"location":"US","access":[{"role":"READER","specialGroup":"allAuthenticatedUsers"}]}`)
		obj, err := CreateResource(env.Runtime, "gcp.project.bigqueryService", map[string]*llx.RawData{"projectId": llx.StringData(testProjectId)})
		require.NoError(t, err)
		svc := obj.(*mqlGcpProjectBigqueryService)
		svc.recordEnabled(true)
		return env, svc
	}

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
	env, svc := service(t)
	datasets := svc.GetDatasets()
	require.NoError(t, datasets.Error)
	require.Len(t, datasets.Data, 2)

	refused := datasets.Data[0].(*mqlGcpProjectBigqueryServiceDataset)
	assert.Equal(t, "finance", refused.Id.Data)
	assert.True(t, refused.Location.IsNull())
	public := refused.GetPublic()
	require.NoError(t, public.Error)
	assert.True(t, public.IsNull(), "an unread access list is not a private dataset")

	read := datasets.Data[1].(*mqlGcpProjectBigqueryServiceDataset)
	assert.Equal(t, "US", read.Location.Data)
	assert.True(t, read.GetPublic().Data)

	// The asset of a refused dataset still resolves: it has no location to
	// compare.
	for _, id := range []string{"finance", "orders"} {
		setTestAsset(t, env, connection.NewResourcePlatformID("bigquery", testProjectId, "US", "dataset", id))
		_, res, err := initGcpProjectBigqueryServiceDataset(env.Runtime, map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, id, res.(*mqlGcpProjectBigqueryServiceDataset).Id.Data)
	}

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	_, svc = service(t)
	datasets = svc.GetDatasets()
	require.NoError(t, datasets.Error)
	require.Len(t, datasets.Data, 2)
	refused = datasets.Data[0].(*mqlGcpProjectBigqueryServiceDataset)
	assert.ErrorIs(t, refused.GetAccess().Error, llx.ErrForbidden)
	assert.ErrorIs(t, refused.GetPublic().Error, llx.ErrForbidden)
	assert.ErrorIs(t, refused.GetKmsKey().Error, llx.ErrForbidden)
}
