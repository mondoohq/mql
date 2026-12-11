// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/databricks/databricks-sdk-go/service/catalog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: GetSchema responses shaped after the SchemaInfo struct tags; no
// workspace was scanned.
func TestSchemaSecretStorage(t *testing.T) {
	decode := func(body string) *catalog.SchemaInfo {
		var s catalog.SchemaInfo
		require.NoError(t, json.Unmarshal([]byte(body), &s))
		return &s
	}

	storageType, conn := schemaSecretStorage(decode(`{"full_name":"main.app","secret_storage":{"storage_type":"STORAGE_TYPE_EXTERNAL","connection_name":"aws-secrets"}}`))
	assert.Equal(t, "STORAGE_TYPE_EXTERNAL", storageType)
	assert.Equal(t, "aws-secrets", conn)

	storageType, conn = schemaSecretStorage(decode(`{"full_name":"main.app","secret_storage":{"storage_type":"STORAGE_TYPE_MANAGED"}}`))
	assert.Equal(t, "STORAGE_TYPE_MANAGED", storageType)
	assert.Equal(t, "", conn)

	storageType, conn = schemaSecretStorage(decode(`{"full_name":"main.app"}`))
	assert.Equal(t, "", storageType, "an implicit managed default records no selection")
	assert.Equal(t, "", conn)

	storageType, conn = schemaSecretStorage(nil)
	assert.Equal(t, "", storageType)
	assert.Equal(t, "", conn)
}

// Synthetic: two connections; no workspace was scanned.
func TestFindConnection(t *testing.T) {
	runtime := newTablesTestRuntime()
	var conns []any
	for _, name := range []string{"aws-secrets", "snowflake-prod"} {
		res, err := CreateResource(runtime, "databricks.connection", map[string]*llx.RawData{
			"__id": llx.StringData("databricks.connection/" + name),
			"name": llx.StringData(name),
		})
		require.NoError(t, err)
		conns = append(conns, res)
	}

	got := findConnection(conns, "AWS-Secrets")
	require.NotNil(t, got, "names compare without case")
	assert.Equal(t, "aws-secrets", got.Name.Data)
	assert.Nil(t, findConnection(conns, "gcp-secrets"))
}
