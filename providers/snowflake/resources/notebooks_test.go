// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/Snowflake-Labs/terraform-provider-snowflake/pkg/sdk"
	"github.com/stretchr/testify/assert"
)

func TestNotebookWarehouseNames(t *testing.T) {
	// Synthetic: separate warehouses for the queries and the notebook's code; no
	// target showed this.
	query, code := notebookWarehouseNames(sdk.Notebook{
		QueryWarehouse: new(sdk.NewAccountObjectIdentifier("QUERY_WH")),
		CodeWarehouse:  sdk.NewAccountObjectIdentifier("CODE_WH"),
	})
	assert.Equal(t, "QUERY_WH", query)
	assert.Equal(t, "CODE_WH", code)

	// Synthetic: neither warehouse is reported; no target showed this.
	query, code = notebookWarehouseNames(sdk.Notebook{})
	assert.Empty(t, query)
	assert.Empty(t, code)
}
