// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/jomei/notionapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPageParentIDs(t *testing.T) {
	tests := []struct {
		name       string
		parent     string
		wantDB     string
		wantParent string
	}{
		{
			// Synthetic: the data source parent example of Notion's Parent
			// reference, the shape of a database row under 2025-09-03.
			name:   "row of a data source",
			parent: `{"type":"data_source_id","data_source_id":"1a44be12-0953-4631-b498-9e5817518db8","database_id":"d9824bdc-8445-4327-be8b-5b47500af6ce"}`,
			wantDB: "d9824bdc-8445-4327-be8b-5b47500af6ce",
		},
		{
			// Synthetic: the database parent shape before 2025-09-03.
			name:   "row of a database",
			parent: `{"type":"database_id","database_id":"d9824bdc-8445-4327-be8b-5b47500af6ce"}`,
			wantDB: "d9824bdc-8445-4327-be8b-5b47500af6ce",
		},
		{
			// Synthetic: the page parent example of Notion's Parent reference.
			name:       "nested page",
			parent:     `{"type":"page_id","page_id":"59833787-2cf9-4fdf-8782-e53db20768a5"}`,
			wantParent: "59833787-2cf9-4fdf-8782-e53db20768a5",
		},
		{
			// Synthetic: the workspace parent example of Notion's Parent reference.
			name:   "top-level page",
			parent: `{"type":"workspace","workspace":true}`,
		},
		{
			// Synthetic: the block parent example of Notion's Parent reference.
			name:   "inline page",
			parent: `{"type":"block_id","block_id":"7d50a184-5bbe-4d90-8f29-6bec57ed817b"}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var p notionapi.Parent
			require.NoError(t, json.Unmarshal([]byte(tt.parent), &p))
			db, parent := pageParentIDs(p)
			assert.Equal(t, tt.wantDB, db)
			assert.Equal(t, tt.wantParent, parent)
		})
	}
}
