// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/jomei/notionapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a search page shaped like the data source objects in Notion's
// 2025-09-03 upgrade guide and Search reference; no live workspace was read.
// Two data sources share one multi-source database; a third belongs to a
// second database; the last is an externally synced source parented by
// another data source.
const dataSourceSearchPage = `{
  "object": "list",
  "results": [
    {
      "object": "data_source",
      "id": "bc1211ca-e3f1-4939-ae34-5260b16f627c",
      "created_time": "2021-07-08T23:50:00.000Z",
      "last_edited_time": "2021-07-08T23:50:00.000Z",
      "title": [{"type": "text", "plain_text": "Tasks"}],
      "properties": {"Name": {"id": "title", "name": "Name", "type": "title", "title": {}}},
      "parent": {"type": "database_id", "database_id": "6ee911d9-189c-4844-93e8-260c1438b6e4"},
      "database_parent": {"type": "page_id", "page_id": "98ad959b-2b6a-4774-80ee-00246fb0ea9b"},
      "in_trash": false
    },
    {
      "object": "data_source",
      "id": "a42a62ed-9b51-4b98-9dea-ea6d091bc508",
      "parent": {"type": "database_id", "database_id": "6ee911d9-189c-4844-93e8-260c1438b6e4"},
      "database_parent": {"type": "page_id", "page_id": "98ad959b-2b6a-4774-80ee-00246fb0ea9b"}
    },
    {
      "object": "data_source",
      "id": "1a44be12-0953-4631-b498-9e5817518db8",
      "parent": {"type": "database_id", "database_id": "d9824bdc-8445-4327-be8b-5b47500af6ce"},
      "database_parent": {"type": "workspace", "workspace": true}
    },
    {
      "object": "data_source",
      "id": "2f26ee68-df30-4251-aad4-8ddc420cba3d",
      "parent": {"type": "data_source_id", "data_source_id": "1a44be12-0953-4631-b498-9e5817518db8"}
    }
  ],
  "next_cursor": "cursor-2",
  "has_more": true,
  "type": "page_or_data_source",
  "page_or_data_source": {}
}`

// fakeNotionRequester answers Request from canned search pages keyed by the
// start_cursor sent ("" for the first page) and records each request body.
type fakeNotionRequester struct {
	pages  map[string]string
	err    error
	paths  []string
	bodies []map[string]any
}

func (f *fakeNotionRequester) Request(_ context.Context, method, path string, body, out any) error {
	f.paths = append(f.paths, method+" "+path)
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	decoded := map[string]any{}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return err
	}
	f.bodies = append(f.bodies, decoded)
	if f.err != nil {
		return f.err
	}
	cursor, _ := decoded["start_cursor"].(string)
	page, ok := f.pages[cursor]
	if !ok {
		return fmt.Errorf("unexpected cursor %q", cursor)
	}
	return json.Unmarshal([]byte(page), out)
}

func TestNotionDataSourceSearchRequest(t *testing.T) {
	body := notionDataSourceSearchRequest("")
	assert.Equal(t, map[string]string{"property": "object", "value": "data_source"}, body["filter"],
		"2025-09-03 rejects the filter value \"database\"")
	assert.Equal(t, 100, body["page_size"])
	assert.NotContains(t, body, "start_cursor", "the first page sends no cursor")

	assert.Equal(t, "abc", notionDataSourceSearchRequest("abc")["start_cursor"])
}

func TestSearchNotionDataSources(t *testing.T) {
	t.Run("decodes data sources and follows the cursor", func(t *testing.T) {
		fake := &fakeNotionRequester{pages: map[string]string{
			"": dataSourceSearchPage,
			// Synthetic: last page, plus a page result a mixed search could
			// return; it must be skipped.
			"cursor-2": `{"object":"list","results":[
				{"object":"data_source","id":"c0ffee00-0000-4000-8000-000000000001","parent":{"type":"database_id","database_id":"c0ffee00-0000-4000-8000-0000000000db"}},
				{"object":"page","id":"c0ffee00-0000-4000-8000-0000000000aa","parent":{"type":"workspace","workspace":true}}
			],"next_cursor":null,"has_more":false}`,
		}}
		sources, err := searchNotionDataSources(context.Background(), fake)
		require.NoError(t, err)
		require.Len(t, sources, 5)
		assert.Equal(t, []string{"POST search", "POST search"}, fake.paths)
		assert.Equal(t, "cursor-2", fake.bodies[1]["start_cursor"])

		first := sources[0]
		assert.Equal(t, "bc1211ca-e3f1-4939-ae34-5260b16f627c", first.ID)
		assert.Equal(t, "database_id", first.Parent.Type)
		assert.Equal(t, "6ee911d9-189c-4844-93e8-260c1438b6e4", first.Parent.DatabaseID)

		synced := sources[3]
		assert.Equal(t, "data_source_id", synced.Parent.Type)
		assert.Equal(t, "1a44be12-0953-4631-b498-9e5817518db8", synced.Parent.DataSourceID)
		assert.Empty(t, synced.Parent.DatabaseID)
	})

	t.Run("empty result", func(t *testing.T) {
		// Synthetic: an integration nothing was shared with.
		fake := &fakeNotionRequester{pages: map[string]string{
			"": `{"object":"list","results":[],"next_cursor":null,"has_more":false}`,
		}}
		sources, err := searchNotionDataSources(context.Background(), fake)
		require.NoError(t, err)
		assert.Empty(t, sources)
		assert.Len(t, fake.paths, 1)
	})

	t.Run("error is returned", func(t *testing.T) {
		// Synthetic: the 400 Notion gives an unknown filter value.
		apiErr := &notionapi.Error{Status: http.StatusBadRequest, Code: "validation_error"}
		fake := &fakeNotionRequester{err: apiErr}
		_, err := searchNotionDataSources(context.Background(), fake)
		assert.ErrorIs(t, err, apiErr)
	})
}

func TestDataSourceDatabaseIDs(t *testing.T) {
	var resp notionDataSourceSearchResponse
	require.NoError(t, json.Unmarshal([]byte(dataSourceSearchPage), &resp))

	assert.Equal(t, []string{
		"6ee911d9-189c-4844-93e8-260c1438b6e4", // two data sources, listed once
		"d9824bdc-8445-4327-be8b-5b47500af6ce",
	}, dataSourceDatabaseIDs(resp.Results), "the synced source parented by a data source names no database")

	assert.Empty(t, dataSourceDatabaseIDs(nil))
	// Synthetic: a partial data source object without a parent.
	assert.Empty(t, dataSourceDatabaseIDs([]notionDataSource{{Object: "data_source", ID: "x"}}))
}

func TestDatabaseDecodes20250903Shape(t *testing.T) {
	// Synthetic: GET /v1/databases/{id} under 2025-09-03 as Notion's upgrade
	// guide and Database reference show it. The properties moved to the data
	// sources; the SDK's Database must still decode what the resource reads.
	body := `{
	  "object": "database",
	  "id": "6ee911d9-189c-4844-93e8-260c1438b6e4",
	  "title": [{"type": "text", "plain_text": "Task Tracker"}],
	  "parent": {"type": "page_id", "page_id": "255104cd-477e-808c-b279-d39ab803a7d2"},
	  "is_inline": false,
	  "in_trash": false,
	  "archived": false,
	  "created_time": "2025-08-07T10:11:07.504-07:00",
	  "last_edited_time": "2025-08-10T15:53:11.386-07:00",
	  "data_sources": [
	    {"id": "bc1211ca-e3f1-4939-ae34-5260b16f627c", "name": "Tasks"},
	    {"id": "a42a62ed-9b51-4b98-9dea-ea6d091bc508", "name": "Bugs"}
	  ],
	  "url": "https://app.notion.com/p/6ee911d9189c484493e8260c1438b6e4",
	  "public_url": "https://example.notion.site/6ee911d9189c484493e8260c1438b6e4",
	  "icon": null,
	  "cover": null
	}`
	var db notionapi.Database
	require.NoError(t, json.Unmarshal([]byte(body), &db))
	assert.Equal(t, "Task Tracker", richTextToString(db.Title))
	assert.Equal(t, notionapi.ParentTypePageID, db.Parent.Type)
	assert.Equal(t, notionapi.PageID("255104cd-477e-808c-b279-d39ab803a7d2"), db.Parent.PageID)
	assert.Equal(t, "https://app.notion.com/p/6ee911d9189c484493e8260c1438b6e4", db.URL)
	assert.Equal(t, "https://example.notion.site/6ee911d9189c484493e8260c1438b6e4", db.PublicURL)
	assert.Equal(t, 2025, db.CreatedTime.Year())
}

func TestIsNotionNotReadable(t *testing.T) {
	// Synthetic: the error bodies Notion documents for each status.
	assert.True(t, isNotionNotReadable(&notionapi.Error{Status: http.StatusNotFound, Code: "object_not_found"}))
	assert.True(t, isNotionNotReadable(fmt.Errorf("get: %w", &notionapi.Error{Status: http.StatusForbidden, Code: "restricted_resource"})))
	assert.False(t, isNotionNotReadable(&notionapi.Error{Status: http.StatusUnauthorized, Code: "unauthorized"}))
	assert.False(t, isNotionNotReadable(&notionapi.Error{Status: http.StatusTooManyRequests, Code: "rate_limited"}))
	assert.False(t, isNotionNotReadable(errors.New("connection refused")))
}
