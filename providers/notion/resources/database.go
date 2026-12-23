// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"

	"github.com/cockroachdb/errors"
	"github.com/jomei/notionapi"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/notion/connection"
)

type mqlNotionDatabaseInternal struct {
	cacheParentPageId string
}

// id provides a defense-in-depth cache key fallback: mqlNotionDatabaseFromAPI
// already sets "__id" explicitly on every CreateResource call, but should a
// future call site create a notion.database without it, this keeps distinct
// databases from collapsing onto a single cache entry instead of silently
// colliding. It returns the bare database UUID to match the "__id" set by
// mqlNotionDatabaseFromAPI, so both paths resolve to the same cache entry.
func (r *mqlNotionDatabase) id() (string, error) {
	return r.Id.Data, nil
}

// databases lists the databases visible to this integration.
//
// Since API version 2025-09-03 search returns data sources, the tables that
// live under a database, not databases: a database with several data
// sources shows up once per source. The walk collects the distinct parent
// databases of the data sources and reads each one, since only the database
// carries its url, publicUrl and parent.
func (r *mqlNotion) databases() ([]any, error) {
	conn := r.conn()
	sources, err := searchNotionDataSources(context.Background(), conn)
	if err != nil {
		return nil, err
	}

	ids := dataSourceDatabaseIDs(sources)
	res := make([]any, 0, len(ids))
	for _, id := range ids {
		db, err := conn.Client().Database.Get(context.Background(), notionapi.DatabaseID(id))
		if err != nil {
			// One database the token can see a data source of but cannot
			// read is a partial result, not a reason to drop every other
			// database.
			if isNotionNotReadable(err) {
				log.Warn().Err(err).Str("database", id).
					Msg("notion> cannot read the database of a shared data source, skipping it")
				continue
			}
			return nil, err
		}
		mqlDb, err := mqlNotionDatabaseFromAPI(r.MqlRuntime, db)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlDb)
	}
	return res, nil
}

// notionRequester sends one raw call to Notion's REST API. The connection
// implements it; tests swap in a fake.
type notionRequester interface {
	Request(ctx context.Context, method, path string, body, out any) error
}

// notionParent is the parent object of a 2025-09-03 data source or page.
// The community SDK's Parent has no data_source_id.
type notionParent struct {
	Type         string `json:"type"`
	DatabaseID   string `json:"database_id,omitempty"`
	DataSourceID string `json:"data_source_id,omitempty"`
	PageID       string `json:"page_id,omitempty"`
	BlockID      string `json:"block_id,omitempty"`
	Workspace    bool   `json:"workspace,omitempty"`
}

// notionDataSource is the part of a data source object, as search returns
// it under API version 2025-09-03, that the databases walk needs.
type notionDataSource struct {
	Object string       `json:"object"`
	ID     string       `json:"id"`
	Parent notionParent `json:"parent"`
}

// notionDataSourceSearchResponse is one page of POST /v1/search filtered to
// data sources.
type notionDataSourceSearchResponse struct {
	Results    []notionDataSource `json:"results"`
	HasMore    bool               `json:"has_more"`
	NextCursor *string            `json:"next_cursor"`
}

// notionSearchFilterDataSource is the search filter value that selects data
// sources. API version 2025-09-03 rejects the older "database".
const notionSearchFilterDataSource = "data_source"

// notionDataSourceSearchRequest builds the body of one search call.
func notionDataSourceSearchRequest(cursor notionapi.Cursor) map[string]any {
	body := map[string]any{
		"filter":    map[string]string{"property": "object", "value": notionSearchFilterDataSource},
		"page_size": 100,
	}
	if cursor != "" {
		body["start_cursor"] = string(cursor)
	}
	return body
}

// searchNotionDataSources paginates POST /v1/search filtered to data
// sources, following start_cursor/has_more/next_cursor to completion.
// Notion has no "list all data sources" endpoint; search is the only way to
// enumerate what this integration was given access to. This is a raw call
// because the community SDK cannot decode data source results.
func searchNotionDataSources(ctx context.Context, client notionRequester) ([]notionDataSource, error) {
	return walkCursor(func(cursor notionapi.Cursor) ([]notionDataSource, notionapi.Cursor, bool, error) {
		var resp notionDataSourceSearchResponse
		if err := client.Request(ctx, http.MethodPost, "search", notionDataSourceSearchRequest(cursor), &resp); err != nil {
			return nil, "", false, err
		}
		page := make([]notionDataSource, 0, len(resp.Results))
		for _, ds := range resp.Results {
			if ds.Object != notionSearchFilterDataSource {
				continue
			}
			page = append(page, ds)
		}
		next := notionapi.Cursor("")
		if resp.NextCursor != nil {
			next = notionapi.Cursor(*resp.NextCursor)
		}
		return page, next, resp.HasMore, nil
	})
}

// dataSourceDatabaseIDs returns the distinct databases the data sources
// belong to, in the order search returned them. A data source whose parent
// is not a database (an externally synced source parented by another data
// source, or a partial object without a parent) names no database and is
// left out.
func dataSourceDatabaseIDs(sources []notionDataSource) []string {
	seen := map[string]struct{}{}
	ids := []string{}
	for _, ds := range sources {
		if ds.Parent.Type != "database_id" || ds.Parent.DatabaseID == "" {
			continue
		}
		if _, ok := seen[ds.Parent.DatabaseID]; ok {
			continue
		}
		seen[ds.Parent.DatabaseID] = struct{}{}
		ids = append(ids, ds.Parent.DatabaseID)
	}
	return ids
}

// isNotionNotReadable reports whether Notion refused to return one object
// this token found through search: 404 object_not_found, or 403
// restricted_resource.
func isNotionNotReadable(err error) bool {
	var apiErr *notionapi.Error
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.Status == http.StatusNotFound || isRestrictedResource(err)
}

// mqlNotionDatabaseFromAPI maps a single *notionapi.Database to its MQL
// resource. Used both by the databases() lister and initNotionDatabase's
// lazy lookup.
func mqlNotionDatabaseFromAPI(runtime *plugin.Runtime, db *notionapi.Database) (*mqlNotionDatabase, error) {
	res, err := CreateResource(runtime, "notion.database", map[string]*llx.RawData{
		"__id":           llx.StringData(string(db.ID)),
		"id":             llx.StringData(string(db.ID)),
		"title":          llx.StringData(richTextToString(db.Title)),
		"url":            llx.StringData(db.URL),
		"publicUrl":      llx.StringData(db.PublicURL),
		"createdTime":    llx.TimeData(db.CreatedTime),
		"lastEditedTime": llx.TimeData(db.LastEditedTime),
		"archived":       llx.BoolData(db.Archived),
	})
	if err != nil {
		return nil, err
	}

	mqlDb := res.(*mqlNotionDatabase)
	if db.Parent.Type == notionapi.ParentTypePageID {
		mqlDb.cacheParentPageId = string(db.Parent.PageID)
	}
	return mqlDb, nil
}

// initNotionDatabase resolves a database by id on demand.
func initNotionDatabase(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// fast path: the caller already provided a fully populated resource
	if len(args) > 2 {
		return args, nil, nil
	}

	idRaw, ok := args["id"]
	if !ok {
		return nil, nil, errors.New("notion.database requires an id")
	}
	id, ok := idRaw.Value.(string)
	if !ok || id == "" {
		return nil, nil, errors.New("notion.database requires a valid id")
	}

	conn := runtime.Connection.(*connection.NotionConnection)
	db, err := conn.Client().Database.Get(context.Background(), notionapi.DatabaseID(id))
	if err != nil {
		return nil, nil, errors.Wrapf(err, "notion.database with id %q not found", id)
	}

	res, err := mqlNotionDatabaseFromAPI(runtime, db)
	if err != nil {
		return nil, nil, err
	}
	return nil, res, nil
}

// isPubliclyShared reports whether the database has been published to the
// web through Notion Sites and is reachable without a Notion account.
func (d *mqlNotionDatabase) isPubliclyShared() (bool, error) {
	return d.PublicUrl.Data != "", nil
}

// parentPage resolves the page this database is nested under, when there is
// one. A database can otherwise sit directly under the workspace or a block,
// in which case this stays null.
func (d *mqlNotionDatabase) parentPage() (*mqlNotionPage, error) {
	if d.cacheParentPageId == "" {
		d.ParentPage.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	parent, err := pageByID(d.MqlRuntime, d.cacheParentPageId)
	if err != nil {
		return nil, err
	}
	if parent == nil {
		// Not among the pages shared with this integration; see
		// notion.page's parentDatabase for why this is null, not an error.
		d.ParentPage.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return parent, nil
}
