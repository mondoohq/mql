// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/d1"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/cloudflare/connection"
)

// d1DatabaseArgs maps a D1 database list entry onto resource fields.
func d1DatabaseArgs(accountID string, rec d1.DatabaseListResponse) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":         llx.StringData("cloudflare.d1.database@" + accountID + "/" + rec.UUID),
		"id":           llx.StringData(rec.UUID),
		"name":         llx.StringData(rec.Name),
		"version":      llx.StringData(rec.Version),
		"jurisdiction": stringOrNil(string(rec.Jurisdiction), rec.JSON.Jurisdiction.IsNull() || rec.Jurisdiction == ""),
		"fileSize":     floatIntOrNil(rec.FileSize, rec.JSON.FileSize.IsNull()),
		"createdAt":    timeOrNil(rec.CreatedAt),
	}
}

// floatIntOrNil converts a whole number the API types as a JSON number into
// int data, null when the API omitted it.
func floatIntOrNil(v float64, absent bool) *llx.RawData {
	if absent {
		return llx.NilData
	}
	return llx.IntData(int64(v))
}

func (c *mqlCloudflareAccount) d1Databases() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	result := []any{}
	seen := map[string]struct{}{}
	iter := conn.Cf.D1.Database.ListAutoPaging(context.TODO(), d1.DatabaseListParams{
		AccountID: cloudflare.F(c.Id.Data),
	})
	for iter.Next() {
		rec := iter.Current()
		// The pager asks for page+1 until a page comes back empty, so a page
		// that repeats ends the walk instead of looping forever.
		if _, dup := seen[rec.UUID]; dup {
			break
		}
		seen[rec.UUID] = struct{}{}

		res, err := CreateResource(c.MqlRuntime, ResourceCloudflareD1Database, d1DatabaseArgs(c.Id.Data, rec))
		if err != nil {
			return nil, err
		}
		result = append(result, res)
	}
	if err := iter.Err(); err != nil {
		return degradedList(err)
	}
	return result, nil
}
