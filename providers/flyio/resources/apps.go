// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"net/url"
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/flyio/connection"
)

// appRecord is an App from the Machines API (GET /v1/apps).
type appRecord struct {
	ID                string `json:"id"`
	InternalNumericID int64  `json:"internal_numeric_id"`
	Name              string `json:"name"`
	Status            string `json:"status"`
	MachineCount      int64  `json:"machine_count"`
	VolumeCount       int64  `json:"volume_count"`
	Network           string `json:"network"`
	NetworkCIDR       string `json:"network_cidr"`
	Organization      *struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	} `json:"organization"`
}

func fetchApps(ctx context.Context, conn *connection.FlyioConnection) ([]appRecord, error) {
	q := url.Values{}
	q.Set("org_slug", conn.Org())
	q.Set("limit", "1000")
	return connection.GetBodyPaged[appRecord](ctx, conn, "/v1/apps", q, "apps")
}

// appIndex holds the organization's apps, built once per connection, with
// lookups for the references from machines, volumes, IP addresses and tokens.
type appIndex struct {
	list   []*mqlFlyioApp
	byName map[string]*mqlFlyioApp
	// byRef matches the id a token profile names. Fly has used the app's id,
	// its name and its numeric id there, so all three are keys.
	byRef map[string]*mqlFlyioApp
}

func loadApps(runtime *plugin.Runtime) (*appIndex, error) {
	conn := flyConn(runtime)
	return connection.Memoized(conn, "apps", func() (*appIndex, error) {
		recs, err := fetchApps(context.Background(), conn)
		if err != nil {
			return nil, connection.Classify(err)
		}
		return buildAppIndex(runtime, recs)
	})
}

func buildAppIndex(runtime *plugin.Runtime, recs []appRecord) (*appIndex, error) {
	idx := &appIndex{
		list:   make([]*mqlFlyioApp, 0, len(recs)),
		byName: make(map[string]*mqlFlyioApp, len(recs)),
		byRef:  make(map[string]*mqlFlyioApp, len(recs)),
	}
	for _, rec := range recs {
		app, err := newApp(runtime, rec)
		if err != nil {
			return nil, err
		}
		idx.list = append(idx.list, app)
		idx.byName[rec.Name] = app
		// The name is a key only where it is not another app's id.
		if rec.ID != "" {
			idx.byRef[rec.ID] = app
		}
		if rec.InternalNumericID != 0 {
			idx.byRef[strconv.FormatInt(rec.InternalNumericID, 10)] = app
		}
	}
	for _, rec := range recs {
		if _, taken := idx.byRef[rec.Name]; !taken {
			idx.byRef[rec.Name] = idx.byName[rec.Name]
		}
	}
	return idx, nil
}

func newApp(runtime *plugin.Runtime, rec appRecord) (*mqlFlyioApp, error) {
	res, err := CreateResource(runtime, "flyio.app", map[string]*llx.RawData{
		"__id":         llx.StringData("flyio.app/" + rec.ID),
		"id":           llx.StringData(rec.ID),
		"name":         llx.StringData(rec.Name),
		"status":       llx.StringData(rec.Status),
		"network":      llx.StringData(rec.Network),
		"networkCidr":  llx.StringData(rec.NetworkCIDR),
		"machineCount": llx.IntData(rec.MachineCount),
		"volumeCount":  llx.IntData(rec.VolumeCount),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlFlyioApp), nil
}

func listApps(runtime *plugin.Runtime) ([]any, error) {
	idx, err := loadApps(runtime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(idx.list))
	for _, app := range idx.list {
		out = append(out, app)
	}
	return out, nil
}

// appByName resolves an app from the organization's cached app list, so a
// reference from a machine, volume or IP address costs no API call.
func appByName(runtime *plugin.Runtime, name string) (*mqlFlyioApp, error) {
	idx, err := loadApps(runtime)
	if err != nil {
		return nil, err
	}
	if app, ok := idx.byName[name]; ok {
		return app, nil
	}
	return nil, fmt.Errorf("fly.io app %q not found in organization %q", name, flyConn(runtime).Org())
}

func (a *mqlFlyioApp) organization() (*mqlFlyioOrganization, error) {
	return getOrganization(a.MqlRuntime)
}

func appPath(name string, suffix string) string {
	return "/v1/apps/" + url.PathEscape(name) + suffix
}

// --- secrets ---------------------------------------------------------------

// appSecretRecord is the metadata of an app secret. It has no value field, and
// the request never sets show_secrets, so a value cannot be decoded.
type appSecretRecord struct {
	Name      string `json:"name"`
	Digest    string `json:"digest"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

func (a *mqlFlyioApp) secrets() ([]any, error) {
	conn := flyConn(a.MqlRuntime)
	var body struct {
		Secrets []appSecretRecord `json:"secrets"`
	}
	if err := conn.Get(context.Background(), appPath(a.Name.Data, "/secrets"), nil, &body); err != nil {
		return nil, connection.Classify(err)
	}
	out := make([]any, 0, len(body.Secrets))
	for _, rec := range body.Secrets {
		res, err := CreateResource(a.MqlRuntime, "flyio.app.secret", map[string]*llx.RawData{
			"__id":      llx.StringData("flyio.app.secret/" + a.Id.Data + "/" + rec.Name),
			"name":      llx.StringData(rec.Name),
			"digest":    llx.StringData(rec.Digest),
			"createdAt": llx.TimeDataPtr(parseTime(rec.CreatedAt)),
			"updatedAt": llx.TimeDataPtr(parseTime(rec.UpdatedAt)),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// --- tokens ----------------------------------------------------------------

func (a *mqlFlyioApp) tokens() ([]any, error) {
	conn := flyConn(a.MqlRuntime)
	name := a.Name.Data
	// The tokens are read apart from the app's network query: a token that may
	// read the app's addresses and certificates is often refused its tokens,
	// and a GraphQL refusal fails the whole query it is part of.
	recs, err := connection.GraphQLPaged(context.Background(), conn, appTokensQuery, map[string]any{"name": name},
		func(d *struct {
			App *struct {
				LimitedAccessTokens tokenConnection `json:"limitedAccessTokens"`
			} `json:"app"`
		}) ([]tokenRecord, *connection.PageInfo, error) {
			if d.App == nil {
				return nil, nil, fmt.Errorf("fly.io app %q not found", name)
			}
			return d.App.LimitedAccessTokens.Nodes, &d.App.LimitedAccessTokens.PageInfo, nil
		})
	if err != nil {
		return nil, connection.Classify(err)
	}
	toks, err := newTokens(a.MqlRuntime, recs)
	if err != nil {
		return nil, err
	}
	return tokensToAny(toks), nil
}
