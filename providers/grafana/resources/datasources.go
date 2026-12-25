// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/grafana/connection"
)

// grafanaDatasourceJSON mirrors one element of the /api/datasources response.
type grafanaDatasourceJSON struct {
	ID        int             `json:"id"`
	UID       string          `json:"uid"`
	OrgID     int             `json:"orgId"`
	Name      string          `json:"name"`
	Type      string          `json:"type"`
	Access    string          `json:"access"`
	URL       string          `json:"url"`
	IsDefault bool            `json:"isDefault"`
	ReadOnly  bool            `json:"readOnly"`
	BasicAuth bool            `json:"basicAuth"`
	User      string          `json:"user"`
	Database  string          `json:"database"`
	JSONData  json.RawMessage `json:"jsonData"`
}

// grafanaDatasourceDetailJSON holds the fields that only
// /api/datasources/uid/{uid} returns. The list endpoint leaves them out.
// SecureJSONFields maps a secret's name to whether it is set; the values are
// never returned. Password and BasicAuthPassword are plaintext fields that old
// Grafana versions kept on the datasource and current ones no longer have.
type grafanaDatasourceDetailJSON struct {
	BasicAuthUser     string          `json:"basicAuthUser"`
	WithCredentials   bool            `json:"withCredentials"`
	Password          string          `json:"password"`
	BasicAuthPassword string          `json:"basicAuthPassword"`
	SecureJSONFields  map[string]bool `json:"secureJsonFields"`
}

// mqlGrafanaDatasourceInternal caches the detail response, which several
// fields share.
type mqlGrafanaDatasourceInternal struct {
	detailOnce sync.Once
	detail     grafanaDatasourceDetailJSON
	detailErr  error
}

func (g *mqlGrafana) datasources() ([]any, error) {
	conn, err := grafanaConnection(g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	resp, err := conn.Get(context.Background(), "/api/datasources")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("grafana: GET /api/datasources returned status %d", resp.StatusCode)
	}

	var raw []grafanaDatasourceJSON
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("grafana: decoding /api/datasources response: %w", err)
	}

	list := make([]any, 0, len(raw))
	for _, ds := range raw {
		var jsonDataDict any
		if len(ds.JSONData) > 0 && string(ds.JSONData) != "null" {
			var parsed any
			if err := json.Unmarshal(ds.JSONData, &parsed); err != nil {
				return nil, fmt.Errorf("grafana: parsing jsonData for datasource %s: %w", ds.UID, err)
			}
			jsonDataDict, err = convert.JsonToDict(parsed)
			if err != nil {
				return nil, fmt.Errorf("grafana: converting jsonData for datasource %s: %w", ds.UID, err)
			}
		}

		res, err := CreateResource(g.MqlRuntime, "grafana.datasource", map[string]*llx.RawData{
			"id":        llx.IntData(int64(ds.ID)),
			"uid":       llx.StringData(ds.UID),
			"orgId":     llx.IntData(int64(ds.OrgID)),
			"name":      llx.StringData(ds.Name),
			"type":      llx.StringData(ds.Type),
			"access":    llx.StringData(ds.Access),
			"url":       llx.StringData(ds.URL),
			"isDefault": llx.BoolData(ds.IsDefault),
			"readOnly":  llx.BoolData(ds.ReadOnly),
			"basicAuth": llx.BoolData(ds.BasicAuth),
			"user":      llx.StringData(ds.User),
			"database":  llx.StringData(ds.Database),
			"jsonData":  llx.DictData(jsonDataDict),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

func (d *mqlGrafanaDatasource) id() (string, error) {
	return "grafana-ds/" + d.Uid.Data, nil
}

// fetchDatasourceDetail issues a single /api/datasources/uid/{uid} request.
func fetchDatasourceDetail(ctx context.Context, conn *connection.GrafanaConnection, uid string) (grafanaDatasourceDetailJSON, error) {
	var detail grafanaDatasourceDetailJSON
	path := "/api/datasources/uid/" + url.PathEscape(uid)
	resp, err := conn.Get(ctx, path)
	if err != nil {
		return detail, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		return detail, forbiddenError(resp, path, "datasources:read")
	case http.StatusNotFound:
		return detail, llx.NotFound(fmt.Errorf("grafana: GET %s returned status %d", path, resp.StatusCode))
	default:
		return detail, fmt.Errorf("grafana: GET %s returned status %d", path, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&detail); err != nil {
		return detail, fmt.Errorf("grafana: decoding %s response: %w", path, err)
	}
	return detail, nil
}

func (d *mqlGrafanaDatasource) fetchDetail() (grafanaDatasourceDetailJSON, error) {
	d.detailOnce.Do(func() {
		conn, err := grafanaConnection(d.MqlRuntime)
		if err != nil {
			d.detailErr = err
			return
		}
		d.detail, d.detailErr = fetchDatasourceDetail(context.Background(), conn, d.Uid.Data)
	})
	return d.detail, d.detailErr
}

func (d *mqlGrafanaDatasource) basicAuthUser() (string, error) {
	detail, err := d.fetchDetail()
	return detail.BasicAuthUser, err
}

func (d *mqlGrafanaDatasource) withCredentials() (bool, error) {
	detail, err := d.fetchDetail()
	return detail.WithCredentials, err
}

func (d *mqlGrafanaDatasource) hasPassword() (bool, error) {
	detail, err := d.fetchDetail()
	return detail.Password != "", err
}

func (d *mqlGrafanaDatasource) hasBasicAuthPassword() (bool, error) {
	detail, err := d.fetchDetail()
	return detail.BasicAuthPassword != "", err
}

// secureJsonFields returns the names of the stored secrets, sorted for stable
// output.
func (d *mqlGrafanaDatasource) secureJsonFields() ([]any, error) {
	detail, err := d.fetchDetail()
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, name := range slices.Sorted(maps.Keys(detail.SecureJSONFields)) {
		if detail.SecureJSONFields[name] {
			out = append(out, name)
		}
	}
	return out, nil
}

// jsonDataMap returns the datasource's jsonData as a map[string]any, or nil if
// the data is missing or not an object. Used by the TLS / OAuth helpers below.
func (d *mqlGrafanaDatasource) jsonDataMap() map[string]any {
	v := d.JsonData
	if v.Error != nil || v.Data == nil {
		return nil
	}
	m, ok := v.Data.(map[string]any)
	if !ok {
		return nil
	}
	return m
}

// boolFromJsonData looks up a boolean key in jsonData. Grafana sometimes stores
// booleans as actual bools and sometimes as strings — accept both.
func boolFromJsonData(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	v, ok := m[key]
	if !ok {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(x, "true")
	}
	return false
}

func (d *mqlGrafanaDatasource) isHttps() (bool, error) {
	return strings.HasPrefix(strings.ToLower(d.Url.Data), "https://"), nil
}

func (d *mqlGrafanaDatasource) tlsSkipVerify() (bool, error) {
	return boolFromJsonData(d.jsonDataMap(), "tlsSkipVerify"), nil
}

// datasourceTLSClientAuth is true if the datasource is configured for mutual
// TLS, either via the tlsAuth flag in jsonData or by having a stored
// tlsClientCert / tlsClientKey secret listed in secureJsonFields.
func datasourceTLSClientAuth(jsonData map[string]any, secureFields []any) bool {
	if boolFromJsonData(jsonData, "tlsAuth") {
		return true
	}
	for _, f := range secureFields {
		if s, ok := f.(string); ok && (s == "tlsClientCert" || s == "tlsClientKey") {
			return true
		}
	}
	return false
}

func (d *mqlGrafanaDatasource) tlsClientAuth() (bool, error) {
	// The flag answers the question without the extra request.
	if datasourceTLSClientAuth(d.jsonDataMap(), nil) {
		return true, nil
	}
	secrets := d.GetSecureJsonFields()
	if secrets.Error != nil {
		return false, secrets.Error
	}
	return datasourceTLSClientAuth(nil, secrets.Data), nil
}

func (d *mqlGrafanaDatasource) oauthPassThru() (bool, error) {
	return boolFromJsonData(d.jsonDataMap(), "oauthPassThru"), nil
}
