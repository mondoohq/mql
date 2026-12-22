// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// grafanaRoleJSON mirrors one element of /api/access-control/roles. Permissions
// are only part of the single-role response, /api/access-control/roles/{uid}.
type grafanaRoleJSON struct {
	UID         string                  `json:"uid"`
	Name        string                  `json:"name"`
	DisplayName string                  `json:"displayName"`
	Description string                  `json:"description"`
	Group       string                  `json:"group"`
	Global      bool                    `json:"global"`
	Hidden      bool                    `json:"hidden"`
	Version     int                     `json:"version"`
	Permissions []grafanaRolePermission `json:"permissions"`
	Created     string                  `json:"created"`
	Updated     string                  `json:"updated"`
}

type grafanaRolePermission struct {
	Action string `json:"action"`
	Scope  string `json:"scope"`
}

// roles queries /api/access-control/roles, which is RBAC-enabled. The endpoint
// is only available on Grafana Enterprise/Cloud. On unsupported instances (404)
// an empty list is returned. A 403 is a refusal; without structured errors it
// returns the empty list as before.
func (g *mqlGrafana) roles() ([]any, error) {
	conn, err := grafanaConnection(g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	resp, err := conn.Get(context.Background(), "/api/access-control/roles?includeHidden=true")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		if !plugin.StructuredErrors() {
			return []any{}, nil
		}
		return nil, forbiddenError(resp, "/api/access-control/roles", "roles:read")
	}
	if resp.StatusCode == http.StatusNotFound {
		return []any{}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("grafana: GET /api/access-control/roles returned status %d", resp.StatusCode)
	}

	var raw []grafanaRoleJSON
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("grafana: decoding /api/access-control/roles response: %w", err)
	}

	list := make([]any, 0, len(raw))
	for _, r := range raw {
		res, err := CreateResource(g.MqlRuntime, "grafana.role", map[string]*llx.RawData{
			"uid":         llx.StringData(r.UID),
			"name":        llx.StringData(r.Name),
			"displayName": llx.StringData(r.DisplayName),
			"description": llx.StringData(r.Description),
			"group":       llx.StringData(r.Group),
			"global":      llx.BoolData(r.Global),
			"hidden":      llx.BoolData(r.Hidden),
			"version":     llx.IntData(int64(r.Version)),
			"created":     llx.TimeData(parseGrafanaTime(r.Created)),
			"updated":     llx.TimeData(parseGrafanaTime(r.Updated)),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// permissions fetches the role by its UID, because the roles list does not
// include what each role grants.
func (r *mqlGrafanaRole) permissions() (map[string]any, error) {
	conn, err := grafanaConnection(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	path := "/api/access-control/roles/" + url.PathEscape(r.Uid.Data)
	resp, err := conn.Get(context.Background(), path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		return nil, forbiddenError(resp, path, "roles:read")
	case http.StatusNotFound:
		return nil, llx.NotFound(fmt.Errorf("grafana: GET %s returned status %d", path, resp.StatusCode))
	default:
		return nil, fmt.Errorf("grafana: GET %s returned status %d", path, resp.StatusCode)
	}
	var role grafanaRoleJSON
	if err := json.NewDecoder(resp.Body).Decode(&role); err != nil {
		return nil, fmt.Errorf("grafana: decoding %s response: %w", path, err)
	}
	return groupRolePermissions(role.Permissions), nil
}

// groupRolePermissions maps each action to its scopes. An action without a
// scope gets an empty list.
func groupRolePermissions(permissions []grafanaRolePermission) map[string]any {
	out := make(map[string]any, len(permissions))
	for _, p := range permissions {
		scopes, _ := out[p.Action].([]any)
		if scopes == nil {
			scopes = []any{}
		}
		if p.Scope != "" {
			scopes = append(scopes, p.Scope)
		}
		out[p.Action] = scopes
	}
	return out
}

func (r *mqlGrafanaRole) id() (string, error) {
	return "grafana-role/" + r.Uid.Data, nil
}
