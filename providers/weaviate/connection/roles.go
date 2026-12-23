// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// Role is a role the server defines and every grant it holds, exactly as the
// server reports them. The Go client's own role type regroups grants by domain
// and keeps only the qualifiers it knows: a tenant-scoped grant comes back as a
// collection-wide or global one, a grant over named users comes back as a grant
// over every user, and a grant in a domain the client does not know is dropped.
// Reading the server's own response keeps all of them.
type Role struct {
	Name        string        `json:"name"`
	Permissions []*Permission `json:"permissions"`
}

// Permission is one grant: an action and, under the key naming its domain, the
// qualifiers that limit it. The fields follow the server's permission model:
// a qualifier object is nil when the server did not send it, and each
// qualifier inside one is nil when it was left out.
type Permission struct {
	PermissionModel

	// QualifierKeys lists, sorted, the key of every qualifier object the server
	// sent beside the action, including keys this build has no model for. A
	// grant in a domain added to the server after this build still says which
	// domain it belongs to.
	QualifierKeys []string `json:"-"`
}

// PermissionModel is the server's permission object, decoded under the JSON
// names the server sends.
type PermissionModel struct {
	Action      *string               `json:"action"`
	Aliases     *PermissionAliases    `json:"aliases,omitempty"`
	Backups     *PermissionCollection `json:"backups,omitempty"`
	Collections *PermissionCollection `json:"collections,omitempty"`
	Data        *PermissionData       `json:"data,omitempty"`
	Groups      *PermissionGroups     `json:"groups,omitempty"`
	Namespaces  *PermissionNamespaces `json:"namespaces,omitempty"`
	Nodes       *PermissionNodes      `json:"nodes,omitempty"`
	Replicate   *PermissionReplicate  `json:"replicate,omitempty"`
	Roles       *PermissionRoles      `json:"roles,omitempty"`
	Tenants     *PermissionTenants    `json:"tenants,omitempty"`
	Users       *PermissionUsers      `json:"users,omitempty"`
}

type PermissionAliases struct {
	Alias      *string `json:"alias,omitempty"`
	Collection *string `json:"collection,omitempty"`
}

// PermissionCollection qualifies the backups and collections domains, which
// carry a collection and nothing else.
type PermissionCollection struct {
	Collection *string `json:"collection,omitempty"`
}

type PermissionData struct {
	Collection *string `json:"collection,omitempty"`
	Object     *string `json:"object,omitempty"`
	Tenant     *string `json:"tenant,omitempty"`
}

type PermissionGroups struct {
	Group     *string `json:"group,omitempty"`
	GroupType string  `json:"groupType,omitempty"`
}

type PermissionNamespaces struct {
	Namespace *string `json:"namespace,omitempty"`
}

type PermissionNodes struct {
	Collection *string `json:"collection,omitempty"`
	Verbosity  *string `json:"verbosity,omitempty"`
}

type PermissionReplicate struct {
	Collection *string `json:"collection,omitempty"`
	Shard      *string `json:"shard,omitempty"`
}

type PermissionRoles struct {
	Role  *string `json:"role,omitempty"`
	Scope *string `json:"scope,omitempty"`
}

type PermissionTenants struct {
	Collection *string `json:"collection,omitempty"`
	Tenant     *string `json:"tenant,omitempty"`
}

type PermissionUsers struct {
	Users *string `json:"users,omitempty"`
}

func (p *Permission) UnmarshalJSON(data []byte) error {
	if err := json.Unmarshal(data, &p.PermissionModel); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	p.QualifierKeys = nil
	for key, value := range raw {
		if key == "action" || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			continue
		}
		p.QualifierKeys = append(p.QualifierKeys, key)
	}
	sort.Strings(p.QualifierKeys)
	return nil
}

// ActionName returns the granted action, or an empty string when the server sent
// none.
func (p *Permission) ActionName() string {
	if p == nil || p.Action == nil {
		return ""
	}
	return *p.Action
}

// Role returns one role the server defines, with its permissions. The server
// answers 404 for a name it does not define.
func (c *WeaviateConnection) Role(ctx context.Context, name string) (*Role, error) {
	var role Role
	if err := c.getJSON(ctx, "/v1/authz/roles/"+url.PathEscape(name), &role); err != nil {
		return nil, err
	}
	return &role, nil
}

// GroupRoles returns the roles granted to one group, each with its permissions.
func (c *WeaviateConnection) GroupRoles(ctx context.Context, groupType, groupID string) ([]*Role, error) {
	path := "/v1/authz/groups/" + url.PathEscape(groupID) + "/roles/" + url.PathEscape(groupType) +
		"?includeFullRoles=true"
	var roles []*Role
	if err := c.getJSON(ctx, path, &roles); err != nil {
		return nil, err
	}
	return roles, nil
}

// groupAssignmentPrefix marks a group in the role assignments of a server older
// than the group endpoints, which lists users and groups together.
const groupAssignmentPrefix = "group:"

// RoleMembers is who holds one role, as GET /v1/authz/roles/{id}/users reports
// it.
type RoleMembers struct {
	Users  []string
	Groups []string
}

// RoleMembers reads the users and groups holding one role through the endpoint
// that predates the separate user and group assignment endpoints. It is the
// only source of role assignments on Weaviate 1.29. Each role is read once: the
// roles of every group are derived from the members of all roles.
func (c *WeaviateConnection) RoleMembers(ctx context.Context, name string) (*RoleMembers, error) {
	c.roleMembersLock.Lock()
	defer c.roleMembersLock.Unlock()
	if members, ok := c.roleMembers[name]; ok {
		return members, nil
	}

	var ids []string
	if err := c.getJSON(ctx, "/v1/authz/roles/"+url.PathEscape(name)+"/users", &ids); err != nil {
		return nil, err
	}
	members := &RoleMembers{}
	for _, id := range ids {
		if group, ok := strings.CutPrefix(id, groupAssignmentPrefix); ok {
			members.Groups = append(members.Groups, group)
		} else {
			members.Users = append(members.Users, id)
		}
	}
	if c.roleMembers == nil {
		c.roleMembers = map[string]*RoleMembers{}
	}
	c.roleMembers[name] = members
	return members, nil
}

// getJSON reads one endpoint of the server's REST API with this connection's
// credentials and decodes the response. A status other than 200 is returned as
// an APIError, the type requests through the Go client report too, so callers
// classify a refusal the same way whichever of the two read it.
func (c *WeaviateConnection) getJSON(ctx context.Context, path string, out any) error {
	client, err := c.httpClient()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.ServerID()+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("weaviate request %s: %w", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("weaviate request %s: read response: %w", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		return &APIError{StatusCode: resp.StatusCode, Body: string(body)}
	}
	return json.Unmarshal(body, out)
}
