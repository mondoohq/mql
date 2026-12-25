// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/keycloak/connection"
)

// mqlKeycloakRoleInternal holds the realm the role belongs to, which the
// composite lookup addresses and the client accessor resolves against.
type mqlKeycloakRoleInternal struct {
	parentRealm *mqlKeycloakRealm
}

type roleRecord struct {
	ID          string              `json:"id"`
	Name        string              `json:"name"`
	Description string              `json:"description"`
	Composite   bool                `json:"composite"`
	ClientRole  bool                `json:"clientRole"`
	ContainerID string              `json:"containerId"`
	Attributes  map[string][]string `json:"attributes"`
}

func newKeycloakRole(runtime *plugin.Runtime, realm *mqlKeycloakRealm, rec *roleRecord) (*mqlKeycloakRole, error) {
	args := map[string]*llx.RawData{
		"__id":        llx.StringData(realm.realmName() + "/role/" + rec.ID),
		"id":          llx.StringData(rec.ID),
		"name":        llx.StringData(rec.Name),
		"description": llx.StringData(rec.Description),
		"composite":   llx.BoolData(rec.Composite),
		"clientRole":  llx.BoolData(rec.ClientRole),
		"containerId": llx.StringData(rec.ContainerID),
	}
	// Composites, role mappings and a realm's default role come without
	// attributes, which says nothing about whether the role has any.
	if rec.Attributes != nil {
		args["attributes"] = llx.DictData(multiMapToDict(rec.Attributes))
	}
	res, err := CreateResource(runtime, "keycloak.role", args)
	if err != nil {
		return nil, err
	}

	role := res.(*mqlKeycloakRole)
	role.parentRealm = realm
	return role, nil
}

func (r *mqlKeycloakRole) id() (string, error) {
	return r.__id, nil
}

// attributes reads the role itself. It only runs for a role whose record did
// not carry them.
func (r *mqlKeycloakRole) attributes() (any, error) {
	if r.parentRealm == nil || r.Id.Data == "" {
		return nil, nil
	}
	var rec roleRecord
	path := connection.AdminPath(r.parentRealm.realmName(), "roles-by-id", r.Id.Data)
	if err := keycloakConn(r.MqlRuntime).Get(context.Background(), path, nil, &rec); err != nil {
		return nil, err
	}
	return multiMapToDict(rec.Attributes), nil
}

func (r *mqlKeycloakRole) realm() (*mqlKeycloakRealm, error) {
	if r.parentRealm == nil {
		setNullResource(&r.Realm)
		return nil, nil
	}
	return r.parentRealm, nil
}

// client resolves the client that defines the role through the realm's cached
// client list, so resolving it on many roles costs one call for the scan
// rather than one call per role.
func (r *mqlKeycloakRole) client() (*mqlKeycloakClient, error) {
	if !r.ClientRole.Data || r.parentRealm == nil || r.ContainerId.Data == "" {
		setNullResource(&r.Client)
		return nil, nil
	}

	clients := r.parentRealm.GetClients()
	if clients.Error != nil {
		return nil, clients.Error
	}

	for _, it := range clients.Data {
		client, ok := it.(*mqlKeycloakClient)
		if ok && client.Id.Data == r.ContainerId.Data {
			return client, nil
		}
	}

	setNullResource(&r.Client)
	return nil, nil
}

// composites lists the roles a composite role grants. A role that grants
// nothing reports an empty list rather than a failure, since Keycloak answers
// the endpoint for every role.
func (r *mqlKeycloakRole) composites() ([]any, error) {
	if !r.Composite.Data || r.parentRealm == nil {
		return nil, nil
	}

	records, err := fetchRoleComposites(r.MqlRuntime, r.parentRealm, r.Id.Data)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(records))
	for i := range records {
		role, err := newKeycloakRole(r.MqlRuntime, r.parentRealm, &records[i])
		if err != nil {
			return nil, err
		}
		res = append(res, role)
	}
	return res, nil
}

// fetchRoleComposites reads the roles a composite role grants directly. The
// roles-by-id endpoint is used because it takes the role's identifier, which
// works for a realm role and a client role alike.
func fetchRoleComposites(runtime *plugin.Runtime, realm *mqlKeycloakRealm, roleID string) ([]roleRecord, error) {
	if roleID == "" {
		return nil, nil
	}

	conn := keycloakConn(runtime)
	path := connection.AdminPath(realm.realmName(), "roles-by-id", roleID, "composites")

	var records []roleRecord
	if err := conn.Get(context.Background(), path, nil, &records); err != nil {
		return nil, err
	}
	return records, nil
}

// rolePath addresses a role by name, which is how the role members endpoints
// take it. A client role is addressed under the client that defines it, whose
// internal identifier is the role's container.
func rolePath(realmName string, clientRole bool, containerID, roleName string, segments ...string) string {
	if clientRole {
		return connection.AdminPath(realmName, append([]string{"clients", containerID, "roles", roleName}, segments...)...)
	}
	return connection.AdminPath(realmName, append([]string{"roles", roleName}, segments...)...)
}

func (r *mqlKeycloakRole) membersPath(segment string) (string, bool) {
	if r.parentRealm == nil || r.Name.Data == "" || (r.ClientRole.Data && r.ContainerId.Data == "") {
		return "", false
	}
	return rolePath(r.parentRealm.realmName(), r.ClientRole.Data, r.ContainerId.Data, r.Name.Data, segment), true
}

// users lists the accounts the role is mapped to directly. The full
// representation is requested, since a brief user record would enter the
// resource cache with its attributes missing.
func (r *mqlKeycloakRole) users() ([]any, error) {
	path, ok := r.membersPath("users")
	if !ok {
		return nil, nil
	}

	conn := keycloakConn(r.MqlRuntime)
	records, err := connection.GetPaged[userRecord](context.Background(), conn, path, connection.FullRepresentation())
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(records))
	for i := range records {
		user, err := newKeycloakUser(r.MqlRuntime, r.parentRealm, &records[i])
		if err != nil {
			return nil, err
		}
		res = append(res, user)
	}
	return res, nil
}

// groups lists the groups the role is mapped to directly. The role members
// endpoint omits a group's subgroup count, so each group is resolved through
// the realm's cached group list, and a nested group, which that list does not
// hold, through its own endpoint.
func (r *mqlKeycloakRole) groups() ([]any, error) {
	path, ok := r.membersPath("groups")
	if !ok {
		return nil, nil
	}

	ctx := context.Background()
	conn := keycloakConn(r.MqlRuntime)
	records, err := connection.GetPaged[groupRecord](ctx, conn, path, connection.FullRepresentation())
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return []any{}, nil
	}

	topLevel := map[string]*mqlKeycloakGroup{}
	groups := r.parentRealm.GetGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	for _, it := range groups.Data {
		if group, ok := it.(*mqlKeycloakGroup); ok {
			topLevel[group.Id.Data] = group
		}
	}

	res := make([]any, 0, len(records))
	for i := range records {
		if group, ok := topLevel[records[i].ID]; ok {
			res = append(res, group)
			continue
		}

		var rec groupRecord
		if err := conn.Get(ctx, connection.AdminPath(r.parentRealm.realmName(), "groups", records[i].ID), nil, &rec); err != nil {
			return nil, err
		}
		group, err := newKeycloakGroup(r.MqlRuntime, r.parentRealm, &rec)
		if err != nil {
			return nil, err
		}
		res = append(res, group)
	}
	return res, nil
}
