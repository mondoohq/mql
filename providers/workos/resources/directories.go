// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/workos/connection"
)

type mqlWorkosSsoConnectionInternal struct {
	cacheOrganizationID string
}

func connectionDomains(domains []connection.ConnectionDomain) []string {
	res := make([]string, 0, len(domains))
	for i := range domains {
		if domains[i].Domain != "" {
			res = append(res, domains[i].Domain)
		}
	}
	return res
}

func ssoConnectionArgs(c *connection.Connection) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":      llx.StringData(c.ID),
		"id":        llx.StringData(c.ID),
		"name":      llx.StringData(c.Name),
		"type":      llx.StringData(c.ConnectionType),
		"state":     llx.StringData(c.State),
		"active":    llx.BoolData(c.State == "active"),
		"domains":   stringListData(connectionDomains(c.Domains)),
		"createdAt": timeData(c.CreatedAt),
		"updatedAt": timeData(c.UpdatedAt),
	}
}

// listSsoConnections lists every SSO connection of the environment.
func listSsoConnections(runtime *plugin.Runtime) ([]any, error) {
	conns, err := client(runtime).ListConnections(context.Background(), "")
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(conns))
	for i := range conns {
		c := &conns[i]
		r, err := CreateResource(runtime, "workos.ssoConnection", ssoConnectionArgs(c))
		if err != nil {
			return nil, err
		}
		r.(*mqlWorkosSsoConnection).cacheOrganizationID = strOrEmpty(c.OrganizationID)
		res = append(res, r)
	}
	return res, nil
}

// idArg reads the required id argument of an init.
func idArg(resource string, args map[string]*llx.RawData) (string, error) {
	raw, ok := args["id"]
	if !ok || raw == nil {
		return "", errors.New(resource + " requires an id")
	}
	id, _ := raw.Value.(string)
	if id == "" {
		return "", errors.New(resource + " requires an id")
	}
	return id, nil
}

func initWorkosSsoConnection(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id, err := idArg("workos.ssoConnection", args)
	if err != nil {
		return nil, nil, err
	}
	root, err := rootResource(runtime)
	if err != nil {
		return nil, nil, err
	}
	idx, err := root.ssoConnectionIndex()
	if err != nil {
		return nil, nil, err
	}
	c, ok := idx.byID[id]
	if !ok {
		return nil, nil, errors.New("workos.ssoConnection with id " + id + " not found")
	}
	return nil, c.(*mqlWorkosSsoConnection), nil
}

func (c *mqlWorkosSsoConnection) organization() (*mqlWorkosOrganization, error) {
	return organizationRef(c.MqlRuntime, c.cacheOrganizationID, &c.Organization)
}

type mqlWorkosDirectoryInternal struct {
	cacheOrganizationID string

	membershipLock sync.Mutex
	// usersByGroup indexes the group memberships the user listing carries.
	// indexed is false until built; indexOK is false when a listed user
	// carried no groups key, so the index cannot be trusted.
	indexed      bool
	indexOK      bool
	usersByGroup map[string][]any

	groupsLock sync.Mutex
	// groupsByID indexes the directory's group listing, built once.
	groupsByID map[string]any
}

// groupIndex returns the directory's groups keyed by ID, built once from the
// cached group listing.
func (d *mqlWorkosDirectory) groupIndex() (map[string]any, error) {
	d.groupsLock.Lock()
	defer d.groupsLock.Unlock()
	if d.groupsByID != nil {
		return d.groupsByID, nil
	}
	groups := d.GetGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	byID := make(map[string]any, len(groups.Data))
	for _, x := range groups.Data {
		byID[x.(*mqlWorkosDirectoryGroup).Id.Data] = x
	}
	d.groupsByID = byID
	return byID, nil
}

func initWorkosDirectory(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id, err := idArg("workos.directory", args)
	if err != nil {
		return nil, nil, err
	}
	d, ok, err := directoryByID(runtime, id)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, errors.New("workos.directory with id " + id + " not found")
	}
	return nil, d, nil
}

// directoryByID finds a directory in the environment's directory list.
func directoryByID(runtime *plugin.Runtime, id string) (*mqlWorkosDirectory, bool, error) {
	root, err := rootResource(runtime)
	if err != nil {
		return nil, false, err
	}
	idx, err := root.directoryIndex()
	if err != nil {
		return nil, false, err
	}
	d, ok := idx.byID[id]
	if !ok {
		return nil, false, nil
	}
	return d.(*mqlWorkosDirectory), true, nil
}

// membershipIndex builds, from the directory's user listing, which users
// each group holds. It reports false
// when the listing does not carry the users' groups.
func (d *mqlWorkosDirectory) membershipIndex() (bool, error) {
	d.membershipLock.Lock()
	defer d.membershipLock.Unlock()
	if d.indexed {
		return d.indexOK, nil
	}
	users := d.GetUsers()
	if users.Error != nil {
		return false, users.Error
	}
	d.usersByGroup = map[string][]any{}
	d.indexOK = true
	for _, x := range users.Data {
		u := x.(*mqlWorkosDirectoryUser)
		if u.cacheGroupIDs == nil {
			d.indexOK = false
			break
		}
		for _, g := range u.cacheGroupIDs {
			d.usersByGroup[g] = append(d.usersByGroup[g], u)
		}
	}
	d.indexed = true
	return d.indexOK, nil
}

func directoryArgs(d *connection.Directory) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":              llx.StringData(d.ID),
		"id":                llx.StringData(d.ID),
		"name":              llx.StringData(d.Name),
		"type":              llx.StringData(d.Type),
		"state":             llx.StringData(d.State),
		"linked":            llx.BoolData(d.State == "linked"),
		"domain":            llx.StringData(strOrEmpty(d.Domain)),
		"activeUserCount":   llx.NilData,
		"inactiveUserCount": llx.NilData,
		"groupCount":        llx.NilData,
		"createdAt":         timeData(d.CreatedAt),
		"updatedAt":         timeData(d.UpdatedAt),
	}
	if d.Metadata != nil {
		if d.Metadata.Users != nil {
			args["activeUserCount"] = llx.IntData(d.Metadata.Users.Active)
			args["inactiveUserCount"] = llx.IntData(d.Metadata.Users.Inactive)
		}
		if d.Metadata.Groups != nil {
			args["groupCount"] = llx.IntData(*d.Metadata.Groups)
		}
	}
	return args
}

// listDirectories lists every directory of the environment.
func listDirectories(runtime *plugin.Runtime) ([]any, error) {
	dirs, err := client(runtime).ListDirectories(context.Background(), "")
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(dirs))
	for i := range dirs {
		d := &dirs[i]
		r, err := CreateResource(runtime, "workos.directory", directoryArgs(d))
		if err != nil {
			return nil, err
		}
		r.(*mqlWorkosDirectory).cacheOrganizationID = strOrEmpty(d.OrganizationID)
		res = append(res, r)
	}
	return res, nil
}

func (d *mqlWorkosDirectory) organization() (*mqlWorkosOrganization, error) {
	return organizationRef(d.MqlRuntime, d.cacheOrganizationID, &d.Organization)
}

func (d *mqlWorkosDirectory) users() ([]any, error) {
	return listDirectoryUsers(d.MqlRuntime, d.Id.Data, "")
}

func (d *mqlWorkosDirectory) groups() ([]any, error) {
	return listDirectoryGroups(d.MqlRuntime, d.Id.Data, "")
}

type mqlWorkosDirectoryUserInternal struct {
	cacheDirectoryID    string
	cacheOrganizationID string
	cacheRoleSlugs      []string
	// cacheGroupIDs are the IDs of the user's groups, nil when the listing
	// did not carry them.
	cacheGroupIDs []string
}

func directoryUserArgs(u *connection.DirectoryUser) map[string]*llx.RawData {
	var custom any
	if u.CustomAttributes != nil {
		custom = u.CustomAttributes
	}
	return map[string]*llx.RawData{
		"__id":             llx.StringData(u.ID),
		"id":               llx.StringData(u.ID),
		"idpId":            llx.StringData(u.IdpID),
		"email":            llx.StringData(strOrEmpty(u.Email)),
		"firstName":        llx.StringData(strOrEmpty(u.FirstName)),
		"lastName":         llx.StringData(strOrEmpty(u.LastName)),
		"username":         llx.StringData(strOrEmpty(u.Username)),
		"jobTitle":         llx.StringData(strOrEmpty(u.JobTitle)),
		"state":            llx.StringData(u.State),
		"customAttributes": llx.DictData(custom),
		"createdAt":        timeData(u.CreatedAt),
		"updatedAt":        timeData(u.UpdatedAt),
	}
}

func listDirectoryUsers(runtime *plugin.Runtime, directoryID, groupID string) ([]any, error) {
	users, err := client(runtime).ListDirectoryUsers(context.Background(), directoryID, groupID)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(users))
	for i := range users {
		u := &users[i]
		r, err := CreateResource(runtime, "workos.directory.user", directoryUserArgs(u))
		if err != nil {
			return nil, err
		}
		du := r.(*mqlWorkosDirectoryUser)
		du.cacheDirectoryID = u.DirectoryID
		if du.cacheDirectoryID == "" {
			du.cacheDirectoryID = directoryID
		}
		du.cacheOrganizationID = strOrEmpty(u.OrganizationID)
		du.cacheRoleSlugs = roleSlugs(u.Role, u.Roles)
		if u.Groups != nil {
			du.cacheGroupIDs = make([]string, 0, len(u.Groups))
			for _, g := range u.Groups {
				if g.ID != "" {
					du.cacheGroupIDs = append(du.cacheGroupIDs, g.ID)
				}
			}
		}
		res = append(res, du)
	}
	return res, nil
}

func (u *mqlWorkosDirectoryUser) roles() ([]any, error) {
	return rolesBySlug(u.MqlRuntime, u.cacheOrganizationID, u.cacheRoleSlugs)
}

// groups resolves the user's groups through the directory's group listing,
// from the group IDs the user listing carries. Only when the listing carries
// no groups does it ask the API for this user's groups.
func (u *mqlWorkosDirectoryUser) groups() ([]any, error) {
	if u.cacheGroupIDs == nil {
		return listDirectoryGroups(u.MqlRuntime, u.cacheDirectoryID, u.Id.Data)
	}
	d, ok, err := directoryByID(u.MqlRuntime, u.cacheDirectoryID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return listDirectoryGroups(u.MqlRuntime, u.cacheDirectoryID, u.Id.Data)
	}
	byID, err := d.groupIndex()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(u.cacheGroupIDs))
	for _, id := range u.cacheGroupIDs {
		if g, ok := byID[id]; ok {
			res = append(res, g)
		}
	}
	return res, nil
}

type mqlWorkosDirectoryGroupInternal struct {
	cacheDirectoryID string
}

func directoryGroupArgs(g *connection.DirectoryGroup) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":      llx.StringData(g.ID),
		"id":        llx.StringData(g.ID),
		"idpId":     llx.StringData(g.IdpID),
		"name":      llx.StringData(g.Name),
		"createdAt": timeData(g.CreatedAt),
		"updatedAt": timeData(g.UpdatedAt),
	}
}

func listDirectoryGroups(runtime *plugin.Runtime, directoryID, userID string) ([]any, error) {
	groups, err := client(runtime).ListDirectoryGroups(context.Background(), directoryID, userID)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(groups))
	for i := range groups {
		g := &groups[i]
		r, err := CreateResource(runtime, "workos.directory.group", directoryGroupArgs(g))
		if err != nil {
			return nil, err
		}
		dg := r.(*mqlWorkosDirectoryGroup)
		dg.cacheDirectoryID = g.DirectoryID
		if dg.cacheDirectoryID == "" {
			dg.cacheDirectoryID = directoryID
		}
		res = append(res, dg)
	}
	return res, nil
}

// members resolves the group's members through the directory's user listing,
// which carries each user's groups. Only when it does not does it ask the
// API for this group's users.
func (g *mqlWorkosDirectoryGroup) members() ([]any, error) {
	d, ok, err := directoryByID(g.MqlRuntime, g.cacheDirectoryID)
	if err != nil {
		return nil, err
	}
	if ok {
		indexed, err := d.membershipIndex()
		if err != nil {
			return nil, err
		}
		if indexed {
			users := d.usersByGroup[g.Id.Data]
			if users == nil {
				users = []any{}
			}
			return users, nil
		}
	}
	return listDirectoryUsers(g.MqlRuntime, g.cacheDirectoryID, g.Id.Data)
}
