// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/databricks/databricks-sdk-go/service/compute"
	"github.com/databricks/databricks-sdk-go/service/domains"
	"github.com/databricks/databricks-sdk-go/service/iam"
	"github.com/databricks/databricks-sdk-go/service/provisioning"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// mqlDatabricksInternal caches account- and workspace-wide listings on the root
// databricks resource so cross-references resolve them once per scan rather than
// issuing one lookup per referring resource. Each cache is a list-once map keyed
// by the referenced resource's id.
type mqlDatabricksInternal struct {
	groupsOnce sync.Once
	groupsByID map[string]iam.Group
	groupsErr  error

	// workspaceUsers and workspaceServicePrincipals hold the identities of the
	// connected workspace, read through its own SCIM API; see
	// workspaceUserByName and workspaceServicePrincipalByApplicationID.
	workspaceUsersOnce             sync.Once
	workspaceUsers                 map[string]iam.User
	workspaceUsersErr              error
	workspaceServicePrincipalsOnce sync.Once
	workspaceServicePrincipals     map[string]iam.ServicePrincipal
	workspaceServicePrincipalsErr  error

	policiesOnce sync.Once
	policiesByID map[string]compute.Policy
	policiesErr  error

	instanceProfilesOnce  sync.Once
	instanceProfilesByARN map[string]compute.InstanceProfile
	instanceProfilesErr   error

	instancePoolsOnce sync.Once
	instancePoolList  []compute.InstancePoolAndStats
	instancePoolsByID map[string]compute.InstancePoolAndStats
	instancePoolsErr  error

	networksOnce sync.Once
	networksByID map[string]provisioning.Network
	networksErr  error

	privateAccessOnce sync.Once
	privateAccessByID map[string]provisioning.PrivateAccessSettings
	privateAccessErr  error

	domainsOnce sync.Once
	domainList  []domains.Domain
	domainsByID map[string]domains.Domain
	domainsErr  error

	workspaceIdOnce sync.Once
	workspaceId     string
	workspaceIdErr  error

	// tagMemo holds the governed tags read per catalog; see tags.go.
	tagMemo tagMemo
}

// cachedAccountGroups lists the account groups at most once per scan, caching
// the result on the root databricks resource so repeated group-ref resolutions
// (e.g. databricks.users { groups }) share a single ListAll rather than one per
// user or service principal.
func cachedAccountGroups(runtime *plugin.Runtime) (map[string]iam.Group, error) {
	rootRes, err := NewResource(runtime, "databricks", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	root := rootRes.(*mqlDatabricks)
	root.groupsOnce.Do(func() {
		acc, err := accountClient(runtime)
		if err != nil {
			root.groupsErr = err
			return
		}
		groups, err := acc.Groups.ListAll(context.Background(), iam.ListAccountGroupsRequest{})
		if err != nil {
			root.groupsErr = err
			return
		}
		byID := make(map[string]iam.Group, len(groups))
		for i := range groups {
			byID[groups[i].Id] = groups[i]
		}
		root.groupsByID = byID
	})
	return root.groupsByID, root.groupsErr
}

type mqlDatabricksUserInternal struct {
	cacheGroupIds []string
}

type mqlDatabricksServicePrincipalInternal struct {
	cacheGroupIds []string
}

// complexValueIds extracts the referenced ids (the value field) from a SCIM
// complex-value list such as a principal's group memberships.
func complexValueIds(vals []iam.ComplexValue) []string {
	out := make([]string, 0, len(vals))
	for i := range vals {
		if vals[i].Value != "" {
			out = append(out, vals[i].Value)
		}
	}
	return out
}

// resolveGroupRefs hydrates each account group id into a databricks.group. It
// lists the account groups once and resolves each membership from that set
// (Pattern C) rather than one GetById per id (N+1). A membership whose group was
// deleted after it was recorded is simply skipped.
func resolveGroupRefs(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	byID, err := cachedAccountGroups(runtime)
	if err != nil {
		return nil, err
	}

	out := []any{}
	for _, id := range ids {
		g, ok := byID[id]
		if !ok {
			continue
		}
		res, err := newMqlDatabricksGroup(runtime, g)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDatabricks) users() ([]any, error) {
	acc, err := accountClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	users, err := acc.Users.ListAll(context.Background(), iam.ListAccountUsersRequest{})
	if err != nil {
		return nil, err
	}

	list := []any{}
	for i := range users {
		mqlUser, err := newMqlDatabricksUser(r.MqlRuntime, users[i])
		if err != nil {
			return nil, err
		}
		list = append(list, mqlUser)
	}
	return list, nil
}

func newMqlDatabricksUser(runtime *plugin.Runtime, user iam.User) (*mqlDatabricksUser, error) {
	emails := []any{}
	for i := range user.Emails {
		if user.Emails[i].Value != "" {
			emails = append(emails, user.Emails[i].Value)
		}
	}

	res, err := CreateResource(runtime, "databricks.user", map[string]*llx.RawData{
		"__id":         llx.StringData("databricks.user/" + user.Id),
		"id":           llx.StringData(user.Id),
		"userName":     llx.StringData(user.UserName),
		"displayName":  llx.StringData(user.DisplayName),
		"active":       llx.BoolData(user.Active),
		"externalId":   llx.StringData(user.ExternalId),
		"emails":       llx.ArrayData(emails, types.String),
		"entitlements": llx.ArrayData(complexValues(user.Entitlements), types.String),
		"roles":        llx.ArrayData(complexValues(user.Roles), types.String),
	})
	if err != nil {
		return nil, err
	}
	mqlUser := res.(*mqlDatabricksUser)
	mqlUser.cacheGroupIds = complexValueIds(user.Groups)
	return mqlUser, nil
}

// groups resolves the account groups this user belongs to, hydrated by id
// through the group's init.
func (r *mqlDatabricksUser) groups() ([]any, error) {
	return resolveGroupRefs(r.MqlRuntime, r.cacheGroupIds)
}

func (r *mqlDatabricks) groups() ([]any, error) {
	acc, err := accountClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	groups, err := acc.Groups.ListAll(context.Background(), iam.ListAccountGroupsRequest{})
	if err != nil {
		return nil, err
	}

	list := []any{}
	for i := range groups {
		res, err := newMqlDatabricksGroup(r.MqlRuntime, groups[i])
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// newMqlDatabricksGroup maps an account group to its resource. Shared by the
// list path and the init lookup so a group hydrated by id carries the same
// fields as a listed one.
func newMqlDatabricksGroup(runtime *plugin.Runtime, group iam.Group) (*mqlDatabricksGroup, error) {
	res, err := CreateResource(runtime, "databricks.group", map[string]*llx.RawData{
		"__id":         llx.StringData("databricks.group/" + group.Id),
		"id":           llx.StringData(group.Id),
		"displayName":  llx.StringData(group.DisplayName),
		"externalId":   llx.StringData(group.ExternalId),
		"members":      llx.ArrayData(complexValues(group.Members), types.String),
		"entitlements": llx.ArrayData(complexValues(group.Entitlements), types.String),
		"roles":        llx.ArrayData(complexValues(group.Roles), types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDatabricksGroup), nil
}

// initDatabricksGroup resolves a single account group by id so typed references
// (such as databricks.user.groups) can hydrate a full group from just its id.
func initDatabricksGroup(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	idRaw, ok := args["id"]
	if !ok {
		return args, nil, nil
	}
	id, _ := idRaw.Value.(string)
	if id == "" {
		return nil, nil, fmt.Errorf("databricks.group requires a non-empty id")
	}

	acc, err := accountClient(runtime)
	if err != nil {
		return nil, nil, err
	}
	group, err := acc.Groups.GetById(context.Background(), id)
	if err != nil {
		return nil, nil, err
	}
	res, err := newMqlDatabricksGroup(runtime, *group)
	if err != nil {
		return nil, nil, err
	}
	return nil, res, nil
}

func (r *mqlDatabricks) servicePrincipals() ([]any, error) {
	acc, err := accountClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	sps, err := acc.ServicePrincipals.ListAll(context.Background(), iam.ListAccountServicePrincipalsRequest{})
	if err != nil {
		return nil, err
	}

	list := []any{}
	for i := range sps {
		res, err := newMqlDatabricksServicePrincipal(r.MqlRuntime, sps[i])
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// newMqlDatabricksServicePrincipal maps a service principal to its resource.
// The account and workspace SCIM APIs return the same shape.
func newMqlDatabricksServicePrincipal(runtime *plugin.Runtime, sp iam.ServicePrincipal) (*mqlDatabricksServicePrincipal, error) {
	res, err := CreateResource(runtime, "databricks.servicePrincipal", map[string]*llx.RawData{
		"__id":          llx.StringData("databricks.servicePrincipal/" + sp.Id),
		"id":            llx.StringData(sp.Id),
		"applicationId": llx.StringData(sp.ApplicationId),
		"displayName":   llx.StringData(sp.DisplayName),
		"active":        llx.BoolData(sp.Active),
		"externalId":    llx.StringData(sp.ExternalId),
		"entitlements":  llx.ArrayData(complexValues(sp.Entitlements), types.String),
		"roles":         llx.ArrayData(complexValues(sp.Roles), types.String),
	})
	if err != nil {
		return nil, err
	}
	mqlSp := res.(*mqlDatabricksServicePrincipal)
	mqlSp.cacheGroupIds = complexValueIds(sp.Groups)
	return mqlSp, nil
}

// groups resolves the account groups this service principal belongs to,
// hydrated by id through the group's init.
func (r *mqlDatabricksServicePrincipal) groups() ([]any, error) {
	return resolveGroupRefs(r.MqlRuntime, r.cacheGroupIds)
}

// applicationIDPattern matches a service principal application id, which is a
// UUID.
var applicationIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

// principalKindOfName tells which kind of identity a creator or run-as string
// names. Databricks writes the user name (an email address) for a user and the
// application id for a service principal into the same field. An empty string
// names nobody.
func principalKindOfName(name string) string {
	switch {
	case name == "":
		return ""
	case applicationIDPattern.MatchString(name):
		return principalKindServicePrincipal
	default:
		return principalKindUser
	}
}

// usersByName indexes users by lower-cased user name, because an email address
// is recorded with whatever casing the caller used.
func usersByName(users []iam.User) map[string]iam.User {
	byName := make(map[string]iam.User, len(users))
	for i := range users {
		if users[i].UserName != "" {
			byName[strings.ToLower(users[i].UserName)] = users[i]
		}
	}
	return byName
}

// servicePrincipalsByApplicationID indexes service principals by lower-cased
// application id.
func servicePrincipalsByApplicationID(sps []iam.ServicePrincipal) map[string]iam.ServicePrincipal {
	byID := make(map[string]iam.ServicePrincipal, len(sps))
	for i := range sps {
		if sps[i].ApplicationId != "" {
			byID[strings.ToLower(sps[i].ApplicationId)] = sps[i]
		}
	}
	return byID
}

// workspaceUserByName resolves a creator or run-as string to a user of the
// connected workspace. The workspace's users are listed at most once per scan.
// nil, nil means the string does not name a user, or names one that is no
// longer in the workspace. A refused listing is an error, never nil.
func workspaceUserByName(runtime *plugin.Runtime, name string) (*mqlDatabricksUser, error) {
	if principalKindOfName(name) != principalKindUser {
		return nil, nil
	}
	rootRes, err := NewResource(runtime, "databricks", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	root := rootRes.(*mqlDatabricks)
	root.workspaceUsersOnce.Do(func() {
		ws, err := workspaceClient(runtime)
		if err != nil {
			root.workspaceUsersErr = err
			return
		}
		users, err := ws.UsersV2.ListAll(context.Background(), iam.ListUsersRequest{})
		if err != nil {
			root.workspaceUsersErr = classifyDatabricksError(err)
			return
		}
		root.workspaceUsers = usersByName(users)
	})
	if root.workspaceUsersErr != nil {
		return nil, root.workspaceUsersErr
	}
	user, ok := root.workspaceUsers[strings.ToLower(name)]
	if !ok {
		return nil, nil
	}
	return newMqlDatabricksUser(runtime, user)
}

// workspaceServicePrincipalByApplicationID is workspaceUserByName for service
// principals.
func workspaceServicePrincipalByApplicationID(runtime *plugin.Runtime, name string) (*mqlDatabricksServicePrincipal, error) {
	if principalKindOfName(name) != principalKindServicePrincipal {
		return nil, nil
	}
	rootRes, err := NewResource(runtime, "databricks", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	root := rootRes.(*mqlDatabricks)
	root.workspaceServicePrincipalsOnce.Do(func() {
		ws, err := workspaceClient(runtime)
		if err != nil {
			root.workspaceServicePrincipalsErr = err
			return
		}
		sps, err := ws.ServicePrincipalsV2.ListAll(context.Background(), iam.ListServicePrincipalsRequest{})
		if err != nil {
			root.workspaceServicePrincipalsErr = classifyDatabricksError(err)
			return
		}
		root.workspaceServicePrincipals = servicePrincipalsByApplicationID(sps)
	})
	if root.workspaceServicePrincipalsErr != nil {
		return nil, root.workspaceServicePrincipalsErr
	}
	sp, ok := root.workspaceServicePrincipals[strings.ToLower(name)]
	if !ok {
		return nil, nil
	}
	return newMqlDatabricksServicePrincipal(runtime, sp)
}

// userField resolves name for a singular user field, marking the field null
// when there is no such user.
func userField(runtime *plugin.Runtime, name string, field *plugin.TValue[*mqlDatabricksUser]) (*mqlDatabricksUser, error) {
	user, err := workspaceUserByName(runtime, name)
	if err != nil {
		return nil, err
	}
	if user == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return user, nil
}

// servicePrincipalField is userField for service principals.
func servicePrincipalField(runtime *plugin.Runtime, name string, field *plugin.TValue[*mqlDatabricksServicePrincipal]) (*mqlDatabricksServicePrincipal, error) {
	sp, err := workspaceServicePrincipalByApplicationID(runtime, name)
	if err != nil {
		return nil, err
	}
	if sp == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return sp, nil
}

// adminsGroupName is the built-in workspace group whose members administer the
// workspace.
const adminsGroupName = "admins"

// workspaceAdmins lists the direct members of the workspace's admins group.
func (r *mqlDatabricks) workspaceAdmins() ([]any, error) {
	ws, err := workspaceClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()

	groups, err := ws.GroupsV2.ListAll(ctx, iam.ListGroupsRequest{
		Filter: `displayName eq "` + adminsGroupName + `"`,
	})
	if err != nil {
		return nil, classifyDatabricksError(err)
	}
	admins := adminsGroup(groups)
	if admins == nil {
		return nil, llx.NotFound(errors.New("the workspace does not list its admins group"))
	}

	// The group always has a member, because a workspace keeps its last admin.
	// None in the listing means the listing left them out.
	members := admins.Members
	if len(members) == 0 {
		detail, err := ws.GroupsV2.Get(ctx, iam.GetGroupRequest{Id: admins.Id})
		if err != nil {
			return nil, classifyDatabricksError(err)
		}
		members = detail.Members
	}
	if len(members) == 0 {
		return nil, errors.New("the workspace does not report the members of its admins group")
	}

	list := []any{}
	for i := range members {
		if members[i].Value == "" {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "databricks.workspaceAdmin", map[string]*llx.RawData{
			"__id":          llx.StringData("databricks.workspaceAdmin/" + members[i].Value),
			"id":            llx.StringData(members[i].Value),
			"displayName":   nonEmptyString(members[i].Display),
			"principalType": nonEmptyString(principalKindOfMember(members[i])),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// adminsGroup picks the admins group out of a listing.
func adminsGroup(groups []iam.Group) *iam.Group {
	for i := range groups {
		if groups[i].DisplayName == adminsGroupName {
			return &groups[i]
		}
	}
	return nil
}

// principalKindOfMember tells what kind of identity a SCIM group member is from
// its reference, which ends in the collection and the id, such as Users/123.
// Empty when the reference names no known collection.
func principalKindOfMember(m iam.ComplexValue) string {
	parts := strings.Split(m.Ref, "/")
	if len(parts) < 2 {
		return ""
	}
	switch parts[len(parts)-2] {
	case "Users":
		return principalKindUser
	case "Groups":
		return principalKindGroup
	case "ServicePrincipals":
		return principalKindServicePrincipal
	}
	return ""
}
