// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	groups_service "github.com/hashicorp/hcp-sdk-go/clients/cloud-iam/stable/2019-12-10/client/groups_service"
	iam_service "github.com/hashicorp/hcp-sdk-go/clients/cloud-iam/stable/2019-12-10/client/iam_service"
	sso_service "github.com/hashicorp/hcp-sdk-go/clients/cloud-iam/stable/2019-12-10/client/s_s_o_management_service"
	sp_service "github.com/hashicorp/hcp-sdk-go/clients/cloud-iam/stable/2019-12-10/client/service_principals_service"
	iammodels "github.com/hashicorp/hcp-sdk-go/clients/cloud-iam/stable/2019-12-10/models"
	org_service "github.com/hashicorp/hcp-sdk-go/clients/cloud-resource-manager/stable/2019-12-10/client/organization_service"
	project_service "github.com/hashicorp/hcp-sdk-go/clients/cloud-resource-manager/stable/2019-12-10/client/project_service"
	rmmodels "github.com/hashicorp/hcp-sdk-go/clients/cloud-resource-manager/stable/2019-12-10/models"
	cloud "github.com/hashicorp/hcp-sdk-go/clients/cloud-shared/v1/models"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

type mqlHcpIamServicePrincipalInternal struct {
	cacheOrgID       string
	cacheProjectID   string
	cachePrincipalID string
}

// mqlHcpOrganizationInternal holds lookups shared by every reference that
// points into the organization's IAM directory.
type mqlHcpOrganizationInternal struct {
	// allServicePrincipals covers the organization and every project in it,
	// unlike the servicePrincipals field. A failed fetch is kept too, so a
	// refusal is not requested again for every reference.
	allServicePrincipalsOnce sync.Once
	allServicePrincipals     []*mqlHcpIamServicePrincipal
	allServicePrincipalsErr  error
	// groupsByUser maps a user id to the groups listing it as a member.
	groupsByUserOnce sync.Once
	groupsByUser     map[string][]any
	groupsByUserErr  error
}

type mqlHcpIamUserInternal struct {
	cacheOrg *mqlHcpOrganization
}

type mqlHcpIamGroupInternal struct {
	cacheOrg *mqlHcpOrganization
	// cacheMemberCount is the count the group list reported, 0 when the API
	// left it out.
	cacheMemberCount int64
	membersLock      sync.Mutex
	membersFetched   bool
	cacheMembers     []*iammodels.HashicorpCloudIamGroupMember
}

type mqlHcpIamRoleAssignmentInternal struct {
	cacheProjectID string
}

type mqlHcpIamSsoConfigurationInternal struct {
	cacheOrg         *mqlHcpOrganization
	cacheCertificate string
}

// servicePrincipals lists the organization-scoped service principals.
func (r *mqlHcpOrganization) servicePrincipals() ([]any, error) {
	conn := hcpConn(r.MqlRuntime)
	client := sp_service.New(conn.Transport(), nil)

	out := []any{}
	var nextToken *string
	for {
		params := sp_service.NewServicePrincipalsServiceListOrganizationServicePrincipalsParams()
		params.OrganizationID = r.Id.Data
		params.PaginationNextPageToken = nextToken
		resp, err := client.ServicePrincipalsServiceListOrganizationServicePrincipals(params, nil)
		if err != nil {
			// The service principal may lack IAM read permission on the org, or
			// IAM may be unavailable. Without structured errors, degrade to
			// whatever was retrieved (with a warning that reports the count).
			if !plugin.StructuredErrors() && isServiceUnavailable(err) {
				log.Warn().Str("org", r.Id.Data).Int("retrieved", len(out)).
					Msg("hcp: stopped listing organization service principals (service unavailable or permission denied)")
				return out, nil
			}
			return nil, classifyServiceError(err)
		}
		if resp.Payload == nil {
			break
		}
		for _, sp := range resp.Payload.ServicePrincipals {
			res, err := newMqlHcpIamServicePrincipal(r.MqlRuntime, r.Id.Data, sp)
			if err != nil {
				return nil, err
			}
			out = append(out, res)
		}
		if resp.Payload.Pagination == nil || resp.Payload.Pagination.NextPageToken == "" {
			break
		}
		token := resp.Payload.Pagination.NextPageToken
		nextToken = &token
	}
	return out, nil
}

// servicePrincipals lists the project-scoped service principals.
func (r *mqlHcpProject) servicePrincipals() ([]any, error) {
	oid, err := orgID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	conn := hcpConn(r.MqlRuntime)
	client := sp_service.New(conn.Transport(), nil)

	out := []any{}
	var nextToken *string
	for {
		params := sp_service.NewServicePrincipalsServiceListProjectServicePrincipalsParams()
		params.OrganizationID = oid
		params.ProjectID = r.Id.Data
		params.PaginationNextPageToken = nextToken
		resp, err := client.ServicePrincipalsServiceListProjectServicePrincipals(params, nil)
		if err != nil {
			// The service principal may lack IAM read permission on the project,
			// or IAM may be unavailable. Without structured errors, degrade to
			// whatever was retrieved (with a warning that reports the count).
			if !plugin.StructuredErrors() && isServiceUnavailable(err) {
				log.Warn().Str("project", r.Id.Data).Int("retrieved", len(out)).
					Msg("hcp: stopped listing project service principals (service unavailable or permission denied)")
				return out, nil
			}
			return nil, classifyServiceError(err)
		}
		if resp.Payload == nil {
			break
		}
		for _, sp := range resp.Payload.ServicePrincipals {
			res, err := newMqlHcpIamServicePrincipal(r.MqlRuntime, oid, sp)
			if err != nil {
				return nil, err
			}
			out = append(out, res)
		}
		if resp.Payload.Pagination == nil || resp.Payload.Pagination.NextPageToken == "" {
			break
		}
		token := resp.Payload.Pagination.NextPageToken
		nextToken = &token
	}
	return out, nil
}

func newMqlHcpIamServicePrincipal(runtime *plugin.Runtime, orgID string, sp *iammodels.HashicorpCloudIamServicePrincipal) (*mqlHcpIamServicePrincipal, error) {
	// Scope the cache key by org and project so an organization-level and a
	// project-level principal that happen to share an id cannot collide.
	res, err := CreateResource(runtime, "hcp.iam.servicePrincipal", map[string]*llx.RawData{
		"__id":         llx.StringData("hcp.iam.servicePrincipal/" + orgID + "/" + sp.ProjectID + "/" + sp.ID),
		"id":           llx.StringData(sp.ID),
		"name":         llx.StringData(sp.Name),
		"resourceName": llx.StringData(sp.ResourceName),
		"createdAt":    llx.TimeDataPtr(strfmtTime(sp.CreatedAt)),
	})
	if err != nil {
		return nil, err
	}
	principal := res.(*mqlHcpIamServicePrincipal)
	principal.cacheOrgID = orgID
	principal.cacheProjectID = sp.ProjectID
	principal.cachePrincipalID = sp.ID
	return principal, nil
}

// project resolves the project the principal is scoped to, or null for an
// organization-level principal.
func (r *mqlHcpIamServicePrincipal) project() (*mqlHcpProject, error) {
	return projectRef(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

// keys lists the access keys issued to the service principal.
func (r *mqlHcpIamServicePrincipal) keys() ([]any, error) {
	conn := hcpConn(r.MqlRuntime)
	client := sp_service.New(conn.Transport(), nil)

	var keys []*iammodels.HashicorpCloudIamServicePrincipalKey
	if r.cacheProjectID != "" {
		params := sp_service.NewServicePrincipalsServiceGetProjectServicePrincipalParams()
		params.OrganizationID = r.cacheOrgID
		params.ProjectID = r.cacheProjectID
		params.PrincipalID = r.cachePrincipalID
		resp, err := client.ServicePrincipalsServiceGetProjectServicePrincipal(params, nil)
		if err != nil {
			return nil, err
		}
		if resp.Payload != nil {
			keys = resp.Payload.Keys
		}
	} else {
		params := sp_service.NewServicePrincipalsServiceGetOrganizationServicePrincipalParams()
		params.OrganizationID = r.cacheOrgID
		params.PrincipalID = r.cachePrincipalID
		resp, err := client.ServicePrincipalsServiceGetOrganizationServicePrincipal(params, nil)
		if err != nil {
			return nil, err
		}
		if resp.Payload != nil {
			keys = resp.Payload.Keys
		}
	}

	out := []any{}
	for _, k := range keys {
		res, err := CreateResource(r.MqlRuntime, "hcp.iam.servicePrincipal.key", map[string]*llx.RawData{
			"__id":         llx.StringData("hcp.iam.servicePrincipal.key/" + k.ResourceName),
			"clientId":     llx.StringData(k.ClientID),
			"resourceName": llx.StringData(k.ResourceName),
			"state":        llx.StringData(enumStr(k.State)),
			"createdAt":    llx.TimeDataPtr(strfmtTime(k.CreatedAt)),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// classifyError gives an SDK error the kind its HTTP status stands for. An
// error without a status (a transport failure, a body the SDK cannot decode)
// is returned as is.
func classifyError(err error) error {
	var ce codeError
	if err == nil || !errors.As(err, &ce) {
		return err
	}
	switch code := ce.Code(); {
	case code == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case code == http.StatusForbidden:
		return llx.Forbidden(err)
	case code == http.StatusNotFound:
		return llx.NotFound(err)
	case code == http.StatusTooManyRequests:
		return llx.TooManyRequests(err)
	case code >= http.StatusInternalServerError:
		return llx.Unavailable(err)
	default:
		return err
	}
}

// listPages walks a paginated HCP list, passing each page's token to fetch and
// returning the collected items. A token the API already handed out means the
// walk is not advancing, which is an error rather than an endless loop.
func listPages[T any](fetch func(token *string) ([]T, *cloud.HashicorpCloudCommonPaginationResponse, error)) ([]T, error) {
	out := []T{}
	seen := map[string]bool{}
	var token *string
	for {
		items, page, err := fetch(token)
		if err != nil {
			return nil, classifyError(err)
		}
		out = append(out, items...)
		if page == nil || page.NextPageToken == "" {
			return out, nil
		}
		next := page.NextPageToken
		if seen[next] {
			return nil, fmt.Errorf("hcp: pagination is not advancing, page token returned twice after %d items", len(out))
		}
		seen[next] = true
		token = &next
	}
}

// connOrganization returns the organization the connection is rooted at. The
// root resource caches it, so its users, groups, roles and service principals
// are listed once however many references resolve through them.
func connOrganization(runtime *plugin.Runtime) (*mqlHcpOrganization, error) {
	root, err := CreateResource(runtime, "hcp", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	org := root.(*mqlHcp).GetOrganization()
	if org.Error != nil {
		return nil, classifyError(org.Error)
	}
	if org.Data == nil {
		return nil, errors.New("hcp organization could not be resolved")
	}
	return org.Data, nil
}

// identityTypes returns the ways a user can authenticate. The API reports the
// complete list and a single value; the single one is used only when the list
// is absent.
func identityTypes(u *iammodels.HashicorpCloudIamUserPrincipal) []string {
	raw := u.IdentityTypes
	if len(raw) == 0 {
		raw = []*iammodels.HashicorpCloudIamUserPrincipalIdentityType{u.IdentityType}
	}
	out := []string{}
	for _, t := range raw {
		if s := enumStr(t); s != "" && s != "UNSET" {
			out = append(out, s)
		}
	}
	return out
}

// users lists the members of the organization.
func (r *mqlHcpOrganization) users() ([]any, error) {
	client := iam_service.New(hcpConn(r.MqlRuntime).Transport(), nil)
	users, err := listPages(func(token *string) ([]*iammodels.HashicorpCloudIamUserPrincipal, *cloud.HashicorpCloudCommonPaginationResponse, error) {
		params := iam_service.NewIamServiceListUserPrincipalsByOrganizationParams()
		params.OrganizationID = r.Id.Data
		params.PaginationNextPageToken = token
		resp, err := client.IamServiceListUserPrincipalsByOrganization(params, nil)
		if err != nil || resp.Payload == nil {
			return nil, nil, err
		}
		return resp.Payload.UserPrincipals, resp.Payload.Pagination, nil
	})
	if err != nil {
		return nil, err
	}

	out := []any{}
	for _, u := range users {
		if u == nil {
			continue
		}
		var syncedAt *time.Time
		if u.TfcSynchronizedAt != nil {
			syncedAt = strfmtTime(*u.TfcSynchronizedAt)
		}
		res, err := CreateResource(r.MqlRuntime, "hcp.iam.user", map[string]*llx.RawData{
			"__id":              llx.StringData("hcp.iam.user/" + r.Id.Data + "/" + u.ID),
			"id":                llx.StringData(u.ID),
			"name":              llx.StringData(u.FullName),
			"email":             llx.StringData(u.Email),
			"identityTypes":     llx.ArrayData(strSlice(identityTypes(u)), types.String),
			"scimSynchronized":  llx.BoolData(u.ScimSynchronized),
			"subject":           llx.StringData(u.Subject),
			"tfcSynchronizedAt": llx.TimeDataPtr(syncedAt),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlHcpIamUser).cacheOrg = r
		out = append(out, res)
	}
	return out, nil
}

// groups lists the user groups of the organization.
func (r *mqlHcpOrganization) groups() ([]any, error) {
	client := groups_service.New(hcpConn(r.MqlRuntime).Transport(), nil)
	groups, err := listPages(func(token *string) ([]*iammodels.HashicorpCloudIamGroup, *cloud.HashicorpCloudCommonPaginationResponse, error) {
		params := groups_service.NewGroupsServiceListGroupsParams()
		params.ParentResourceName = "organization/" + r.Id.Data
		params.PaginationNextPageToken = token
		resp, err := client.GroupsServiceListGroups(params, nil)
		if err != nil || resp.Payload == nil {
			return nil, nil, err
		}
		return resp.Payload.Groups, resp.Payload.Pagination, nil
	})
	if err != nil {
		return nil, err
	}

	out := []any{}
	for _, g := range groups {
		if g == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "hcp.iam.group", map[string]*llx.RawData{
			"__id":             llx.StringData("hcp.iam.group/" + r.Id.Data + "/" + g.ResourceID),
			"id":               llx.StringData(g.ResourceID),
			"name":             llx.StringData(g.DisplayName),
			"resourceName":     llx.StringData(g.ResourceName),
			"description":      llx.StringData(g.Description),
			"scimSynchronized": llx.BoolData(g.ScimSynchronized),
			"createdAt":        llx.TimeDataPtr(strfmtTime(g.CreatedAt)),
			"updatedAt":        llx.TimeDataPtr(strfmtTime(g.UpdatedAt)),
		})
		if err != nil {
			return nil, err
		}
		group := res.(*mqlHcpIamGroup)
		group.cacheOrg = r
		group.cacheMemberCount = int64(g.MemberCount)
		out = append(out, group)
	}
	return out, nil
}

// fetchMembers lists the group's members once.
func (r *mqlHcpIamGroup) fetchMembers() ([]*iammodels.HashicorpCloudIamGroupMember, error) {
	r.membersLock.Lock()
	defer r.membersLock.Unlock()
	if r.membersFetched {
		return r.cacheMembers, nil
	}
	client := groups_service.New(hcpConn(r.MqlRuntime).Transport(), nil)
	members, err := listPages(func(token *string) ([]*iammodels.HashicorpCloudIamGroupMember, *cloud.HashicorpCloudCommonPaginationResponse, error) {
		params := groups_service.NewGroupsServiceListGroupMembersParams()
		params.ResourceName = r.ResourceName.Data
		params.PaginationNextPageToken = token
		resp, err := client.GroupsServiceListGroupMembers(params, nil)
		if err != nil || resp.Payload == nil {
			return nil, nil, err
		}
		return resp.Payload.Members, resp.Payload.Pagination, nil
	})
	if err != nil {
		return nil, err
	}
	r.cacheMembers = members
	r.membersFetched = true
	return members, nil
}

// memberCount reports the count from the group list. The SDK decodes a count
// the API left out as 0, so a 0 is confirmed against the member list.
func (r *mqlHcpIamGroup) memberCount() (int64, error) {
	if r.cacheMemberCount > 0 {
		return r.cacheMemberCount, nil
	}
	members, err := r.fetchMembers()
	if err != nil {
		return 0, err
	}
	return int64(len(members)), nil
}

// members resolves the group's members to the organization's users.
func (r *mqlHcpIamGroup) members() ([]any, error) {
	members, err := r.fetchMembers()
	if err != nil {
		return nil, err
	}
	out := []any{}
	if len(members) == 0 {
		return out, nil
	}
	users := r.cacheOrg.GetUsers()
	if users.Error != nil {
		return nil, users.Error
	}
	byID := make(map[string]any, len(users.Data))
	for _, u := range users.Data {
		byID[u.(*mqlHcpIamUser).Id.Data] = u
	}
	for _, m := range members {
		if m == nil {
			continue
		}
		user, ok := byID[m.ID]
		if !ok {
			log.Debug().Str("group", r.Id.Data).Str("member", m.ID).Msg("hcp: group member is not a user of the organization")
			continue
		}
		out = append(out, user)
	}
	return out, nil
}

// groups returns the groups the user belongs to, from an index built once for
// the organization with one member list per group.
func (r *mqlHcpIamUser) groups() ([]any, error) {
	org := r.cacheOrg
	org.groupsByUserOnce.Do(func() {
		org.groupsByUser, org.groupsByUserErr = org.userGroupIndex()
	})
	if org.groupsByUserErr != nil {
		return nil, org.groupsByUserErr
	}
	if groups, ok := org.groupsByUser[r.Id.Data]; ok {
		return groups, nil
	}
	return []any{}, nil
}

func (r *mqlHcpOrganization) userGroupIndex() (map[string][]any, error) {
	groups := r.GetGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	index := map[string][]any{}
	for _, g := range groups.Data {
		members, err := g.(*mqlHcpIamGroup).fetchMembers()
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			if m != nil {
				index[m.ID] = append(index[m.ID], g)
			}
		}
	}
	return index, nil
}

// owner resolves the owner's principal id to one of the organization's users.
func (r *mqlHcpOrganization) owner() (*mqlHcpIamUser, error) {
	user, err := r.userByID(r.OwnerId.Data)
	if err != nil {
		return nil, err
	}
	if user == nil {
		r.Owner.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return user, nil
}

// userByID returns the organization's user with the id, or nil when there is
// none.
func (r *mqlHcpOrganization) userByID(id string) (*mqlHcpIamUser, error) {
	if id == "" {
		return nil, nil
	}
	users := r.GetUsers()
	if users.Error != nil {
		return nil, users.Error
	}
	for _, u := range users.Data {
		if user := u.(*mqlHcpIamUser); user.Id.Data == id {
			return user, nil
		}
	}
	return nil, nil
}

// roleByID returns the organization's role with the id, or nil when the
// organization does not list it.
func (r *mqlHcpOrganization) roleByID(id string) (*mqlHcpIamRole, error) {
	if id == "" {
		return nil, nil
	}
	roles := r.GetRoles()
	if roles.Error != nil {
		return nil, roles.Error
	}
	for _, x := range roles.Data {
		if role := x.(*mqlHcpIamRole); role.Id.Data == id {
			return role, nil
		}
	}
	return nil, nil
}

// servicePrincipalByID looks an id up among the service principals of the
// organization and all its projects, or returns nil when there is none.
func (r *mqlHcpOrganization) servicePrincipalByID(id string) (*mqlHcpIamServicePrincipal, error) {
	r.allServicePrincipalsOnce.Do(func() {
		r.allServicePrincipals, r.allServicePrincipalsErr = r.listAllServicePrincipals()
	})
	if r.allServicePrincipalsErr != nil {
		return nil, r.allServicePrincipalsErr
	}
	for _, sp := range r.allServicePrincipals {
		if sp.Id.Data == id {
			return sp, nil
		}
	}
	return nil, nil
}

func (r *mqlHcpOrganization) listAllServicePrincipals() ([]*mqlHcpIamServicePrincipal, error) {
	client := sp_service.New(hcpConn(r.MqlRuntime).Transport(), nil)
	include := string(iammodels.HashicorpCloudIamListOrganizationServicePrincipalsRequestIncludeLevelsALL)
	sps, err := listPages(func(token *string) ([]*iammodels.HashicorpCloudIamServicePrincipal, *cloud.HashicorpCloudCommonPaginationResponse, error) {
		params := sp_service.NewServicePrincipalsServiceListOrganizationServicePrincipalsParams()
		params.OrganizationID = r.Id.Data
		params.Include = &include
		params.PaginationNextPageToken = token
		resp, err := client.ServicePrincipalsServiceListOrganizationServicePrincipals(params, nil)
		if err != nil || resp.Payload == nil {
			return nil, nil, err
		}
		return resp.Payload.ServicePrincipals, resp.Payload.Pagination, nil
	})
	if err != nil {
		return nil, err
	}
	out := []*mqlHcpIamServicePrincipal{}
	for _, sp := range sps {
		if sp == nil {
			continue
		}
		res, err := newMqlHcpIamServicePrincipal(r.MqlRuntime, r.Id.Data, sp)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// roles lists the roles that can be granted in the organization.
func (r *mqlHcpOrganization) roles() ([]any, error) {
	client := org_service.New(hcpConn(r.MqlRuntime).Transport(), nil)
	roles, err := listPages(func(token *string) ([]*rmmodels.HashicorpCloudResourcemanagerRole, *cloud.HashicorpCloudCommonPaginationResponse, error) {
		params := org_service.NewOrganizationServiceListRolesParams()
		params.ID = r.Id.Data
		params.PaginationNextPageToken = token
		resp, err := client.OrganizationServiceListRoles(params, nil)
		if err != nil || resp.Payload == nil {
			return nil, nil, err
		}
		return resp.Payload.Roles, resp.Payload.Pagination, nil
	})
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, role := range roles {
		if role == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "hcp.iam.role", map[string]*llx.RawData{
			"__id":        llx.StringData("hcp.iam.role/" + r.Id.Data + "/" + role.ID),
			"id":          llx.StringData(role.ID),
			"title":       llx.StringData(role.Title),
			"description": llx.StringData(role.Description),
			"permissions": llx.ArrayData(strSlice(role.Permissions), types.String),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// roleGrant is one role held by one principal.
type roleGrant struct {
	roleID        string
	principalType string
	principalID   string
}

// policyGrants flattens an IAM policy into one grant per role and principal,
// dropping repeats.
func policyGrants(policy *rmmodels.HashicorpCloudResourcemanagerPolicy) []roleGrant {
	out := []roleGrant{}
	if policy == nil {
		return out
	}
	seen := map[roleGrant]bool{}
	for _, b := range policy.Bindings {
		if b == nil {
			continue
		}
		for _, m := range b.Members {
			if m == nil {
				continue
			}
			g := roleGrant{roleID: b.RoleID, principalType: enumStr(m.MemberType), principalID: m.MemberID}
			if seen[g] {
				continue
			}
			seen[g] = true
			out = append(out, g)
		}
	}
	return out
}

// roleAssignments lists the roles granted on the organization.
func (r *mqlHcpOrganization) roleAssignments() ([]any, error) {
	client := org_service.New(hcpConn(r.MqlRuntime).Transport(), nil)
	params := org_service.NewOrganizationServiceGetIamPolicyParams()
	params.ID = r.Id.Data
	resp, err := client.OrganizationServiceGetIamPolicy(params, nil)
	if err != nil {
		return nil, classifyError(err)
	}
	if resp.Payload == nil {
		return []any{}, nil
	}
	return newMqlHcpIamRoleAssignments(r.MqlRuntime, "organization/"+r.Id.Data, "", resp.Payload.Policy)
}

// roleAssignments lists the roles granted on the project.
func (r *mqlHcpProject) roleAssignments() ([]any, error) {
	client := project_service.New(hcpConn(r.MqlRuntime).Transport(), nil)
	params := project_service.NewProjectServiceGetIamPolicyParams()
	params.ID = r.Id.Data
	resp, err := client.ProjectServiceGetIamPolicy(params, nil)
	if err != nil {
		return nil, classifyError(err)
	}
	if resp.Payload == nil {
		return []any{}, nil
	}
	return newMqlHcpIamRoleAssignments(r.MqlRuntime, "project/"+r.Id.Data, r.Id.Data, resp.Payload.Policy)
}

func newMqlHcpIamRoleAssignments(runtime *plugin.Runtime, scope, projectID string, policy *rmmodels.HashicorpCloudResourcemanagerPolicy) ([]any, error) {
	out := []any{}
	for _, g := range policyGrants(policy) {
		res, err := CreateResource(runtime, "hcp.iam.roleAssignment", map[string]*llx.RawData{
			"__id":          llx.StringData("hcp.iam.roleAssignment/" + scope + "/" + g.roleID + "/" + g.principalType + "/" + g.principalID),
			"roleId":        llx.StringData(g.roleID),
			"principalType": llx.StringData(g.principalType),
			"principalId":   llx.StringData(g.principalID),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlHcpIamRoleAssignment).cacheProjectID = projectID
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlHcpIamRoleAssignment) role() (*mqlHcpIamRole, error) {
	org, err := connOrganization(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	role, err := org.roleByID(r.RoleId.Data)
	if err != nil {
		return nil, err
	}
	if role == nil {
		r.Role.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return role, nil
}

func (r *mqlHcpIamRoleAssignment) user() (*mqlHcpIamUser, error) {
	if r.PrincipalType.Data == string(rmmodels.HashicorpCloudResourcemanagerPolicyBindingMemberTypeUSER) {
		org, err := connOrganization(r.MqlRuntime)
		if err != nil {
			return nil, err
		}
		user, err := org.userByID(r.PrincipalId.Data)
		if err != nil {
			return nil, err
		}
		if user != nil {
			return user, nil
		}
	}
	r.User.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlHcpIamRoleAssignment) group() (*mqlHcpIamGroup, error) {
	if r.PrincipalType.Data == string(rmmodels.HashicorpCloudResourcemanagerPolicyBindingMemberTypeGROUP) {
		org, err := connOrganization(r.MqlRuntime)
		if err != nil {
			return nil, err
		}
		groups := org.GetGroups()
		if groups.Error != nil {
			return nil, groups.Error
		}
		for _, g := range groups.Data {
			if group := g.(*mqlHcpIamGroup); group.Id.Data == r.PrincipalId.Data {
				return group, nil
			}
		}
	}
	r.Group.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlHcpIamRoleAssignment) servicePrincipal() (*mqlHcpIamServicePrincipal, error) {
	if r.PrincipalType.Data == string(rmmodels.HashicorpCloudResourcemanagerPolicyBindingMemberTypeSERVICEPRINCIPAL) {
		org, err := connOrganization(r.MqlRuntime)
		if err != nil {
			return nil, err
		}
		sp, err := org.servicePrincipalByID(r.PrincipalId.Data)
		if err != nil {
			return nil, err
		}
		if sp != nil {
			return sp, nil
		}
	}
	r.ServicePrincipal.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// project resolves the project the role is granted on, or null for a role
// granted on the organization.
func (r *mqlHcpIamRoleAssignment) project() (*mqlHcpProject, error) {
	return projectRef(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

// ssoEnabled reports whether the organization signs users in through an
// external identity provider.
func (r *mqlHcpOrganization) ssoEnabled() (bool, error) {
	client := iam_service.New(hcpConn(r.MqlRuntime).Transport(), nil)
	params := iam_service.NewIamServiceGetOrganizationAuthMetadataParams()
	params.OrganizationID = r.Id.Data
	resp, err := client.IamServiceGetOrganizationAuthMetadata(params, nil)
	if err != nil {
		return false, classifyError(err)
	}
	if resp.Payload == nil {
		return false, errors.New("hcp returned no authentication metadata for the organization")
	}
	return resp.Payload.SsoEnabled, nil
}

// ssoConfigurations lists the organization's single sign-on configurations.
// The API addresses them by protocol, one each, and takes no page token.
func (r *mqlHcpOrganization) ssoConfigurations() ([]any, error) {
	client := sso_service.New(hcpConn(r.MqlRuntime).Transport(), nil)
	params := sso_service.NewSSOManagementServiceListSSOConfigurationsParams()
	params.OrganizationID = r.Id.Data
	resp, err := client.SSOManagementServiceListSSOConfigurations(params, nil)
	if err != nil {
		return nil, classifyError(err)
	}
	out := []any{}
	if resp.Payload == nil {
		return out, nil
	}
	for _, c := range resp.Payload.Configurations {
		if c == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "hcp.iam.ssoConfiguration", ssoConfigurationArgs(r.Id.Data, c))
		if err != nil {
			return nil, err
		}
		config := res.(*mqlHcpIamSsoConfiguration)
		config.cacheOrg = r
		if c.Saml != nil {
			config.cacheCertificate = c.Saml.Certificate
		}
		out = append(out, config)
	}
	return out, nil
}

// ssoConfigurationArgs maps a single sign-on configuration. The SAML fields
// are null when the configuration carries no SAML details.
func ssoConfigurationArgs(orgID string, c *iammodels.HashicorpCloudIamSSOConfig) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":          llx.StringData("hcp.iam.ssoConfiguration/" + orgID + "/" + enumStr(c.Type)),
		"type":          llx.StringData(enumStr(c.Type)),
		"defaultRoleId": llx.StringData(c.DefaultRole),
		"createdAt":     llx.TimeDataPtr(strfmtTime(c.CreatedAt)),
		"updatedAt":     llx.TimeDataPtr(strfmtTime(c.UpdatedAt)),
		"emailDomains":  llx.NilData,
		"entityId":      llx.NilData,
		"signinUrl":     llx.NilData,
		"signoutUrl":    llx.NilData,
	}
	if c.Saml != nil {
		args["emailDomains"] = llx.ArrayData(strSlice(c.Saml.EmailDomains), types.String)
		args["entityId"] = llx.StringData(c.Saml.EntityID)
		args["signinUrl"] = llx.StringData(c.Saml.SigninURL)
		args["signoutUrl"] = llx.StringData(c.Saml.SignoutURL)
	}
	return args
}

func (r *mqlHcpIamSsoConfiguration) defaultRole() (*mqlHcpIamRole, error) {
	role, err := r.cacheOrg.roleByID(r.DefaultRoleId.Data)
	if err != nil {
		return nil, err
	}
	if role == nil {
		r.DefaultRole.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return role, nil
}

func (r *mqlHcpIamSsoConfiguration) certificateNotAfter() (*time.Time, error) {
	return certificateNotAfter(r.cacheCertificate)
}

// certificateNotAfter reads the end of validity from a certificate in PEM form
// or as bare base64 DER, the two forms identity providers hand out. An absent
// certificate has no expiry.
func certificateNotAfter(raw string) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var der []byte
	if block, _ := pem.Decode([]byte(raw)); block != nil {
		der = block.Bytes
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(raw), ""))
		if err != nil {
			return nil, llx.MalformedData(fmt.Errorf("single sign-on certificate is neither PEM nor base64: %w", err))
		}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("cannot parse single sign-on certificate: %w", err))
	}
	return &cert.NotAfter, nil
}
