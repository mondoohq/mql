// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/credentials"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/ec2credentials"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/endpoints"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/projectendpoints"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/regions"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/services"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/trusts"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// resolveUser resolves a Keystone user by ID into a typed reference, marking
// the field null when the ID is empty. Mirrors resolveProject.
func resolveUser(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlOpenstackUser]) (*mqlOpenstackUser, error) {
	if id == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, "openstack.user", map[string]*llx.RawData{"id": llx.StringData(id)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackUser), nil
}

// ---- openstack.credential ----

func (r *mqlOpenstackCredential) id() (string, error) {
	return "openstack.credential/" + r.Id.Data, nil
}

func initOpenstackCredential(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	id, ok := stringArg(args, "id")
	if !ok || id == "" {
		return args, nil, nil
	}
	root, err := CreateResource(runtime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	list := root.(*mqlOpenstack).GetCredentials()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	for _, raw := range list.Data {
		c := raw.(*mqlOpenstackCredential)
		if c.Id.Data == id {
			return args, c, nil
		}
	}
	initSyntheticID("openstack.credential", "id", args)
	return args, nil, nil
}

type mqlOpenstackCredentialInternal struct {
	cacheUserID    string
	cacheProjectID string
}

func (o *mqlOpenstack) credentials() ([]any, error) {
	c := conn(o.MqlRuntime)
	client, err := c.IdentityClient()
	if err != nil {
		return nil, err
	}
	pages, err := credentials.List(client, nil).AllPages(ctx())
	if err != nil {
		if translateOpenstackError(err) == nil {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := credentials.ExtractCredentials(pages)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(items))
	for _, cred := range items {
		// The credential blob holds secret material (e.g. the ec2 secret key)
		// and is deliberately not exposed.
		res, err := CreateResource(o.MqlRuntime, "openstack.credential", map[string]*llx.RawData{
			"__id": llx.StringData("openstack.credential/" + cred.ID),
			"id":   llx.StringData(cred.ID),
			"type": llx.StringData(cred.Type),
		})
		if err != nil {
			return nil, err
		}
		mqlCred := res.(*mqlOpenstackCredential)
		mqlCred.cacheUserID = cred.UserID
		mqlCred.cacheProjectID = cred.ProjectID
		out = append(out, mqlCred)
	}
	return out, nil
}

func (r *mqlOpenstackCredential) user() (*mqlOpenstackUser, error) {
	return resolveUser(r.MqlRuntime, r.cacheUserID, &r.User)
}

func (r *mqlOpenstackCredential) project() (*mqlOpenstackProject, error) {
	return resolveProject(r.MqlRuntime, r.cacheProjectID, &r.Project)
}

// ---- openstack.ec2Credential ----

func (r *mqlOpenstackEc2Credential) id() (string, error) {
	return "openstack.ec2Credential/" + r.Access.Data, nil
}

func initOpenstackEc2Credential(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	access, ok := stringArg(args, "access")
	if !ok || access == "" {
		return args, nil, nil
	}
	// EC2 credentials are listed per user (no global list endpoint), so a
	// by-access lookup can't resolve against a root list. Synthesize an __id
	// so a direct openstack.ec2Credential("access") reference stays addressable.
	initSyntheticID("openstack.ec2Credential", "access", args)
	return args, nil, nil
}

type mqlOpenstackEc2CredentialInternal struct {
	cacheUserID    string
	cacheProjectID string
	cacheTrustID   string
}

func (r *mqlOpenstackUser) ec2Credentials() ([]any, error) {
	c := conn(r.MqlRuntime)
	client, err := c.IdentityClient()
	if err != nil {
		return nil, err
	}
	pages, err := ec2credentials.List(client, r.Id.Data).AllPages(ctx())
	if err != nil {
		if translateOpenstackError(err) == nil {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := ec2credentials.ExtractCredentials(pages)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(items))
	for _, cred := range items {
		// The secret key (cred.Secret) is deliberately not exposed.
		res, err := CreateResource(r.MqlRuntime, "openstack.ec2Credential", map[string]*llx.RawData{
			"__id":   llx.StringData("openstack.ec2Credential/" + cred.Access),
			"access": llx.StringData(cred.Access),
		})
		if err != nil {
			return nil, err
		}
		mqlCred := res.(*mqlOpenstackEc2Credential)
		mqlCred.cacheUserID = cred.UserID
		mqlCred.cacheProjectID = cred.TenantID
		mqlCred.cacheTrustID = cred.TrustID
		out = append(out, mqlCred)
	}
	return out, nil
}

func (r *mqlOpenstackEc2Credential) user() (*mqlOpenstackUser, error) {
	return resolveUser(r.MqlRuntime, r.cacheUserID, &r.User)
}

func (r *mqlOpenstackEc2Credential) project() (*mqlOpenstackProject, error) {
	return resolveProject(r.MqlRuntime, r.cacheProjectID, &r.Project)
}

func (r *mqlOpenstackEc2Credential) trust() (*mqlOpenstackTrust, error) {
	if r.cacheTrustID == "" {
		r.Trust.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "openstack.trust", map[string]*llx.RawData{
		"id": llx.StringData(r.cacheTrustID),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackTrust), nil
}

// ---- openstack.trust ----

func (r *mqlOpenstackTrust) id() (string, error) {
	return "openstack.trust/" + r.Id.Data, nil
}

func initOpenstackTrust(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	id, ok := stringArg(args, "id")
	if !ok || id == "" {
		return args, nil, nil
	}
	root, err := CreateResource(runtime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	list := root.(*mqlOpenstack).GetTrusts()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	for _, raw := range list.Data {
		t := raw.(*mqlOpenstackTrust)
		if t.Id.Data == id {
			return args, t, nil
		}
	}
	initSyntheticID("openstack.trust", "id", args)
	return args, nil, nil
}

type mqlOpenstackTrustInternal struct {
	cacheTrusteeUserID      string
	cacheTrustorUserID      string
	cacheProjectID          string
	cacheRedelegatedTrustID string
	cacheRoleIDs            []string
}

func (r *mqlOpenstackTrust) roles() ([]any, error) {
	return rolesByID(r.MqlRuntime, r.cacheRoleIDs)
}

func (o *mqlOpenstack) trusts() ([]any, error) {
	c := conn(o.MqlRuntime)
	client, err := c.IdentityClient()
	if err != nil {
		return nil, err
	}
	pages, err := trusts.List(client, nil).AllPages(ctx())
	if err != nil {
		if translateOpenstackError(err) == nil {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := trusts.ExtractTrusts(pages)
	if err != nil {
		return nil, err
	}

	return newMqlOpenstackTrusts(o.MqlRuntime, items)
}

// trustArgs maps a trust onto the fields of openstack.trust and returns the ids
// of its roles. now is the time the expiry is judged against.
func trustArgs(t trusts.Trust, now time.Time) (map[string]*llx.RawData, []string) {
	roleNames := make([]string, 0, len(t.Roles))
	roleIDs := make([]string, 0, len(t.Roles))
	for _, role := range t.Roles {
		roleNames = append(roleNames, role.Name)
		if role.ID != "" {
			roleIDs = append(roleIDs, role.ID)
		}
	}
	return map[string]*llx.RawData{
		"__id":              llx.StringData("openstack.trust/" + t.ID),
		"id":                llx.StringData(t.ID),
		"impersonation":     llx.BoolData(t.Impersonation),
		"roleNames":         stringSliceData(roleNames),
		"allowRedelegation": llx.BoolData(t.AllowRedelegation),
		"remainingUses":     llx.IntData(int64(t.RemainingUses)),
		"redelegationCount": llx.IntData(int64(t.RedelegationCount)),
		"expiresAt":         llx.TimeDataPtr(timePtr(t.ExpiresAt)),
		"expired":           llx.BoolDataPtr(expiredAt(t.ExpiresAt, now)),
		"deletedAt":         llx.TimeDataPtr(timePtr(t.DeletedAt)),
	}, roleIDs
}

// newMqlOpenstackTrusts turns trusts into resources. A trust has one id
// whichever list it came from, so the list of all trusts and the lists of one
// user yield the same object for it.
func newMqlOpenstackTrusts(runtime *plugin.Runtime, items []trusts.Trust) ([]any, error) {
	now := time.Now()
	out := make([]any, 0, len(items))
	for _, t := range items {
		args, roleIDs := trustArgs(t, now)
		res, err := CreateResource(runtime, "openstack.trust", args)
		if err != nil {
			return nil, err
		}
		mqlTrust := res.(*mqlOpenstackTrust)
		mqlTrust.cacheTrusteeUserID = t.TrusteeUserID
		mqlTrust.cacheTrustorUserID = t.TrustorUserID
		mqlTrust.cacheProjectID = t.ProjectID
		mqlTrust.cacheRedelegatedTrustID = t.RedelegatedTrustID
		mqlTrust.cacheRoleIDs = roleIDs
		out = append(out, mqlTrust)
	}
	return out, nil
}

// trustParty names the side of a trust a user is on.
type trustParty int

const (
	// trustPartyTrustor is the user who delegates.
	trustPartyTrustor trustParty = iota
	// trustPartyTrustee is the user who receives the delegation.
	trustPartyTrustee
)

// listUserTrusts reads the trusts one user is a party of, asking Keystone for
// that user and that side only. The list of all trusts is not used here: a
// token without admin scope may be refused it and still be allowed to list its
// own trusts. An empty user id sends no request, since Keystone would answer a
// list without a filter. The answer is filtered once more, so that a Keystone
// that ignores the query cannot attribute another user's trust to this one. A
// refusal is an error, so that it does not read as "no trusts".
func listUserTrusts(client *gophercloud.ServiceClient, userID string, party trustParty) ([]trusts.Trust, error) {
	if userID == "" {
		return nil, nil
	}
	opts := trusts.ListOpts{}
	if party == trustPartyTrustor {
		opts.TrustorUserID = userID
	} else {
		opts.TrusteeUserID = userID
	}
	pages, err := trusts.List(client, opts).AllPages(ctx())
	if err != nil {
		return nil, classifyResponseError(err)
	}
	items, err := trusts.ExtractTrusts(pages)
	if err != nil {
		return nil, err
	}
	out := make([]trusts.Trust, 0, len(items))
	for _, t := range items {
		id := t.TrusteeUserID
		if party == trustPartyTrustor {
			id = t.TrustorUserID
		}
		if id == userID {
			out = append(out, t)
		}
	}
	return out, nil
}

func (r *mqlOpenstackUser) userTrusts(party trustParty) ([]any, error) {
	client, err := conn(r.MqlRuntime).IdentityClient()
	if err != nil {
		return nil, err
	}
	items, err := listUserTrusts(client, r.Id.Data, party)
	if err != nil {
		return nil, err
	}
	return newMqlOpenstackTrusts(r.MqlRuntime, items)
}

func (r *mqlOpenstackUser) delegatedTrusts() ([]any, error) {
	return r.userTrusts(trustPartyTrustor)
}

func (r *mqlOpenstackUser) receivedTrusts() ([]any, error) {
	return r.userTrusts(trustPartyTrustee)
}

func (r *mqlOpenstackTrust) trustee() (*mqlOpenstackUser, error) {
	return resolveUser(r.MqlRuntime, r.cacheTrusteeUserID, &r.Trustee)
}

func (r *mqlOpenstackTrust) trustor() (*mqlOpenstackUser, error) {
	return resolveUser(r.MqlRuntime, r.cacheTrustorUserID, &r.Trustor)
}

func (r *mqlOpenstackTrust) project() (*mqlOpenstackProject, error) {
	return resolveProject(r.MqlRuntime, r.cacheProjectID, &r.Project)
}

func (r *mqlOpenstackTrust) redelegated() (*mqlOpenstackTrust, error) {
	if r.cacheRedelegatedTrustID == "" {
		r.Redelegated.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "openstack.trust", map[string]*llx.RawData{
		"id": llx.StringData(r.cacheRedelegatedTrustID),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackTrust), nil
}

// ---- openstack.identity.service ----

func (r *mqlOpenstackIdentityService) id() (string, error) {
	return "openstack.identity.service/" + r.Id.Data, nil
}

func initOpenstackIdentityService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	id, ok := stringArg(args, "id")
	if !ok || id == "" {
		return args, nil, nil
	}
	root, err := CreateResource(runtime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	list := root.(*mqlOpenstack).GetIdentityServices()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	for _, raw := range list.Data {
		s := raw.(*mqlOpenstackIdentityService)
		if s.Id.Data == id {
			return args, s, nil
		}
	}
	initSyntheticID("openstack.identity.service", "id", args)
	return args, nil, nil
}

func (o *mqlOpenstack) identityServices() ([]any, error) {
	c := conn(o.MqlRuntime)
	client, err := c.IdentityClient()
	if err != nil {
		return nil, err
	}
	pages, err := services.List(client, nil).AllPages(ctx())
	if err != nil {
		if translateOpenstackError(err) == nil {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := services.ExtractServices(pages)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(items))
	for _, s := range items {
		res, err := CreateResource(o.MqlRuntime, "openstack.identity.service", map[string]*llx.RawData{
			"__id":        llx.StringData("openstack.identity.service/" + s.ID),
			"id":          llx.StringData(s.ID),
			"name":        llx.StringData(s.Name),
			"type":        llx.StringData(s.Type),
			"description": llx.StringData(s.Description),
			"enabled":     llx.BoolData(s.Enabled),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// ---- openstack.identity.endpoint ----

type mqlOpenstackIdentityEndpointInternal struct {
	cacheRegion    string
	cacheServiceID string
}

func (r *mqlOpenstackIdentityEndpoint) id() (string, error) {
	return "openstack.identity.endpoint/" + r.Id.Data, nil
}

func initOpenstackIdentityEndpoint(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	id, ok := stringArg(args, "id")
	if !ok || id == "" {
		return args, nil, nil
	}
	root, err := CreateResource(runtime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	list := root.(*mqlOpenstack).GetIdentityEndpoints()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	for _, raw := range list.Data {
		e := raw.(*mqlOpenstackIdentityEndpoint)
		if e.Id.Data == id {
			return args, e, nil
		}
	}
	initSyntheticID("openstack.identity.endpoint", "id", args)
	return args, nil, nil
}

func (o *mqlOpenstack) identityEndpoints() ([]any, error) {
	c := conn(o.MqlRuntime)
	client, err := c.IdentityClient()
	if err != nil {
		return nil, err
	}
	pages, err := endpoints.List(client, nil).AllPages(ctx())
	if err != nil {
		if translateOpenstackError(err) == nil {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := endpoints.ExtractEndpoints(pages)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(items))
	for _, e := range items {
		res, err := CreateResource(o.MqlRuntime, "openstack.identity.endpoint", map[string]*llx.RawData{
			"__id":        llx.StringData("openstack.identity.endpoint/" + e.ID),
			"id":          llx.StringData(e.ID),
			"interface":   llx.StringData(string(e.Availability)),
			"name":        llx.StringData(e.Name),
			"url":         llx.StringData(e.URL),
			"enabled":     llx.BoolData(e.Enabled),
			"description": llx.StringData(e.Description),
		})
		if err != nil {
			return nil, err
		}
		mqlEndpoint := res.(*mqlOpenstackIdentityEndpoint)
		mqlEndpoint.cacheRegion = e.Region
		mqlEndpoint.cacheServiceID = e.ServiceID
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlOpenstackIdentityEndpoint) region() (*mqlOpenstackIdentityRegion, error) {
	if r.cacheRegion == "" {
		r.Region.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "openstack.identity.region", map[string]*llx.RawData{
		"id": llx.StringData(r.cacheRegion),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackIdentityRegion), nil
}

func (r *mqlOpenstackIdentityEndpoint) service() (*mqlOpenstackIdentityService, error) {
	if r.cacheServiceID == "" {
		r.Service.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "openstack.identity.service", map[string]*llx.RawData{
		"id": llx.StringData(r.cacheServiceID),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackIdentityService), nil
}

// listProjectEndpointIDs reads the ids of the endpoints associated with a
// project through the endpoint filter extension (OS-EP-FILTER), in the order
// of the answer and without repeats. An empty project id sends no request,
// since it would not name a project. A refusal is an error, so that it does
// not read as "no associated endpoints".
func listProjectEndpointIDs(client *gophercloud.ServiceClient, projectID string) ([]string, error) {
	if projectID == "" {
		return nil, nil
	}
	pages, err := projectendpoints.List(client, projectID).AllPages(ctx())
	if err != nil {
		return nil, classifyResponseError(err)
	}
	items, err := projectendpoints.ExtractEndpoints(pages)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, e := range items {
		if e.ID == "" {
			continue
		}
		if _, ok := seen[e.ID]; ok {
			continue
		}
		seen[e.ID] = struct{}{}
		ids = append(ids, e.ID)
	}
	return ids, nil
}

// listedEndpoints returns the endpoints of an endpoint list that have one of
// the ids, in the order of the ids. An id the list does not hold is left out.
func listedEndpoints(list []any, ids []string) []any {
	byID := make(map[string]*mqlOpenstackIdentityEndpoint, len(list))
	for _, raw := range list {
		if e, ok := raw.(*mqlOpenstackIdentityEndpoint); ok {
			byID[e.Id.Data] = e
		}
	}
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		if e, ok := byID[id]; ok {
			out = append(out, e)
		}
	}
	return out
}

// endpoints resolves the endpoints associated with the project through the
// endpoint list the connection already holds. A refused endpoint list is an
// error, not a shorter list.
func (r *mqlOpenstackProject) endpoints() ([]any, error) {
	client, err := conn(r.MqlRuntime).IdentityClient()
	if err != nil {
		return nil, err
	}
	ids, err := listProjectEndpointIDs(client, r.Id.Data)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return []any{}, nil
	}
	root, err := CreateResource(r.MqlRuntime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetIdentityEndpoints()
	if list.Error != nil {
		return nil, list.Error
	}
	return listedEndpoints(list.Data, ids), nil
}

// ---- openstack.identity.region ----

func (r *mqlOpenstackIdentityRegion) id() (string, error) {
	return "openstack.identity.region/" + r.Id.Data, nil
}

func initOpenstackIdentityRegion(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	id, ok := stringArg(args, "id")
	if !ok || id == "" {
		return args, nil, nil
	}
	root, err := CreateResource(runtime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	list := root.(*mqlOpenstack).GetRegions()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	for _, raw := range list.Data {
		reg := raw.(*mqlOpenstackIdentityRegion)
		if reg.Id.Data == id {
			return args, reg, nil
		}
	}
	initSyntheticID("openstack.identity.region", "id", args)
	return args, nil, nil
}

func (o *mqlOpenstack) regions() ([]any, error) {
	c := conn(o.MqlRuntime)
	client, err := c.IdentityClient()
	if err != nil {
		return nil, err
	}
	pages, err := regions.List(client, nil).AllPages(ctx())
	if err != nil {
		if translateOpenstackError(err) == nil {
			return []any{}, nil
		}
		return nil, err
	}
	items, err := regions.ExtractRegions(pages)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(items))
	for _, reg := range items {
		res, err := CreateResource(o.MqlRuntime, "openstack.identity.region", map[string]*llx.RawData{
			"__id":           llx.StringData("openstack.identity.region/" + reg.ID),
			"id":             llx.StringData(reg.ID),
			"description":    llx.StringData(reg.Description),
			"parentRegionId": llx.StringData(reg.ParentRegionID),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlOpenstackIdentityRegion) parentRegion() (*mqlOpenstackIdentityRegion, error) {
	if r.ParentRegionId.Data == "" {
		r.ParentRegion.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "openstack.identity.region", map[string]*llx.RawData{
		"id": llx.StringData(r.ParentRegionId.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackIdentityRegion), nil
}
