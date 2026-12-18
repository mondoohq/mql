// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/supabase/connection"
)

// organizationRecord is an entry of GET /v1/organizations.
type organizationRecord struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// organizationDetailRecord is the body of GET /v1/organizations/{slug}.
type organizationDetailRecord struct {
	Name      string   `json:"name"`
	Plan      string   `json:"plan"`
	OptInTags []string `json:"opt_in_tags"`
}

// organizationMemberRecord is an entry of GET /v1/organizations/{slug}/members.
type organizationMemberRecord struct {
	UserID     string `json:"user_id"`
	UserName   string `json:"user_name"`
	Email      string `json:"email"`
	RoleName   string `json:"role_name"`
	MfaEnabled bool   `json:"mfa_enabled"`
}

// mqlSupabaseOrganizationInternal memoizes the organization detail read, which
// feeds both plan and optInTags.
type mqlSupabaseOrganizationInternal struct {
	detailLock sync.Mutex
	detail     *organizationDetailRecord
}

// organizations lists the organizations the token can access, narrowed to the
// organization the connection is scoped to.
func (r *mqlSupabase) organizations() ([]any, error) {
	c := supabaseConn(r.MqlRuntime)

	var records []organizationRecord
	if err := c.Get(context.Background(), "/v1/organizations", nil, &records); err != nil {
		return nil, connection.Classify(err)
	}

	filter := c.OrganizationFilter()
	res := []any{}
	for _, rec := range records {
		if filter != "" && rec.Slug != filter {
			continue
		}
		org, err := CreateResource(r.MqlRuntime, "supabase.organization", map[string]*llx.RawData{
			"__id": llx.StringData(rec.Slug),
			"slug": llx.StringData(rec.Slug),
			"name": llx.StringData(rec.Name),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, org)
	}
	return res, nil
}

func (o *mqlSupabaseOrganization) id() (string, error) {
	return o.Slug.Data, nil
}

func (o *mqlSupabaseOrganization) fetchDetail() (*organizationDetailRecord, error) {
	o.detailLock.Lock()
	defer o.detailLock.Unlock()
	if o.detail != nil {
		return o.detail, nil
	}

	c := supabaseConn(o.MqlRuntime)
	var rec organizationDetailRecord
	if err := c.Get(context.Background(), "/v1/organizations/"+url.PathEscape(o.Slug.Data), nil, &rec); err != nil {
		return nil, connection.Classify(err)
	}
	o.detail = &rec
	return o.detail, nil
}

func (o *mqlSupabaseOrganization) plan() (string, error) {
	detail, err := o.fetchDetail()
	if err != nil {
		return "", err
	}
	return detail.Plan, nil
}

func (o *mqlSupabaseOrganization) optInTags() ([]any, error) {
	detail, err := o.fetchDetail()
	if err != nil {
		return nil, err
	}
	return strSliceToAny(detail.OptInTags), nil
}

func (o *mqlSupabaseOrganization) members() ([]any, error) {
	c := supabaseConn(o.MqlRuntime)

	var records []organizationMemberRecord
	path := "/v1/organizations/" + url.PathEscape(o.Slug.Data) + "/members"
	if err := c.Get(context.Background(), path, nil, &records); err != nil {
		return nil, connection.Classify(err)
	}

	res := []any{}
	for _, rec := range records {
		member, err := CreateResource(o.MqlRuntime, "supabase.organization.member", map[string]*llx.RawData{
			"__id":       llx.StringData(o.Slug.Data + "/member/" + rec.UserID),
			"userId":     llx.StringData(rec.UserID),
			"userName":   llx.StringData(rec.UserName),
			"email":      llx.StringData(rec.Email),
			"roleName":   llx.StringData(rec.RoleName),
			"mfaEnabled": llx.BoolData(rec.MfaEnabled),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, member)
	}
	return res, nil
}

// projects lists the organization's projects from the root project list, so
// walking from organizations to projects costs no extra request.
func (o *mqlSupabaseOrganization) projects() ([]any, error) {
	root, err := getSupabase(o.MqlRuntime)
	if err != nil {
		return nil, err
	}
	projects := root.GetProjects()
	if projects.Error != nil {
		return nil, projects.Error
	}
	res := []any{}
	for _, it := range projects.Data {
		if project, ok := it.(*mqlSupabaseProject); ok && project.cacheOrgSlug == o.Slug.Data {
			res = append(res, project)
		}
	}
	return res, nil
}
