// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"

	account "github.com/scaleway/scaleway-sdk-go/api/account/v3"
	iam "github.com/scaleway/scaleway-sdk-go/api/iam/v1alpha1"
	instance "github.com/scaleway/scaleway-sdk-go/api/instance/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func (r *mqlScaleway) id() (string, error) {
	return "scaleway", nil
}

// zones lists the zones the connection queries for Instance resources.
func (r *mqlScaleway) zones() ([]any, error) {
	c := conn(r.MqlRuntime)
	zones, err := c.Zones(instance.NewAPI(c.Client()).Zones())
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(zones))
	for _, z := range zones {
		out = append(out, string(z))
	}
	return out, nil
}

type mqlScalewayOrganizationInternal struct {
	lock        sync.Mutex
	fetched     bool
	org         *iam.Organization
	orgErr      error
	settingsGot bool
	settings    *iam.OrganizationSecuritySettings
	settingsErr error
}

// initScalewayOrganization binds the resource to the organization the
// connection is scoped to.
func initScalewayOrganization(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	id := conn(runtime).OrganizationID()
	args["__id"] = llx.StringData("scaleway.organization/" + id)
	args["id"] = llx.StringData(id)
	return args, nil, nil
}

func (r *mqlScalewayOrganization) id() (string, error) {
	return "scaleway.organization/" + r.Id.Data, nil
}

// organizationResource returns the organization every resource of the
// connection belongs to.
func organizationResource(runtime *plugin.Runtime) (*mqlScalewayOrganization, error) {
	res, err := NewResource(runtime, "scaleway.organization", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlScalewayOrganization), nil
}

func (r *mqlScalewayOrganization) fetchOrg() (*iam.Organization, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if !r.fetched {
		r.org, r.orgErr = iam.NewAPI(conn(r.MqlRuntime).Client()).GetOrganization(&iam.GetOrganizationRequest{
			OrganizationID: r.Id.Data,
		})
		r.orgErr = classifyError(r.orgErr, permIAMReadOnly)
		r.fetched = true
	}
	return r.org, r.orgErr
}

func (r *mqlScalewayOrganization) fetchSettings() (*iam.OrganizationSecuritySettings, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if !r.settingsGot {
		r.settings, r.settingsErr = iam.NewAPI(conn(r.MqlRuntime).Client()).GetOrganizationSecuritySettings(&iam.GetOrganizationSecuritySettingsRequest{
			OrganizationID: r.Id.Data,
		})
		r.settingsErr = classifyError(r.settingsErr, permIAMReadOnly)
		r.settingsGot = true
	}
	return r.settings, r.settingsErr
}

func orgField[T any](r *mqlScalewayOrganization, get func(*iam.Organization) T) (T, error) {
	var zero T
	o, err := r.fetchOrg()
	if err != nil {
		return zero, err
	}
	return get(o), nil
}

func settingsField[T any](r *mqlScalewayOrganization, get func(*iam.OrganizationSecuritySettings) T) (T, error) {
	var zero T
	s, err := r.fetchSettings()
	if err != nil {
		return zero, err
	}
	return get(s), nil
}

func (r *mqlScalewayOrganization) name() (string, error) {
	return orgField(r, func(o *iam.Organization) string { return o.Name })
}

func (r *mqlScalewayOrganization) alias() (string, error) {
	return orgField(r, func(o *iam.Organization) string { return o.Alias })
}

func (r *mqlScalewayOrganization) loginPasswordEnabled() (bool, error) {
	return orgField(r, func(o *iam.Organization) bool { return o.LoginPasswordEnabled })
}

func (r *mqlScalewayOrganization) loginMagicCodeEnabled() (bool, error) {
	return orgField(r, func(o *iam.Organization) bool { return o.LoginMagicCodeEnabled })
}

func (r *mqlScalewayOrganization) loginOauth2Enabled() (bool, error) {
	return orgField(r, func(o *iam.Organization) bool { return o.LoginOauth2Enabled })
}

func (r *mqlScalewayOrganization) loginSamlEnabled() (bool, error) {
	return orgField(r, func(o *iam.Organization) bool { return o.LoginSamlEnabled })
}

func (r *mqlScalewayOrganization) passwordRenewalRequired() (bool, error) {
	return settingsField(r, func(s *iam.OrganizationSecuritySettings) bool { return s.EnforcePasswordRenewal })
}

func (r *mqlScalewayOrganization) gracePeriodSeconds() (int64, error) {
	return settingsField(r, func(s *iam.OrganizationSecuritySettings) int64 {
		return nullableSeconds(&r.GracePeriodSeconds, s.GracePeriodDuration)
	})
}

func (r *mqlScalewayOrganization) loginAttemptsBeforeLocked() (int64, error) {
	return settingsField(r, func(s *iam.OrganizationSecuritySettings) int64 { return int64(s.LoginAttemptsBeforeLocked) })
}

func (r *mqlScalewayOrganization) maxLoginSessionSeconds() (int64, error) {
	return settingsField(r, func(s *iam.OrganizationSecuritySettings) int64 {
		return nullableSeconds(&r.MaxLoginSessionSeconds, s.MaxLoginSessionDuration)
	})
}

func (r *mqlScalewayOrganization) maxApiKeyExpirationSeconds() (int64, error) {
	return settingsField(r, func(s *iam.OrganizationSecuritySettings) int64 {
		return durationSeconds(s.MaxAPIKeyExpirationDuration)
	})
}

// projects lists the projects of the organization.
func (r *mqlScaleway) projects() ([]any, error) {
	c := conn(r.MqlRuntime)
	resp, err := account.NewProjectAPI(c.Client()).ListProjects(&account.ProjectAPIListProjectsRequest{
		OrganizationID: c.OrganizationID(),
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permProjectReadOnly)
	}
	out := make([]any, 0, len(resp.Projects))
	for _, p := range resp.Projects {
		if p == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.project", map[string]*llx.RawData{
			"__id":        llx.StringData("scaleway.project/" + p.ID),
			"id":          llx.StringData(p.ID),
			"name":        llx.StringData(p.Name),
			"description": llx.StringData(p.Description),
			"createdAt":   llx.TimeDataPtr(p.CreatedAt),
			"updatedAt":   llx.TimeDataPtr(p.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlScalewayProject) organization() (*mqlScalewayOrganization, error) {
	return organizationResource(r.MqlRuntime)
}

// projectByID resolves a project id through the once-listed projects of the
// organization. It reports false when the project is not among them.
func projectByID(runtime *plugin.Runtime, id string) (*mqlScalewayProject, bool, error) {
	if id == "" {
		return nil, false, nil
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, false, err
	}
	projects := rt.GetProjects()
	if projects.Error != nil {
		return nil, false, projects.Error
	}
	return lookupByID(runtime, projects.Data, id, func(p *mqlScalewayProject) string { return p.Id.Data })
}

// setProject resolves a project reference, marking the field null when the
// project is unknown.
func setProject(runtime *plugin.Runtime, field *plugin.TValue[*mqlScalewayProject], id string) (*mqlScalewayProject, error) {
	p, ok, err := projectByID(runtime, id)
	if err != nil {
		return nil, err
	}
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return p, nil
}
