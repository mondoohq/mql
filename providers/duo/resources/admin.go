// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/url"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/duo/connection"
)

func (r *mqlDuo) admins() ([]any, error) {
	admins, err := cachedAdmins(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(admins))
	for _, a := range admins {
		res, err := newMqlDuoAdmin(r.MqlRuntime, a)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

type mqlDuoAdminInternal struct {
	cacheAdminUnitIDs []string
	cacheHardToken    *apiHardTokenRef
	cacheWebauthnKeys []string
}

func newMqlDuoAdmin(runtime *plugin.Runtime, a apiAdmin) (*mqlDuoAdmin, error) {
	res, err := CreateResource(runtime, "duo.admin", map[string]*llx.RawData{
		"__id":                   llx.StringData(a.AdminID),
		"id":                     llx.StringData(a.AdminID),
		"name":                   llx.StringData(a.Name),
		"email":                  llx.StringData(a.Email),
		"phone":                  llx.StringDataPtr(a.Phone),
		"role":                   llx.StringDataPtr(a.Role),
		"roleId":                 llx.StringDataPtr(a.RoleID),
		"status":                 llx.StringData(a.Status),
		"createdAt":              llx.TimeDataPtr(a.Created.Ptr()),
		"lastLoginAt":            llx.TimeDataPtr(a.LastLogin.Ptr()),
		"lastDirectorySyncAt":    llx.TimeDataPtr(a.LastDirectorySync.Ptr()),
		"passwordChangeRequired": llx.BoolDataPtr(a.PasswordChangeRequired.Ptr()),
		"restrictedByAdminUnits": llx.BoolDataPtr(a.RestrictedByAdminUnits.Ptr()),
	})
	if err != nil {
		return nil, err
	}
	mqlAdmin := res.(*mqlDuoAdmin)
	unitIDs, err := a.AdminUnitIDs()
	if err != nil {
		log.Debug().Err(err).Str("admin", a.AdminID).Msg("duo> cannot read the administrative units of an administrator")
	}
	mqlAdmin.cacheAdminUnitIDs = unitIDs
	mqlAdmin.cacheHardToken = a.Hardtoken
	for _, w := range a.WebauthnCredentials {
		mqlAdmin.cacheWebauthnKeys = append(mqlAdmin.cacheWebauthnKeys, w.Webauthnkey)
	}
	return mqlAdmin, nil
}

func (r *mqlDuoAdmin) administrativeUnits() ([]any, error) {
	if len(r.cacheAdminUnitIDs) == 0 {
		return []any{}, nil
	}
	units, err := adminUnitsByID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return resolveAll(r.cacheAdminUnitIDs, units.get, func(u apiAdminUnit) (plugin.Resource, error) {
		return newMqlDuoAdministrativeUnit(r.MqlRuntime, u)
	})
}

func (r *mqlDuoAdmin) hardwareToken() (*mqlDuoHardwareToken, error) {
	if r.cacheHardToken == nil || r.cacheHardToken.TokenID == "" {
		r.HardwareToken.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	tokens, err := tokensByID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if t, ok := tokens.get(r.cacheHardToken.TokenID); ok {
		return newMqlDuoHardwareToken(r.MqlRuntime, t)
	}
	// The token list does not hold it: build it from what the administrator
	// record carries.
	return newMqlDuoHardwareToken(r.MqlRuntime, apiToken{
		TokenID: r.cacheHardToken.TokenID,
		Type:    r.cacheHardToken.Type,
		Serial:  r.cacheHardToken.Serial,
	})
}

// webauthnCredentials joins the credentials the administrator record names
// with those the credential list assigns to the administrator, which also
// covers credentials the record leaves out.
func (r *mqlDuoAdmin) webauthnCredentials() ([]any, error) {
	return ownedWebauthn(r.MqlRuntime, r.cacheWebauthnKeys, "admin/"+r.Id.Data)
}

func (r *mqlDuo) administrativeUnits() ([]any, error) {
	units, err := cachedAdminUnits(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(units))
	for _, u := range units {
		res, err := newMqlDuoAdministrativeUnit(r.MqlRuntime, u)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

type mqlDuoAdministrativeUnitInternal struct {
	detailLock    sync.Mutex
	detailFetched bool
	detail        apiAdminUnit
	detailErr     error
}

func newMqlDuoAdministrativeUnit(runtime *plugin.Runtime, u apiAdminUnit) (*mqlDuoAdministrativeUnit, error) {
	res, err := CreateResource(runtime, "duo.administrativeUnit", map[string]*llx.RawData{
		"__id":                   llx.StringData(u.AdminUnitID),
		"id":                     llx.StringData(u.AdminUnitID),
		"name":                   llx.StringData(u.Name),
		"description":            llx.StringData(u.Description),
		"restrictByGroups":       llx.BoolDataPtr(u.RestrictByGroups.Ptr()),
		"restrictByIntegrations": llx.BoolDataPtr(u.RestrictByIntegrations.Ptr()),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDuoAdministrativeUnit), nil
}

// fetchDetail reads the unit's detail record, which alone carries its
// administrators, groups and integrations. It is read once and shared by
// the three fields.
func (r *mqlDuoAdministrativeUnit) fetchDetail() (apiAdminUnit, error) {
	r.detailLock.Lock()
	defer r.detailLock.Unlock()
	if r.detailFetched {
		return r.detail, r.detailErr
	}
	endpoint := endpointAdministrativeUnits + "/" + url.PathEscape(r.Id.Data)
	r.detailErr = getObject(duoConn(r.MqlRuntime), endpoint, connection.PermAdministrators, &r.detail)
	r.detailFetched = true
	return r.detail, r.detailErr
}

func (r *mqlDuoAdministrativeUnit) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlDuoAdministrativeUnit) admins() ([]any, error) {
	detail, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	ids, err := decodeIDList(detail.Admins, "admin_id")
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	return resolveAdmins(r.MqlRuntime, ids)
}

func (r *mqlDuoAdministrativeUnit) groups() ([]any, error) {
	detail, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	ids, err := decodeIDList(detail.Groups, "group_id")
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	return resolveGroups(r.MqlRuntime, ids)
}

func (r *mqlDuoAdministrativeUnit) integrations() ([]any, error) {
	detail, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	ids, err := decodeIDList(detail.Integrations, "integration_key")
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	return resolveIntegrations(r.MqlRuntime, ids)
}

func (r *mqlDuoAdmin) id() (string, error) {
	return r.Id.Data, nil
}

// resolveAdmins resolves administrator IDs against the account's
// administrator list.
func resolveAdmins(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	admins, err := adminsByID(runtime)
	if err != nil {
		return nil, err
	}
	return resolveAll(ids, admins.get, func(a apiAdmin) (plugin.Resource, error) {
		return newMqlDuoAdmin(runtime, a)
	})
}
