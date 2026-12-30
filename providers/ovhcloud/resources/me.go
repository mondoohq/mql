// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ovhcloud/connection"
	"go.mondoo.com/mql/types"
)

func isNotFoundErr(err error) bool {
	return connection.IsNotFound(err)
}

// meRecord is the account profile returned by GET /me.
type meRecord struct {
	Nichandle     string `json:"nichandle"`
	Email         string `json:"email"`
	Organisation  string `json:"organisation"`
	Country       string `json:"country"`
	Legalform     string `json:"legalform"`
	OvhSubsidiary string `json:"ovhSubsidiary"`
	State         string `json:"state"`
	CustomerCode  string `json:"customerCode"`
	KycValidated  *bool  `json:"kycValidated"`
}

func initOvhcloudMe(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	if x, ok := runtime.Resources.Get(ResourceOvhcloudMe + "\x00" + ResourceOvhcloudMe); ok {
		return nil, x, nil
	}

	raw, err := conn(runtime).Me()
	if err != nil {
		return nil, nil, err
	}
	var me meRecord
	if err := json.Unmarshal(raw, &me); err != nil {
		return nil, nil, err
	}
	return map[string]*llx.RawData{
		"nichandle":     llx.StringData(me.Nichandle),
		"email":         llx.StringData(me.Email),
		"organisation":  llx.StringData(me.Organisation),
		"country":       llx.StringData(me.Country),
		"legalForm":     llx.StringData(me.Legalform),
		"ovhSubsidiary": llx.StringData(me.OvhSubsidiary),
		"state":         llx.StringData(me.State),
		"customerCode":  llx.StringData(me.CustomerCode),
		"kycValidated":  llx.BoolDataPtr(me.KycValidated),
	}, nil, nil
}

func (r *mqlOvhcloudMe) id() (string, error) {
	return ResourceOvhcloudMe, nil
}

// twoFactorRecord is the shape shared by the TOTP, U2F and SMS methods
// (GET /me/accessRestriction/{totp,u2f,sms}/{id}).
type twoFactorRecord struct {
	ID           int64   `json:"id"`
	Status       string  `json:"status"`
	Description  string  `json:"description"`
	CreationDate ovhTime `json:"creationDate"`
	LastUsedDate ovhTime `json:"lastUsedDate"`
}

// backupCodeRecord is GET /me/accessRestriction/backupCode, a single object
// answered with 404 when no backup codes were generated.
type backupCodeRecord struct {
	Status       string  `json:"status"`
	Remaining    int64   `json:"remaining"`
	CreationDate ovhTime `json:"creationDate"`
	LastUsedDate ovhTime `json:"lastUsedDate"`
}

func (r *mqlOvhcloudMe) twoFactorMethods() ([]any, error) {
	res := []any{}
	for _, kind := range []string{"totp", "u2f", "sms"} {
		var ids []int64
		base := "/me/accessRestriction/" + kind
		if err := apiGet(r.MqlRuntime, base, "account:apiovh:me/accessRestriction/"+kind+"/get", &ids); err != nil {
			return nil, err
		}
		for _, id := range ids {
			var rec twoFactorRecord
			if err := apiGet(r.MqlRuntime, base+"/"+strconv.FormatInt(id, 10), "account:apiovh:me/accessRestriction/"+kind+"/get", &rec); err != nil {
				if isNotFoundErr(err) {
					continue
				}
				return nil, err
			}
			m, err := newTwoFactorMethod(r.MqlRuntime, kind, strconv.FormatInt(rec.ID, 10), rec.Status, rec.Description, rec.CreationDate, rec.LastUsedDate)
			if err != nil {
				return nil, err
			}
			res = append(res, m)
		}
	}

	var backup backupCodeRecord
	err := apiGet(r.MqlRuntime, "/me/accessRestriction/backupCode", "account:apiovh:me/accessRestriction/backupCode/get", &backup)
	switch {
	case err == nil:
		m, err := newTwoFactorMethod(r.MqlRuntime, "backupCode", "backupCode", backup.Status, "", backup.CreationDate, backup.LastUsedDate)
		if err != nil {
			return nil, err
		}
		res = append(res, m)
	case isNotFoundErr(err):
		// No backup codes were generated.
	default:
		return nil, err
	}
	return res, nil
}

func newTwoFactorMethod(runtime *plugin.Runtime, kind, id, status, description string, created, lastUsed ovhTime) (plugin.Resource, error) {
	return CreateResource(runtime, ResourceOvhcloudMeTwoFactorMethod, map[string]*llx.RawData{
		"__id":        llx.StringData(kind + "/" + id),
		"id":          llx.StringData(id),
		"type":        llx.StringData(kind),
		"status":      llx.StringData(status),
		"description": llx.StringData(description),
		"createdAt":   created.data(),
		"lastUsedAt":  lastUsed.data(),
	})
}

func (r *mqlOvhcloudMe) twoFactorEnabled() (bool, error) {
	methods := r.GetTwoFactorMethods()
	if methods.Error != nil {
		return false, methods.Error
	}
	return anyTwoFactorEnabled(methods.Data), nil
}

// anyTwoFactorEnabled reports whether one of the methods is enabled. Backup
// codes only recover a second factor, so they do not count on their own.
func anyTwoFactorEnabled(methods []any) bool {
	for _, x := range methods {
		m := x.(*mqlOvhcloudMeTwoFactorMethod)
		if m.Type.Data == "backupCode" {
			continue
		}
		if strings.EqualFold(m.Status.Data, "enabled") {
			return true
		}
	}
	return false
}

// ipRestrictionRecord is GET /me/accessRestriction/ip/{id}.
type ipRestrictionRecord struct {
	ID      int64  `json:"id"`
	IP      string `json:"ip"`
	Rule    string `json:"rule"`
	Warning bool   `json:"warning"`
}

func (r *mqlOvhcloudMe) ipRestrictions() ([]any, error) {
	var ids []int64
	if err := apiGet(r.MqlRuntime, "/me/accessRestriction/ip", "account:apiovh:me/accessRestriction/ip/get", &ids); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(ids))
	for _, id := range ids {
		var rec ipRestrictionRecord
		if err := apiGet(r.MqlRuntime, "/me/accessRestriction/ip/"+strconv.FormatInt(id, 10), "account:apiovh:me/accessRestriction/ip/get", &rec); err != nil {
			if isNotFoundErr(err) {
				continue
			}
			return nil, err
		}
		x, err := CreateResource(r.MqlRuntime, ResourceOvhcloudMeIpRestriction, map[string]*llx.RawData{
			"__id":    llx.StringData("ipRestriction/" + strconv.FormatInt(rec.ID, 10)),
			"id":      llx.IntData(rec.ID),
			"ip":      llx.StringData(rec.IP),
			"rule":    llx.StringData(rec.Rule),
			"warning": llx.BoolData(rec.Warning),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, x)
	}
	return res, nil
}

// ipDefaultRuleRecord is GET /me/accessRestriction/ipDefaultRule.
type ipDefaultRuleRecord struct {
	Rule    string `json:"rule"`
	Warning bool   `json:"warning"`
}

func (r *mqlOvhcloudMe) fetchIpDefaultRule() (*ipDefaultRuleRecord, error) {
	var rec ipDefaultRuleRecord
	if err := apiGet(r.MqlRuntime, "/me/accessRestriction/ipDefaultRule", "account:apiovh:me/accessRestriction/ipDefaultRule/get", &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (r *mqlOvhcloudMe) ipRestrictionDefaultRule() (string, error) {
	rec, err := r.fetchIpDefaultRule()
	if err != nil {
		return "", err
	}
	r.IpRestrictionDefaultWarning = plugin.TValue[bool]{Data: rec.Warning, State: plugin.StateIsSet}
	return rec.Rule, nil
}

func (r *mqlOvhcloudMe) ipRestrictionDefaultWarning() (bool, error) {
	rec, err := r.fetchIpDefaultRule()
	if err != nil {
		return false, err
	}
	r.IpRestrictionDefaultRule = plugin.TValue[string]{Data: rec.Rule, State: plugin.StateIsSet}
	return rec.Warning, nil
}

func (r *mqlOvhcloudMe) developerMode() (bool, error) {
	var rec struct {
		Enabled bool `json:"enabled"`
	}
	if err := apiGet(r.MqlRuntime, "/me/accessRestriction/developerMode", "account:apiovh:me/accessRestriction/developerMode/get", &rec); err != nil {
		return false, err
	}
	return rec.Enabled, nil
}

// identityUserRecord is GET /me/identity/user/{user}.
type identityUserRecord struct {
	Login              string   `json:"login"`
	Email              string   `json:"email"`
	Description        string   `json:"description"`
	Group              string   `json:"group"`
	Groups             []string `json:"groups"`
	Status             string   `json:"status"`
	Type               string   `json:"type"`
	URN                string   `json:"urn"`
	Creation           ovhTime  `json:"creation"`
	LastUpdate         ovhTime  `json:"lastUpdate"`
	PasswordLastUpdate ovhTime  `json:"passwordLastUpdate"`
}

type mqlOvhcloudMeIdentityUserInternal struct {
	groupName  string
	groupNames []string
}

func (r *mqlOvhcloudMe) identityUsers() ([]any, error) {
	var logins []string
	if err := apiGet(r.MqlRuntime, "/me/identity/user", "account:apiovh:me/identity/user/get", &logins); err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, logins, func(runtime *plugin.Runtime, login string) (plugin.Resource, error) {
		var rec identityUserRecord
		if err := apiGet(runtime, "/me/identity/user/"+esc(login), "account:apiovh:me/identity/user/get", &rec); err != nil {
			return nil, err
		}
		u, err := newResource[*mqlOvhcloudMeIdentityUser](runtime, ResourceOvhcloudMeIdentityUser, map[string]*llx.RawData{
			"__id":              llx.StringData("identityUser/" + rec.Login),
			"login":             llx.StringData(rec.Login),
			"email":             llx.StringData(rec.Email),
			"description":       llx.StringData(rec.Description),
			"status":            llx.StringData(rec.Status),
			"type":              llx.StringData(rec.Type),
			"urn":               llx.StringData(rec.URN),
			"createdAt":         rec.Creation.data(),
			"updatedAt":         rec.LastUpdate.data(),
			"passwordUpdatedAt": rec.PasswordLastUpdate.data(),
		})
		if err != nil {
			return nil, err
		}
		u.groupName = rec.Group
		u.groupNames = rec.Groups
		return u, nil
	})
}

// personalAccessTokenRecord is GET /me/identity/user/{user}/token/{name}
// (auth.PersonalAccessToken). The token value is only ever returned when the
// token is created, never by this route.
type personalAccessTokenRecord struct {
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Creation    ovhTime `json:"creation"`
	ExpiresAt   ovhTime `json:"expiresAt"`
	LastUsed    ovhTime `json:"lastUsed"`
}

// tokens reads the user's token names, then each token's detail: the API has
// no route that lists the records.
func (r *mqlOvhcloudMeIdentityUser) tokens() ([]any, error) {
	login := r.Login.Data
	base := "/me/identity/user/" + esc(login) + "/token"
	const action = "account:apiovh:me/identity/user/token/get"
	var names []string
	if err := apiGet(r.MqlRuntime, base, action, &names); err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, names, func(runtime *plugin.Runtime, name string) (plugin.Resource, error) {
		var rec personalAccessTokenRecord
		if err := apiGet(runtime, base+"/"+esc(name), action, &rec); err != nil {
			return nil, err
		}
		return CreateResource(runtime, ResourceOvhcloudMeIdentityUserToken, map[string]*llx.RawData{
			"__id":        llx.StringData("identityUserToken/" + login + "/" + name),
			"name":        llx.StringData(name),
			"description": llx.StringData(rec.Description),
			"createdAt":   rec.Creation.data(),
			"expiresAt":   rec.ExpiresAt.data(),
			"lastUsedAt":  rec.LastUsed.data(),
		})
	})
}

// identityProviderRecord is GET /me/identity/provider (auth.Provider).
type identityProviderRecord struct {
	SsoServiceURL          string                      `json:"ssoServiceUrl"`
	GroupAttributeName     string                      `json:"groupAttributeName"`
	UserAttributeName      string                      `json:"userAttributeName"`
	DisableUsers           *bool                       `json:"disableUsers"`
	SignRequests           *bool                       `json:"signRequests"`
	IdpSigningCertificates []providerCertificateRecord `json:"idpSigningCertificates"`
	Extensions             *struct {
		RequestedAttributes []providerRequestedAttribute `json:"requestedAttributes"`
	} `json:"extensions"`
	Creation   ovhTime `json:"creation"`
	LastUpdate ovhTime `json:"lastUpdate"`
}

// providerCertificateRecord is auth.Certificate: subject and expiry only.
type providerCertificateRecord struct {
	Subject    string  `json:"subject"`
	Expiration ovhTime `json:"expiration"`
}

// providerRequestedAttribute is auth.ProviderRequestedAttributes.
type providerRequestedAttribute struct {
	Name       string   `json:"name"`
	IsRequired bool     `json:"isRequired"`
	NameFormat *string  `json:"nameFormat,omitempty"`
	Values     []string `json:"values,omitempty"`
}

func (r *mqlOvhcloudMe) identityProvider() (*mqlOvhcloudMeSamlIdentityProvider, error) {
	var rec identityProviderRecord
	if err := apiGet(r.MqlRuntime, "/me/identity/provider", "account:apiovh:me/identity/provider/get", &rec); err != nil {
		if isNotFoundErr(err) {
			// No identity provider is configured on the account.
			setNull(&r.IdentityProvider)
			return nil, nil
		}
		return nil, err
	}
	var attrs []providerRequestedAttribute
	if rec.Extensions != nil {
		attrs = rec.Extensions.RequestedAttributes
	}
	requested, err := toDictList(attrs)
	if err != nil {
		return nil, err
	}
	return newResource[*mqlOvhcloudMeSamlIdentityProvider](r.MqlRuntime, ResourceOvhcloudMeSamlIdentityProvider, map[string]*llx.RawData{
		"__id":                        llx.StringData("identityProvider"),
		"ssoServiceUrl":               llx.StringData(rec.SsoServiceURL),
		"groupAttributeName":          llx.StringData(rec.GroupAttributeName),
		"userAttributeName":           llx.StringData(rec.UserAttributeName),
		"localUsersDisabled":          llx.BoolDataPtr(rec.DisableUsers),
		"requestSigningEnabled":       llx.BoolDataPtr(rec.SignRequests),
		"signingCertificates":         llx.ArrayData(certificateDicts(rec.IdpSigningCertificates), types.Dict),
		"signingCertificateExpiresAt": llx.TimeDataPtr(earliestExpiration(rec.IdpSigningCertificates)),
		"requestedAttributes":         llx.ArrayData(requested, types.Dict),
		"createdAt":                   rec.Creation.data(),
		"updatedAt":                   rec.LastUpdate.data(),
	})
}

// certificateDicts renders each certificate as its subject and its expiry, an
// RFC 3339 timestamp in UTC or nil when the API reported none.
func certificateDicts(certs []providerCertificateRecord) []any {
	res := make([]any, 0, len(certs))
	for _, c := range certs {
		var expiration any
		if t := c.Expiration.Time(); t != nil {
			expiration = t.UTC().Format(time.RFC3339)
		}
		res = append(res, map[string]any{"subject": c.Subject, "expiration": expiration})
	}
	return res
}

// earliestExpiration is the first expiry among the certificates, or nil when
// no certificate reports one.
func earliestExpiration(certs []providerCertificateRecord) *time.Time {
	var first *time.Time
	for _, c := range certs {
		t := c.Expiration.Time()
		if t != nil && (first == nil || t.Before(*first)) {
			first = t
		}
	}
	return first
}

// mqlOvhcloudMeInternal holds the indexes identity references resolve
// through, built once from the account's cached lists.
type mqlOvhcloudMeInternal struct {
	usersByURN         lazyIndex[any]
	usersByGroup       lazyIndex[[]any]
	groupsByURN        lazyIndex[any]
	groupsByName       lazyIndex[any]
	oauth2ClientsByURN lazyIndex[any]
	applicationsByID   lazyIndex[any]
	credentialsByAppID lazyIndex[[]any]

	// Subscription ids of the audit and API logs, read once (log.go).
	auditLogSubscriptionIDs lazyIDs
	apiLogSubscriptionIDs   lazyIDs
}

func (r *mqlOvhcloudMe) identityUserIndex() (map[string]any, error) {
	return r.usersByURN.get(func() (map[string]any, error) {
		users := r.GetIdentityUsers()
		if users.Error != nil {
			return nil, users.Error
		}
		return indexBy(users.Data, func(x any) string { return x.(*mqlOvhcloudMeIdentityUser).Urn.Data }), nil
	})
}

// identityUsersByGroup maps a group name to the users in it.
func (r *mqlOvhcloudMe) identityUsersByGroup() (map[string][]any, error) {
	return r.usersByGroup.get(func() (map[string][]any, error) {
		users := r.GetIdentityUsers()
		if users.Error != nil {
			return nil, users.Error
		}
		m := map[string][]any{}
		for _, x := range users.Data {
			u := x.(*mqlOvhcloudMeIdentityUser)
			for _, g := range u.allGroupNames() {
				m[g] = append(m[g], u)
			}
		}
		return m, nil
	})
}

func (r *mqlOvhcloudMe) identityGroupURNIndex() (map[string]any, error) {
	return r.groupsByURN.get(func() (map[string]any, error) {
		groups := r.GetIdentityGroups()
		if groups.Error != nil {
			return nil, groups.Error
		}
		return indexBy(groups.Data, func(x any) string { return x.(*mqlOvhcloudMeIdentityGroup).Urn.Data }), nil
	})
}

func (r *mqlOvhcloudMe) identityGroupNameIndex() (map[string]any, error) {
	return r.groupsByName.get(func() (map[string]any, error) {
		groups := r.GetIdentityGroups()
		if groups.Error != nil {
			return nil, groups.Error
		}
		return indexBy(groups.Data, func(x any) string { return x.(*mqlOvhcloudMeIdentityGroup).Name.Data }), nil
	})
}

func (r *mqlOvhcloudMe) oauth2ClientIndex() (map[string]any, error) {
	return r.oauth2ClientsByURN.get(func() (map[string]any, error) {
		clients := r.GetApiOauth2Clients()
		if clients.Error != nil {
			return nil, clients.Error
		}
		return indexBy(clients.Data, func(x any) string { return x.(*mqlOvhcloudMeApiOauth2Client).Identity.Data }), nil
	})
}

func (r *mqlOvhcloudMe) applicationIndex() (map[string]any, error) {
	return r.applicationsByID.get(func() (map[string]any, error) {
		apps := r.GetApiApplications()
		if apps.Error != nil {
			return nil, apps.Error
		}
		return indexBy(apps.Data, func(x any) string {
			return strconv.FormatInt(x.(*mqlOvhcloudMeApiApplication).Id.Data, 10)
		}), nil
	})
}

// credentialsByApplication maps an application id to its credentials.
func (r *mqlOvhcloudMe) credentialsByApplication() (map[string][]any, error) {
	return r.credentialsByAppID.get(func() (map[string][]any, error) {
		creds := r.GetApiCredentials()
		if creds.Error != nil {
			return nil, creds.Error
		}
		m := map[string][]any{}
		for _, x := range creds.Data {
			c := x.(*mqlOvhcloudMeApiCredential)
			id := strconv.FormatInt(c.applicationID, 10)
			m[id] = append(m[id], c)
		}
		return m, nil
	})
}

// allGroupNames is every group of the user; a record without a groups list
// counts its main group.
func (r *mqlOvhcloudMeIdentityUser) allGroupNames() []string {
	if len(r.groupNames) == 0 && r.groupName != "" {
		return []string{r.groupName}
	}
	return r.groupNames
}

func (r *mqlOvhcloudMeIdentityUser) primaryGroup() (*mqlOvhcloudMeIdentityGroup, error) {
	if r.groupName == "" {
		setNull(&r.PrimaryGroup)
		return nil, nil
	}
	me, err := accountMe(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	index, err := me.identityGroupNameIndex()
	if err != nil {
		return nil, err
	}
	g, ok := index[r.groupName]
	if !ok {
		setNull(&r.PrimaryGroup)
		return nil, nil
	}
	return g.(*mqlOvhcloudMeIdentityGroup), nil
}

func (r *mqlOvhcloudMeIdentityUser) groups() ([]any, error) {
	names := r.allGroupNames()
	if len(names) == 0 {
		return []any{}, nil
	}
	me, err := accountMe(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	index, err := me.identityGroupNameIndex()
	if err != nil {
		return nil, err
	}
	return pick(index, names), nil
}

func (r *mqlOvhcloudMeIdentityGroup) members() ([]any, error) {
	me, err := accountMe(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	byGroup, err := me.identityUsersByGroup()
	if err != nil {
		return nil, err
	}
	res := byGroup[r.Name.Data]
	if res == nil {
		return []any{}, nil
	}
	return res, nil
}

// identityGroupRecord is GET /me/identity/group/{group}.
type identityGroupRecord struct {
	Name         string  `json:"name"`
	Description  string  `json:"description"`
	Role         string  `json:"role"`
	DefaultGroup bool    `json:"defaultGroup"`
	URN          string  `json:"urn"`
	Creation     ovhTime `json:"creation"`
	LastUpdate   ovhTime `json:"lastUpdate"`
}

func (r *mqlOvhcloudMe) identityGroups() ([]any, error) {
	var names []string
	if err := apiGet(r.MqlRuntime, "/me/identity/group", "account:apiovh:me/identity/group/get", &names); err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, names, func(runtime *plugin.Runtime, name string) (plugin.Resource, error) {
		var rec identityGroupRecord
		if err := apiGet(runtime, "/me/identity/group/"+esc(name), "account:apiovh:me/identity/group/get", &rec); err != nil {
			return nil, err
		}
		return CreateResource(runtime, ResourceOvhcloudMeIdentityGroup, map[string]*llx.RawData{
			"__id":        llx.StringData("identityGroup/" + rec.Name),
			"name":        llx.StringData(rec.Name),
			"description": llx.StringData(rec.Description),
			"role":        llx.StringData(rec.Role),
			"isDefault":   llx.BoolData(rec.DefaultGroup),
			"urn":         llx.StringData(rec.URN),
			"createdAt":   rec.Creation.data(),
			"updatedAt":   rec.LastUpdate.data(),
		})
	})
}

// apiApplicationRecord is GET /me/api/application/{applicationId}. The
// application key is decoded nowhere: it is left out of the struct.
type apiApplicationRecord struct {
	ApplicationID int64  `json:"applicationId"`
	Name          string `json:"name"`
	Description   string `json:"description"`
	Status        string `json:"status"`
}

func (r *mqlOvhcloudMe) apiApplications() ([]any, error) {
	var ids []int64
	if err := apiGet(r.MqlRuntime, "/me/api/application", "account:apiovh:me/api/application/get", &ids); err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, int64Strings(ids), func(runtime *plugin.Runtime, id string) (plugin.Resource, error) {
		var rec apiApplicationRecord
		if err := apiGet(runtime, "/me/api/application/"+id, "account:apiovh:me/api/application/get", &rec); err != nil {
			return nil, err
		}
		return newAPIApplication(runtime, rec)
	})
}

func newAPIApplication(runtime *plugin.Runtime, rec apiApplicationRecord) (plugin.Resource, error) {
	return CreateResource(runtime, ResourceOvhcloudMeApiApplication, map[string]*llx.RawData{
		"__id":        llx.StringData("apiApplication/" + strconv.FormatInt(rec.ApplicationID, 10)),
		"id":          llx.IntData(rec.ApplicationID),
		"name":        llx.StringData(rec.Name),
		"description": llx.StringData(rec.Description),
		"status":      llx.StringData(rec.Status),
	})
}

func int64Strings(ids []int64) []string {
	res := make([]string, 0, len(ids))
	for _, id := range ids {
		res = append(res, strconv.FormatInt(id, 10))
	}
	return res
}

// apiCredentialRecord is GET /me/api/credential/{credentialId}. The
// response carries no secret.
type apiCredentialRecord struct {
	CredentialID  int64           `json:"credentialId"`
	ApplicationID int64           `json:"applicationId"`
	Status        string          `json:"status"`
	OvhSupport    bool            `json:"ovhSupport"`
	Rules         []apiAccessRule `json:"rules"`
	AllowedIPs    []string        `json:"allowedIPs"`
	Creation      ovhTime         `json:"creation"`
	Expiration    ovhTime         `json:"expiration"`
	LastUse       ovhTime         `json:"lastUse"`
}

type apiAccessRule struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

type mqlOvhcloudMeApiCredentialInternal struct {
	applicationID int64
	ruleList      []apiAccessRule
}

// apiCredentials reads the credential ids, then each credential's detail:
// the API has no list route that returns the records, so an account with N
// consumer keys costs N+1 calls (8 in flight at a time).
func (r *mqlOvhcloudMe) apiCredentials() ([]any, error) {
	var ids []int64
	if err := apiGet(r.MqlRuntime, "/me/api/credential", "account:apiovh:me/api/credential/get", &ids); err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, int64Strings(ids), func(runtime *plugin.Runtime, id string) (plugin.Resource, error) {
		var rec apiCredentialRecord
		if err := apiGet(runtime, "/me/api/credential/"+id, "account:apiovh:me/api/credential/get", &rec); err != nil {
			return nil, err
		}
		rules, err := toDictList(rec.Rules)
		if err != nil {
			return nil, err
		}
		c, err := newResource[*mqlOvhcloudMeApiCredential](runtime, ResourceOvhcloudMeApiCredential, map[string]*llx.RawData{
			"__id":       llx.StringData("apiCredential/" + strconv.FormatInt(rec.CredentialID, 10)),
			"id":         llx.IntData(rec.CredentialID),
			"status":     llx.StringData(rec.Status),
			"ovhSupport": llx.BoolData(rec.OvhSupport),
			"rules":      llx.ArrayData(rules, types.Dict),
			"allowedIps": llx.ArrayData(strSlice(rec.AllowedIPs), types.String),
			"createdAt":  rec.Creation.data(),
			"expiresAt":  rec.Expiration.data(),
			"lastUsedAt": rec.LastUse.data(),
		})
		if err != nil {
			return nil, err
		}
		c.applicationID = rec.ApplicationID
		c.ruleList = rec.Rules
		return c, nil
	})
}

func (r *mqlOvhcloudMeApiCredential) application() (*mqlOvhcloudMeApiApplication, error) {
	me, err := accountMe(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	index, err := me.applicationIndex()
	if err != nil {
		return nil, err
	}
	if a, ok := index[strconv.FormatInt(r.applicationID, 10)]; ok {
		return a.(*mqlOvhcloudMeApiApplication), nil
	}
	// The application belongs to another account (an OVHcloud application
	// used through a delegated consumer key) and is not listed here.
	setNull(&r.Application)
	return nil, nil
}

func (r *mqlOvhcloudMeApiApplication) credentials() ([]any, error) {
	me, err := accountMe(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	byApp, err := me.credentialsByApplication()
	if err != nil {
		return nil, err
	}
	res := byApp[strconv.FormatInt(r.Id.Data, 10)]
	if res == nil {
		return []any{}, nil
	}
	return res, nil
}

func (r *mqlOvhcloudMeApiCredential) hasWildcardRule() (bool, error) {
	return hasWildcardRule(r.ruleList), nil
}

// hasWildcardRule reports whether a rule grants every API path.
func hasWildcardRule(rules []apiAccessRule) bool {
	for _, rule := range rules {
		if strings.TrimSpace(rule.Path) == "/*" || strings.TrimSpace(rule.Path) == "*" {
			return true
		}
	}
	return false
}

// oauth2ClientRecord is GET /me/api/oauth2/client/{clientId}. The client
// secret is never returned.
type oauth2ClientRecord struct {
	ClientID     string   `json:"clientId"`
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	Flow         string   `json:"flow"`
	CallbackUrls []string `json:"callbackUrls"`
	Identity     string   `json:"identity"`
	CreatedAt    ovhTime  `json:"createdAt"`
}

func (r *mqlOvhcloudMe) apiOauth2Clients() ([]any, error) {
	var ids []string
	if err := apiGet(r.MqlRuntime, "/me/api/oauth2/client", "account:apiovh:me/api/oauth2/client/get", &ids); err != nil {
		return nil, err
	}
	return fetchEach(r.MqlRuntime, ids, func(runtime *plugin.Runtime, id string) (plugin.Resource, error) {
		var rec oauth2ClientRecord
		if err := apiGet(runtime, "/me/api/oauth2/client/"+esc(id), "account:apiovh:me/api/oauth2/client/get", &rec); err != nil {
			return nil, err
		}
		if rec.ClientID == "" {
			return nil, fmt.Errorf("ovhcloud: OAuth2 client %q returned no clientId", id)
		}
		return CreateResource(runtime, ResourceOvhcloudMeApiOauth2Client, map[string]*llx.RawData{
			"__id":         llx.StringData("apiOauth2Client/" + rec.ClientID),
			"clientId":     llx.StringData(rec.ClientID),
			"name":         llx.StringData(rec.Name),
			"description":  llx.StringData(rec.Description),
			"flow":         llx.StringData(rec.Flow),
			"callbackUrls": llx.ArrayData(strSlice(rec.CallbackUrls), types.String),
			"identity":     llx.StringData(rec.Identity),
			"createdAt":    rec.CreatedAt.data(),
		})
	})
}
