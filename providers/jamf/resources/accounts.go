// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/url"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

const (
	privilegeReadAccounts      = "Read Accounts"
	privilegeReadAccountGroups = "Read Account Groups"

	accessLevelGroupBased       = "GroupBasedAccess"
	privilegeLevelAdministrator = "ADMINISTRATOR"
)

// accountRecord is an account in the Jamf Pro API. Only the fields that are
// exposed are declared; the password is deliberately not one of them.
type accountRecord struct {
	ID                        jamfID `json:"id"`
	Username                  string `json:"username"`
	Realname                  string `json:"realname"`
	Email                     string `json:"email"`
	LdapServerID              jamfID `json:"ldapServerId"`
	DistinguishedName         string `json:"distinguishedName"`
	SiteID                    jamfID `json:"siteId"`
	AccessLevel               string `json:"accessLevel"`
	PrivilegeLevel            string `json:"privilegeLevel"`
	LastPasswordChange        string `json:"lastPasswordChange"`
	ChangePasswordOnNextLogin *bool  `json:"changePasswordOnNextLogin"`
	FailedLoginAttempts       *int64 `json:"failedLoginAttempts"`
	AccountStatus             string `json:"accountStatus"`
	AccountType               string `json:"accountType"`
}

type accountGroupRecord struct {
	ID             jamfID   `json:"id"`
	Name           string   `json:"name"`
	AccessLevel    string   `json:"accessLevel"`
	PrivilegeLevel string   `json:"privilegeLevel"`
	SiteID         jamfID   `json:"siteId"`
	LdapServerID   jamfID   `json:"ldapServerId"`
	Privileges     []string `json:"privileges"`
	Members        []struct {
		ID jamfID `json:"id"`
	} `json:"members"`
}

// accountPrivileges is the privilege part of an account in the Classic API,
// which groups privileges by area (jss_objects, jss_settings, and so on).
type accountPrivileges struct {
	Privileges struct {
		Areas []struct {
			Privileges []string `xml:"privilege"`
		} `xml:",any"`
	} `xml:"privileges"`
}

// names returns every privilege once, in the order the API sent them.
func (p accountPrivileges) names() []string {
	out := []string{}
	seen := map[string]bool{}
	for _, area := range p.Privileges.Areas {
		for _, name := range area.Privileges {
			if name != "" && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}

type mqlJamfAccountInternal struct {
	cacheSiteID       jamfID
	cacheLdapServerID jamfID
}

type mqlJamfAccountGroupInternal struct {
	cacheSiteID       jamfID
	cacheLdapServerID jamfID
	cacheMemberIDs    []string
}

func strSlice(in []string) []any {
	out := make([]any, len(in))
	for i := range in {
		out[i] = in[i]
	}
	return out
}

// accountEnabled maps the account status, null when the API sent none.
func accountEnabled(status string) *bool {
	if status == "" {
		return nil
	}
	enabled := status == "Enabled"
	return &enabled
}

// apiTime parses an API timestamp. An empty or unreadable one is null: it must
// not cost the account, let alone the whole list, its other fields.
func apiTime(value string) *time.Time {
	if value == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z0700"} {
		if t, err := time.Parse(layout, value); err == nil {
			return &t
		}
	}
	log.Debug().Str("value", value).Msg("jamf: unreadable timestamp")
	return nil
}

func accountArgs(a accountRecord) map[string]*llx.RawData {
	_, directoryUser := a.LdapServerID.ref()
	return map[string]*llx.RawData{
		"id":                      llx.StringData(string(a.ID)),
		"name":                    llx.StringData(a.Username),
		"fullName":                llx.StringData(a.Realname),
		"email":                   llx.StringData(a.Email),
		"enabled":                 llx.BoolDataPtr(accountEnabled(a.AccountStatus)),
		"accountType":             llx.StringData(a.AccountType),
		"accessLevel":             llx.StringData(a.AccessLevel),
		"privilegeLevel":          llx.StringData(a.PrivilegeLevel),
		"directoryUser":           llx.BoolData(directoryUser),
		"distinguishedName":       llx.StringData(a.DistinguishedName),
		"passwordLastChangedAt":   llx.TimeDataPtr(apiTime(a.LastPasswordChange)),
		"passwordChangeRequired":  llx.BoolDataPtr(a.ChangePasswordOnNextLogin),
		"failedLoginAttemptCount": llx.IntDataPtr(a.FailedLoginAttempts),
	}
}

func (r *mqlJamf) accounts() ([]any, error) {
	accounts, err := listPages(apiGet(r.MqlRuntime), "/api/v1/accounts", privilegeReadAccounts,
		func(a accountRecord) string { return string(a.ID) })
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, a := range accounts {
		item, err := CreateResource(r.MqlRuntime, "jamf.account", accountArgs(a))
		if err != nil {
			return nil, err
		}
		account := item.(*mqlJamfAccount)
		account.cacheSiteID = a.SiteID
		account.cacheLdapServerID = a.LdapServerID
		res = append(res, account)
	}
	return res, nil
}

func (r *mqlJamf) accountGroups() ([]any, error) {
	groups, err := listPages(apiGet(r.MqlRuntime), "/api/v1/account-groups", privilegeReadAccountGroups,
		func(g accountGroupRecord) string { return string(g.ID) })
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, g := range groups {
		_, directoryGroup := g.LdapServerID.ref()
		item, err := CreateResource(r.MqlRuntime, "jamf.accountGroup", map[string]*llx.RawData{
			"id":             llx.StringData(string(g.ID)),
			"name":           llx.StringData(g.Name),
			"accessLevel":    llx.StringData(g.AccessLevel),
			"privilegeLevel": llx.StringData(g.PrivilegeLevel),
			"privileges":     llx.ArrayData(strSlice(g.Privileges), types.String),
			"directoryGroup": llx.BoolData(directoryGroup),
		})
		if err != nil {
			return nil, err
		}
		memberIDs := make([]string, len(g.Members))
		for i, m := range g.Members {
			memberIDs[i] = string(m.ID)
		}
		group := item.(*mqlJamfAccountGroup)
		group.cacheSiteID = g.SiteID
		group.cacheLdapServerID = g.LdapServerID
		group.cacheMemberIDs = memberIDs
		res = append(res, group)
	}
	return res, nil
}

func (a *mqlJamfAccount) id() (string, error) {
	return "jamf.account/" + a.Id.Data, nil
}

func (g *mqlJamfAccountGroup) id() (string, error) {
	return "jamf.accountGroup/" + g.Id.Data, nil
}

// groups returns the account groups listing the account as a member.
func (a *mqlJamfAccount) groups() ([]any, error) {
	root, err := jamfRoot(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	groups := root.GetAccountGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	res := []any{}
	for _, g := range groups.Data {
		for _, id := range g.(*mqlJamfAccountGroup).cacheMemberIDs {
			if id == a.Id.Data {
				res = append(res, g)
				break
			}
		}
	}
	return res, nil
}

// members resolves the group's members to accounts.
func (g *mqlJamfAccountGroup) members() ([]any, error) {
	res := []any{}
	if len(g.cacheMemberIDs) == 0 {
		return res, nil
	}
	root, err := jamfRoot(g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	accounts := root.GetAccounts()
	if accounts.Error != nil {
		return nil, accounts.Error
	}
	byID := make(map[string]any, len(accounts.Data))
	for _, a := range accounts.Data {
		byID[a.(*mqlJamfAccount).Id.Data] = a
	}
	for _, id := range g.cacheMemberIDs {
		account, ok := byID[id]
		if !ok {
			log.Debug().Str("group", g.Name.Data).Str("member", id).Msg("jamf: account group member is not a listed account")
			continue
		}
		res = append(res, account)
	}
	return res, nil
}

// administrator reports whether the account holds the Administrator privilege
// set. Under group-based access the set on the account itself is not what
// grants privileges, so only the groups count there.
func (a *mqlJamfAccount) administrator() (bool, error) {
	if a.AccessLevel.Data != accessLevelGroupBased {
		return a.PrivilegeLevel.Data == privilegeLevelAdministrator, nil
	}
	groups := a.GetGroups()
	if groups.Error != nil {
		return false, groups.Error
	}
	for _, g := range groups.Data {
		if g.(*mqlJamfAccountGroup).PrivilegeLevel.Data == privilegeLevelAdministrator {
			return true, nil
		}
	}
	return false, nil
}

// privileges reads the account's own privileges. The account list does not
// carry them, so this is one Classic API request per account.
func (a *mqlJamfAccount) privileges() ([]any, error) {
	var detail accountPrivileges
	if err := apiGet(a.MqlRuntime)("/JSSResource/accounts/userid/"+url.PathEscape(a.Id.Data), &detail); err != nil {
		return nil, classifyError(err, privilegeReadAccounts)
	}
	return strSlice(detail.names()), nil
}

func (a *mqlJamfAccount) site() (*mqlJamfSite, error) {
	return siteByID(a.MqlRuntime, &a.Site, a.cacheSiteID)
}

func (a *mqlJamfAccount) ldapServer() (*mqlJamfLdapServer, error) {
	return ldapServerByID(a.MqlRuntime, &a.LdapServer, a.cacheLdapServerID)
}

func (g *mqlJamfAccountGroup) site() (*mqlJamfSite, error) {
	return siteByID(g.MqlRuntime, &g.Site, g.cacheSiteID)
}

func (g *mqlJamfAccountGroup) ldapServer() (*mqlJamfLdapServer, error) {
	return ldapServerByID(g.MqlRuntime, &g.LdapServer, g.cacheLdapServerID)
}
