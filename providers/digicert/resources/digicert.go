// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digicert/connection"
	"go.mondoo.com/mql/types"
)

func (r *mqlDigicert) id() (string, error) {
	return "digicert", nil
}

func conn(runtime *plugin.Runtime) *connection.DigicertConnection {
	return runtime.Connection.(*connection.DigicertConnection)
}

// root returns the one digicert resource of the connection, whose list fields
// hold what the references of other resources resolve against.
func root(runtime *plugin.Runtime) (*mqlDigicert, error) {
	res, err := CreateResource(runtime, "digicert", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDigicert), nil
}

// timestamp decodes a CertCentral date. The API writes a date and time as
// RFC 3339 ("2026-12-24T13:57:36+00:00") and a validity date as a plain day
// ("2027-01-31"). An absent, empty or unreadable value is a nil time, never
// the year 1.
type timestamp struct {
	t *time.Time
}

func (ts *timestamp) UnmarshalJSON(b []byte) error {
	if len(b) < 2 || b[0] != '"' {
		return nil
	}
	s := string(b[1 : len(b)-1])
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
		if tt, err := time.Parse(layout, s); err == nil {
			if !tt.IsZero() {
				ts.t = &tt
			}
			return nil
		}
	}
	return nil
}

// Time returns the decoded time, or nil when the source had none.
func (ts timestamp) Time() *time.Time {
	return ts.t
}

func strSliceToAny(in []string) []any {
	out := make([]any, len(in))
	for i := range in {
		out[i] = in[i]
	}
	return out
}

// --- account --------------------------------------------------------------

type accountRecord struct {
	ID                    int64  `json:"id"`
	PrimaryOrganizationID int64  `json:"primary_organization_id"`
	MakeRenewalCalls      bool   `json:"make_renewal_calls"`
	ExpressInstallEnabled bool   `json:"express_install_enabled"`
	CertTransparency      string `json:"cert_transparency"`
	CertCentralType       string `json:"cert_central_type"`
}

type mqlDigicertAccountInternal struct {
	cachePrimaryOrganizationID int64
}

func (r *mqlDigicert) currentAccount() (*mqlDigicertAccount, error) {
	var rec accountRecord
	if err := conn(r.MqlRuntime).Get(context.Background(), "/account", nil, &rec); err != nil {
		return nil, connection.Classify(err)
	}
	if rec.ID == 0 {
		return nil, llx.MalformedData(errors.New("digicert API /account: the response has no account id"))
	}
	res, err := CreateResource(r.MqlRuntime, "digicert.account", map[string]*llx.RawData{
		"id":                      llx.IntData(rec.ID),
		"type":                    llx.StringData(rec.CertCentralType),
		"certificateTransparency": llx.StringData(rec.CertTransparency),
		"renewalCallsEnabled":     llx.BoolData(rec.MakeRenewalCalls),
		"expressInstallEnabled":   llx.BoolData(rec.ExpressInstallEnabled),
	})
	if err != nil {
		return nil, err
	}
	account := res.(*mqlDigicertAccount)
	account.cachePrimaryOrganizationID = rec.PrimaryOrganizationID
	return account, nil
}

func (r *mqlDigicertAccount) id() (string, error) {
	return fmt.Sprintf("digicert.account/%d", r.Id.Data), nil
}

func (r *mqlDigicertAccount) primaryOrganization() (*mqlDigicertOrganization, error) {
	org, err := organizationByID(r.MqlRuntime, r.cachePrimaryOrganizationID)
	if err != nil {
		return nil, err
	}
	if org == nil {
		r.PrimaryOrganization.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return org, nil
}

// --- users ----------------------------------------------------------------

type roleRecord struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type userRecord struct {
	ID            int64        `json:"id"`
	Username      string       `json:"username"`
	FirstName     string       `json:"first_name"`
	LastName      string       `json:"last_name"`
	Email         string       `json:"email"`
	Status        string       `json:"status"`
	Type          string       `json:"type"`
	LastLoginDate timestamp    `json:"last_login_date"`
	AccessRoles   []roleRecord `json:"access_roles"`
}

func (u userRecord) roleNames() []string {
	out := make([]string, 0, len(u.AccessRoles))
	for _, role := range u.AccessRoles {
		out = append(out, role.Name)
	}
	return out
}

func (r *mqlDigicert) users() ([]any, error) {
	recs, err := connection.GetPaged[userRecord](context.Background(), conn(r.MqlRuntime), "/user", nil, "users")
	if err != nil {
		return nil, connection.Classify(err)
	}
	out := make([]any, 0, len(recs))
	for _, rec := range recs {
		res, err := CreateResource(r.MqlRuntime, "digicert.user", map[string]*llx.RawData{
			"id":          llx.IntData(rec.ID),
			"username":    llx.StringData(rec.Username),
			"firstName":   llx.StringData(rec.FirstName),
			"lastName":    llx.StringData(rec.LastName),
			"email":       llx.StringData(rec.Email),
			"status":      llx.StringData(rec.Status),
			"type":        llx.StringData(rec.Type),
			"roles":       llx.ArrayData(strSliceToAny(rec.roleNames()), types.String),
			"lastLoginAt": llx.TimeDataPtr(rec.LastLoginDate.Time()),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigicertUser) id() (string, error) {
	return fmt.Sprintf("digicert.user/%d", r.Id.Data), nil
}

// userByID finds a user in the account's user list. It returns nil for an ID
// the list does not hold, for example a user of another division that the
// key cannot see.
func userByID(runtime *plugin.Runtime, id int64) (*mqlDigicertUser, error) {
	if id == 0 {
		return nil, nil
	}
	r, err := root(runtime)
	if err != nil {
		return nil, err
	}
	users := r.GetUsers()
	if users.Error != nil {
		return nil, users.Error
	}
	for _, u := range users.Data {
		if user := u.(*mqlDigicertUser); user.Id.Data == id {
			return user, nil
		}
	}
	return nil, nil
}

func (r *mqlDigicert) currentUser() (*mqlDigicertUser, error) {
	var me struct {
		ID int64 `json:"id"`
	}
	if err := conn(r.MqlRuntime).Get(context.Background(), "/user/me", nil, &me); err != nil {
		return nil, connection.Classify(err)
	}
	user, err := userByID(r.MqlRuntime, me.ID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		r.CurrentUser.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return user, nil
}

// --- API keys -------------------------------------------------------------

type apiKeyRecord struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	User struct {
		ID int64 `json:"id"`
	} `json:"user"`
	Status             string    `json:"status"`
	CreateDate         timestamp `json:"create_date"`
	LastUsedDate       timestamp `json:"last_used_date"`
	IsLegacy           bool      `json:"is_legacy"`
	RestrictedToRoleID int64     `json:"restricted_to_role_id"`
}

type mqlDigicertApiKeyInternal struct {
	cacheUserID int64
}

func (r *mqlDigicert) apiKeys() ([]any, error) {
	recs, err := connection.GetPaged[apiKeyRecord](context.Background(), conn(r.MqlRuntime), "/key", nil, "api_keys")
	if err != nil {
		return nil, connection.Classify(err)
	}
	out := make([]any, 0, len(recs))
	for _, rec := range recs {
		res, err := CreateResource(r.MqlRuntime, "digicert.apiKey", map[string]*llx.RawData{
			"id":                 llx.IntData(rec.ID),
			"name":               llx.StringData(rec.Name),
			"status":             llx.StringData(rec.Status),
			"restrictedToRoleId": llx.IntData(rec.RestrictedToRoleID),
			"legacy":             llx.BoolData(rec.IsLegacy),
			"createdAt":          llx.TimeDataPtr(rec.CreateDate.Time()),
			"lastUsedAt":         llx.TimeDataPtr(rec.LastUsedDate.Time()),
		})
		if err != nil {
			return nil, err
		}
		key := res.(*mqlDigicertApiKey)
		key.cacheUserID = rec.User.ID
		out = append(out, key)
	}
	return out, nil
}

func (r *mqlDigicertApiKey) id() (string, error) {
	return fmt.Sprintf("digicert.apiKey/%d", r.Id.Data), nil
}

func (r *mqlDigicertApiKey) user() (*mqlDigicertUser, error) {
	user, err := userByID(r.MqlRuntime, r.cacheUserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		r.User.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return user, nil
}

// --- organizations --------------------------------------------------------

type organizationRecord struct {
	ID          int64  `json:"id"`
	Status      string `json:"status"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	IsActive    bool   `json:"is_active"`
	Address     string `json:"address"`
	City        string `json:"city"`
	State       string `json:"state"`
	Zip         string `json:"zip"`
	Country     string `json:"country"`
}

func (r *mqlDigicert) organizations() ([]any, error) {
	recs, err := connection.GetPaged[organizationRecord](context.Background(), conn(r.MqlRuntime), "/organization", nil, "organizations")
	if err != nil {
		return nil, connection.Classify(err)
	}
	out := make([]any, 0, len(recs))
	for _, rec := range recs {
		res, err := CreateResource(r.MqlRuntime, "digicert.organization", map[string]*llx.RawData{
			"id":          llx.IntData(rec.ID),
			"name":        llx.StringData(rec.Name),
			"displayName": llx.StringData(rec.DisplayName),
			"status":      llx.StringData(rec.Status),
			"active":      llx.BoolData(rec.IsActive),
			"address":     llx.StringData(rec.Address),
			"city":        llx.StringData(rec.City),
			"state":       llx.StringData(rec.State),
			"zip":         llx.StringData(rec.Zip),
			"country":     llx.StringData(rec.Country),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigicertOrganization) id() (string, error) {
	return fmt.Sprintf("digicert.organization/%d", r.Id.Data), nil
}

// organizationByID finds an organization in the account's list, or returns
// nil for an ID the list does not hold.
func organizationByID(runtime *plugin.Runtime, id int64) (*mqlDigicertOrganization, error) {
	if id == 0 {
		return nil, nil
	}
	r, err := root(runtime)
	if err != nil {
		return nil, err
	}
	orgs := r.GetOrganizations()
	if orgs.Error != nil {
		return nil, orgs.Error
	}
	for _, o := range orgs.Data {
		if org := o.(*mqlDigicertOrganization); org.Id.Data == id {
			return org, nil
		}
	}
	return nil, nil
}
