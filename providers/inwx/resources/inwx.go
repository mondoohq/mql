// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/inwx/connection"
)

// caller runs a DomRobot method. *connection.InwxConnection implements it.
type caller interface {
	Call(ctx context.Context, method string, params map[string]any, out any) error
}

const (
	// listPageLimit is the page size requested from the paged list methods.
	listPageLimit = 100
	// maxListPages stops a list walk whose count never comes within reach,
	// so a server that ignores the page parameter cannot loop forever.
	maxListPages = 1000
)

// listPaged walks a paged DomRobot list method. The resData of every page
// carries the total in `count` and the items under itemsKey. The walk stops
// when it holds count items or a page comes back empty.
func listPaged[T any](ctx context.Context, c caller, method string, params map[string]any, itemsKey string) ([]T, error) {
	var all []T
	var prev json.RawMessage
	for page := 1; page <= maxListPages; page++ {
		p := map[string]any{"page": page, "pagelimit": listPageLimit}
		for k, v := range params {
			p[k] = v
		}
		var res map[string]json.RawMessage
		if err := c.Call(ctx, method, p, &res); err != nil {
			return nil, err
		}
		var count connection.Int
		if raw, ok := res["count"]; ok {
			if err := json.Unmarshal(raw, &count); err != nil {
				return nil, llx.MalformedData(fmt.Errorf("inwx %s count does not parse: %w", method, err))
			}
		}
		var items []T
		if raw, ok := res[itemsKey]; ok && !isEmptyJSON(raw) {
			// A server that ignores the page parameter answers every page
			// with the first one; stop instead of collecting copies.
			if page > 1 && string(raw) == string(prev) {
				return nil, fmt.Errorf("inwx %s returned the same page twice, paging is not advancing", method)
			}
			prev = raw
			if err := json.Unmarshal(raw, &items); err != nil {
				return nil, llx.MalformedData(fmt.Errorf("inwx %s response does not parse: %w", method, err))
			}
		}
		all = append(all, items...)
		if len(items) == 0 || int64(len(all)) >= int64(count) {
			return all, nil
		}
	}
	return nil, fmt.Errorf("inwx %s did not finish within %d pages", method, maxListPages)
}

// isEmptyJSON is true for null and for an empty object or array. The API
// can encode an empty list as {}.
func isEmptyJSON(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s == "" || s == "null" || s == "{}" || s == "[]"
}

// decodeObject decodes a JSON object into a map. An empty list ([]), which
// the API sends for an empty object, and null give an empty map.
func decodeObject(raw json.RawMessage) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if isEmptyJSON(raw) || json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

func intPtr(v *connection.Int) *int64 {
	if v == nil {
		return nil
	}
	i := int64(*v)
	return &i
}

func stringOrNull(s connection.String) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	return llx.StringData(string(s))
}

func conn(runtime *plugin.Runtime) *connection.InwxConnection {
	return runtime.Connection.(*connection.InwxConnection)
}

func (r *mqlInwx) id() (string, error) {
	return "inwx/" + conn(r.MqlRuntime).AssetID(), nil
}

type mqlInwxInternal struct {
	dnssec dnssecCache
}

// rootResource returns the cached inwx root resource.
func rootResource(runtime *plugin.Runtime) (*mqlInwx, error) {
	obj, err := CreateResource(runtime, "inwx", nil)
	if err != nil {
		return nil, err
	}
	return obj.(*mqlInwx), nil
}

// accountInfo is the part of account.info this provider reads. Names,
// addresses, phone numbers, email addresses, the service PIN, and bank
// details are left out on purpose.
type accountInfo struct {
	AccountID          connection.Int     `json:"accountId"`
	CustomerID         connection.Int     `json:"customerId"`
	CustomerNo         connection.Int     `json:"customerNo"`
	Username           connection.String  `json:"username"`
	CrDate             connection.String  `json:"crDate"`
	SecureMode         connection.Bool    `json:"secureMode"`
	NotificationEmail  connection.Bool    `json:"notificationEmail"`
	RenewalReport      connection.Bool    `json:"renewalReport"`
	DefaultRegistrant  *connection.Int    `json:"defaultRegistrant"`
	DefaultAdmin       *connection.Int    `json:"defaultAdmin"`
	DefaultTech        *connection.Int    `json:"defaultTech"`
	DefaultBilling     *connection.Int    `json:"defaultBilling"`
	DefaultRenewalMode connection.String  `json:"defaultRenewalMode"`
	LastLogin          connection.String  `json:"lastLogin"`
	LoginCount         *connection.Int    `json:"loginCount"`
	TFA                *connection.String `json:"tfa"`
	LastIP             connection.String  `json:"lastIP"`
	Verification       connection.Bool    `json:"verification"`
	Required2FA        connection.Bool    `json:"required2fa"`
}

// twoFactor returns the method and whether two-factor authentication is on.
// INWX reports the method, or the string "0" when none is used. When
// account.info leaves tfa out, the login answer decides.
func (a *accountInfo) twoFactor(login *connection.LoginResult) (string, *bool) {
	var tfa *connection.String
	switch {
	case a.TFA != nil:
		tfa = a.TFA
	case login != nil:
		tfa = &login.TFA
	default:
		return "", nil
	}
	m := strings.TrimSpace(string(*tfa))
	enabled := m != "" && m != "0"
	if !enabled {
		m = ""
	}
	return m, &enabled
}

func getAccountInfo(ctx context.Context, c caller) (*accountInfo, error) {
	var res accountInfo
	if err := c.Call(ctx, "account.info", nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

type mqlInwxCustomerAccountInternal struct {
	cacheDefaultRegistrant *int64
	cacheDefaultAdmin      *int64
	cacheDefaultTech       *int64
	cacheDefaultBilling    *int64
}

func (r *mqlInwx) account() (*mqlInwxCustomerAccount, error) {
	c := conn(r.MqlRuntime)
	info, err := getAccountInfo(context.Background(), c)
	if err != nil {
		return nil, err
	}
	method, enabled := info.twoFactor(c.Login())
	res, err := CreateResource(r.MqlRuntime, "inwx.customerAccount", map[string]*llx.RawData{
		"__id":                     llx.StringData("inwx.customerAccount/" + strconv.FormatInt(int64(info.AccountID), 10)),
		"id":                       llx.IntData(int64(info.AccountID)),
		"customerId":               llx.IntData(int64(info.CustomerID)),
		"customerNumber":           llx.IntData(int64(info.CustomerNo)),
		"username":                 llx.StringData(string(info.Username)),
		"createdAt":                llx.TimeDataPtr(connection.ParseTime(string(info.CrDate))),
		"twoFactorMethod":          llx.StringData(method),
		"twoFactorEnabled":         llx.BoolDataPtr(enabled),
		"twoFactorRequired":        llx.BoolDataPtr(info.Required2FA.Ptr()),
		"secureMode":               llx.BoolDataPtr(info.SecureMode.Ptr()),
		"lastLoginAt":              llx.TimeDataPtr(connection.ParseTime(string(info.LastLogin))),
		"loginCount":               llx.IntDataPtr(intPtr(info.LoginCount)),
		"lastLoginIp":              llx.StringData(string(info.LastIP)),
		"notificationEmailEnabled": llx.BoolDataPtr(info.NotificationEmail.Ptr()),
		"renewalReportEnabled":     llx.BoolDataPtr(info.RenewalReport.Ptr()),
		"defaultRenewalMode":       llx.StringData(string(info.DefaultRenewalMode)),
		"verificationPending":      llx.BoolDataPtr(info.Verification.Ptr()),
	})
	if err != nil {
		return nil, err
	}
	acc := res.(*mqlInwxCustomerAccount)
	acc.cacheDefaultRegistrant = intPtr(info.DefaultRegistrant)
	acc.cacheDefaultAdmin = intPtr(info.DefaultAdmin)
	acc.cacheDefaultTech = intPtr(info.DefaultTech)
	acc.cacheDefaultBilling = intPtr(info.DefaultBilling)
	return acc, nil
}

func (r *mqlInwxCustomerAccount) defaultRegistrant() (*mqlInwxContact, error) {
	c, err := contactByID(r.MqlRuntime, r.cacheDefaultRegistrant)
	if c == nil && err == nil {
		r.DefaultRegistrant.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return c, err
}

func (r *mqlInwxCustomerAccount) defaultAdmin() (*mqlInwxContact, error) {
	c, err := contactByID(r.MqlRuntime, r.cacheDefaultAdmin)
	if c == nil && err == nil {
		r.DefaultAdmin.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return c, err
}

func (r *mqlInwxCustomerAccount) defaultTech() (*mqlInwxContact, error) {
	c, err := contactByID(r.MqlRuntime, r.cacheDefaultTech)
	if c == nil && err == nil {
		r.DefaultTech.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return c, err
}

func (r *mqlInwxCustomerAccount) defaultBilling() (*mqlInwxContact, error) {
	c, err := contactByID(r.MqlRuntime, r.cacheDefaultBilling)
	if c == nil && err == nil {
		r.DefaultBilling.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return c, err
}

// subaccountRecord is one entry of account.list. Names, addresses, and email
// addresses are not decoded.
type subaccountRecord struct {
	ID         connection.Int    `json:"id"`
	Username   connection.String `json:"username"`
	TfaEnabled connection.Bool   `json:"tfaEnabled"`
}

type accountListResponse struct {
	AdminID  connection.Int  `json:"adminId"`
	Accounts json.RawMessage `json:"accounts"`
}

func listSubaccounts(ctx context.Context, c caller) ([]subaccountRecord, error) {
	var res accountListResponse
	if err := c.Call(ctx, "account.list", nil, &res); err != nil {
		return nil, err
	}
	if isEmptyJSON(res.Accounts) {
		return nil, nil
	}
	var accounts []subaccountRecord
	if err := json.Unmarshal(res.Accounts, &accounts); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("inwx account.list response does not parse: %w", err))
	}
	return accounts, nil
}

func (r *mqlInwx) subaccounts() ([]any, error) {
	list, err := listSubaccounts(context.Background(), conn(r.MqlRuntime))
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for _, a := range list {
		obj, err := CreateResource(r.MqlRuntime, "inwx.subaccount", map[string]*llx.RawData{
			"__id":             llx.StringData("inwx.subaccount/" + strconv.FormatInt(int64(a.ID), 10)),
			"id":               llx.IntData(int64(a.ID)),
			"username":         llx.StringData(string(a.Username)),
			"twoFactorEnabled": llx.BoolDataPtr(a.TfaEnabled.Ptr()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// contactRecord is one entry of contact.list. Names, addresses, phone
// numbers, and email addresses are not decoded.
type contactRecord struct {
	RoID               connection.Int    `json:"roId"`
	ID                 connection.Int    `json:"id"`
	Type               connection.String `json:"type"`
	Org                connection.String `json:"org"`
	CC                 connection.String `json:"cc"`
	ReadOnly           connection.Bool   `json:"readOnly"`
	UsedCount          *connection.Int   `json:"usedCount"`
	VerificationStatus connection.String `json:"verificationStatus"`
}

// handleID is the id domains and the account reference a contact by: the
// repository object id, or the id when the list leaves roId out.
func (c *contactRecord) handleID() int64 {
	if c.RoID != 0 {
		return int64(c.RoID)
	}
	return int64(c.ID)
}

func listContacts(ctx context.Context, c caller) ([]contactRecord, error) {
	return listPaged[contactRecord](ctx, c, "contact.list", nil, "contact")
}

type mqlInwxContactInternal struct {
	// altID is the contact's id when it differs from its roId, so a
	// reference by either resolves.
	altID int64
}

func (r *mqlInwx) contacts() ([]any, error) {
	list, err := listContacts(context.Background(), conn(r.MqlRuntime))
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for i := range list {
		ct := &list[i]
		id := ct.handleID()
		obj, err := CreateResource(r.MqlRuntime, "inwx.contact", map[string]*llx.RawData{
			"__id":               llx.StringData("inwx.contact/" + strconv.FormatInt(id, 10)),
			"id":                 llx.IntData(id),
			"type":               llx.StringData(string(ct.Type)),
			"organization":       llx.StringData(string(ct.Org)),
			"countryCode":        llx.StringData(string(ct.CC)),
			"readOnly":           llx.BoolDataPtr(ct.ReadOnly.Ptr()),
			"usedCount":          llx.IntDataPtr(intPtr(ct.UsedCount)),
			"verificationStatus": llx.StringData(string(ct.VerificationStatus)),
		})
		if err != nil {
			return nil, err
		}
		obj.(*mqlInwxContact).altID = int64(ct.ID)
		res = append(res, obj)
	}
	return res, nil
}

// contactByID resolves a contact handle reference through the cached contact
// list. It returns nil, nil for an unset reference (nil or 0) and for a
// handle the list does not hold.
func contactByID(runtime *plugin.Runtime, id *int64) (*mqlInwxContact, error) {
	if id == nil || *id == 0 {
		return nil, nil
	}
	root, err := rootResource(runtime)
	if err != nil {
		return nil, err
	}
	contacts := root.GetContacts()
	if contacts.Error != nil {
		return nil, contacts.Error
	}
	return findContact(contacts.Data, *id), nil
}

func findContact(contacts []any, id int64) *mqlInwxContact {
	for _, it := range contacts {
		c, ok := it.(*mqlInwxContact)
		if ok && (c.Id.Data == id || (c.altID != 0 && c.altID == id)) {
			return c
		}
	}
	return nil
}
