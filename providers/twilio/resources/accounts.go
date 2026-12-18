// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/twilio/connection"
)

// accountRecord is an account in the 2010-04-01 API. The API also returns the
// account's auth_token; it is deliberately not decoded.
type accountRecord struct {
	Sid             string `json:"sid"`
	FriendlyName    string `json:"friendly_name"`
	Status          string `json:"status"`
	Type            string `json:"type"`
	OwnerAccountSid string `json:"owner_account_sid"`
	DateCreated     string `json:"date_created"`
	DateUpdated     string `json:"date_updated"`
}

// isSubaccount reports whether another account owns this one.
func (a accountRecord) isSubaccount() bool {
	return a.OwnerAccountSid != "" && a.OwnerAccountSid != a.Sid
}

type mqlTwilioAccountInternal struct {
	cacheOwnerAccountSid string
}

func newAccount(runtime *plugin.Runtime, a accountRecord) (*mqlTwilioAccount, error) {
	res, err := CreateResource(runtime, "twilio.account", map[string]*llx.RawData{
		"__id":         llx.StringData(a.Sid),
		"sid":          llx.StringData(a.Sid),
		"friendlyName": llx.StringData(a.FriendlyName),
		"status":       llx.StringData(a.Status),
		"type":         llx.StringData(a.Type),
		"isSubaccount": llx.BoolData(a.isSubaccount()),
		"createdAt":    llx.TimeDataPtr(parseTime(a.DateCreated)),
		"updatedAt":    llx.TimeDataPtr(parseTime(a.DateUpdated)),
	})
	if err != nil {
		return nil, err
	}
	acc := res.(*mqlTwilioAccount)
	acc.cacheOwnerAccountSid = a.OwnerAccountSid
	return acc, nil
}

func getAccount(ctx context.Context, conn *connection.TwilioConnection, sid string) (*accountRecord, error) {
	var a accountRecord
	path := "/2010-04-01/Accounts/" + url.PathEscape(sid) + ".json"
	if err := conn.Get(ctx, connection.HostAPI, path, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

func initTwilioAccount(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	sidArg, ok := args["sid"]
	if !ok {
		return nil, nil, errors.New("twilio.account requires a sid")
	}
	sid, _ := sidArg.Value.(string)
	if sid == "" {
		return nil, nil, errors.New("twilio.account requires a non-empty sid")
	}
	// The scanned account and its subaccounts are read once for the whole
	// scan; a parent reference resolves against them without another call.
	// Only an account outside them (the parent of a scanned subaccount) is
	// read on its own.
	if cached, err := cachedAccount(runtime, sid); err == nil && cached != nil {
		return nil, cached, nil
	}
	a, err := getAccount(context.Background(), twilioConn(runtime), sid)
	if err != nil {
		if connection.IsNotFound(err) {
			return nil, nil, fmt.Errorf("twilio.account with sid %q not found", sid)
		}
		return nil, nil, twilioConn(runtime).Classify(err)
	}
	res, err := newAccount(runtime, *a)
	return nil, res, err
}

func (a *mqlTwilioAccount) id() (string, error) {
	return a.Sid.Data, nil
}

func (r *mqlTwilio) currentAccount() (*mqlTwilioAccount, error) {
	conn := twilioConn(r.MqlRuntime)
	a, err := getAccount(context.Background(), conn, conn.AccountSid())
	if err != nil {
		return nil, conn.Classify(err)
	}
	return newAccount(r.MqlRuntime, *a)
}

func (r *mqlTwilio) subaccounts() ([]any, error) {
	conn := twilioConn(r.MqlRuntime)
	accounts, err := listOf[accountRecord](context.Background(), conn, connection.HostAPI, "/2010-04-01/Accounts.json", "accounts")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, a := range subaccountsOf(accounts, conn.AccountSid()) {
		acc, err := newAccount(r.MqlRuntime, a)
		if err != nil {
			return nil, err
		}
		res = append(res, acc)
	}
	return res, nil
}

// subaccountsOf returns the accounts in list other than the scanned account.
// The accounts list holds the account that makes the request as well as its
// subaccounts.
func subaccountsOf(list []accountRecord, self string) []accountRecord {
	res := []accountRecord{}
	for _, a := range list {
		if a.Sid != self {
			res = append(res, a)
		}
	}
	return res
}

func (a *mqlTwilioAccount) parentAccount() (*mqlTwilioAccount, error) {
	owner := a.cacheOwnerAccountSid
	if owner == "" || owner == a.Sid.Data {
		a.ParentAccount.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "twilio.account", map[string]*llx.RawData{
		"sid": llx.StringData(owner),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlTwilioAccount), nil
}

// cachedAccount returns the account with the given sid from what the scan has
// already read: the scanned account or one of its subaccounts. It is nil when
// neither holds it.
func cachedAccount(runtime *plugin.Runtime, sid string) (*mqlTwilioAccount, error) {
	root, err := twilioRoot(runtime)
	if err != nil {
		return nil, err
	}
	if sid == twilioConn(runtime).AccountSid() {
		current := root.GetCurrentAccount()
		if current.Error != nil {
			return nil, current.Error
		}
		return current.Data, nil
	}
	return bySid[*mqlTwilioAccount](runtime, "twilio.account", (*mqlTwilio).GetSubaccounts, sid)
}

type apiKeyRecord struct {
	Sid          string `json:"sid"`
	FriendlyName string `json:"friendly_name"`
	DateCreated  string `json:"date_created"`
	DateUpdated  string `json:"date_updated"`
}

func initTwilioApiKey(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initBySid(runtime, args, "twilio.apiKey", (*mqlTwilio).GetApiKeys)
}

func (k *mqlTwilioApiKey) id() (string, error) {
	return k.Sid.Data, nil
}

func (r *mqlTwilio) apiKeys() ([]any, error) {
	conn := twilioConn(r.MqlRuntime)
	keys, err := listOf[apiKeyRecord](context.Background(), conn, connection.HostAPI, conn.AccountPath("/Keys.json"), "keys")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, k := range keys {
		key, err := CreateResource(r.MqlRuntime, "twilio.apiKey", map[string]*llx.RawData{
			"__id":         llx.StringData(k.Sid),
			"sid":          llx.StringData(k.Sid),
			"friendlyName": llx.StringData(k.FriendlyName),
			"createdAt":    llx.TimeDataPtr(parseTime(k.DateCreated)),
			"updatedAt":    llx.TimeDataPtr(parseTime(k.DateUpdated)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, key)
	}
	return res, nil
}

type publicKeyRecord struct {
	Sid          string `json:"sid"`
	FriendlyName string `json:"friendly_name"`
	DateCreated  string `json:"date_created"`
	DateUpdated  string `json:"date_updated"`
}

func initTwilioPublicKey(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initBySid(runtime, args, "twilio.publicKey", (*mqlTwilio).GetPublicKeys)
}

func (k *mqlTwilioPublicKey) id() (string, error) {
	return k.Sid.Data, nil
}

func (r *mqlTwilio) publicKeys() ([]any, error) {
	conn := twilioConn(r.MqlRuntime)
	keys, err := listOf[publicKeyRecord](context.Background(), conn, connection.HostAccounts, "/v1/Credentials/PublicKeys", "credentials")
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, k := range keys {
		key, err := CreateResource(r.MqlRuntime, "twilio.publicKey", map[string]*llx.RawData{
			"__id":         llx.StringData(k.Sid),
			"sid":          llx.StringData(k.Sid),
			"friendlyName": llx.StringData(k.FriendlyName),
			"createdAt":    llx.TimeDataPtr(parseTime(k.DateCreated)),
			"updatedAt":    llx.TimeDataPtr(parseTime(k.DateUpdated)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, key)
	}
	return res, nil
}
