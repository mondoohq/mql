// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strconv"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/akeyless/connection"
	"go.mondoo.com/mql/types"
)

func (r *mqlAkeyless) id() (string, error) {
	return "akeyless", nil
}

func akeylessConn(runtime *plugin.Runtime) *connection.AkeylessConnection {
	return runtime.Connection.(*connection.AkeylessConnection)
}

// nonZeroTime returns nil for an absent time and for the zero time the API
// sends for a date that was never set (0001-01-01T00:00:00Z).
func nonZeroTime(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	return t
}

// unixTime converts a unix timestamp in seconds, where 0 means "never", into
// a time. It returns nil for nil and 0.
func unixTime(v *int64) *time.Time {
	if v == nil || *v == 0 {
		return nil
	}
	t := time.Unix(*v, 0).UTC()
	return &t
}

func idString(v *int64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatInt(*v, 10)
}

func strSlice(v []string) []any {
	if v == nil {
		return []any{}
	}
	return convert.SliceAnyToInterface(v)
}

// nullResource marks a singular resource field as resolved to null. The
// runtime needs the state set before a nil, nil return.
func nullResource[T any](f *plugin.TValue[T]) {
	f.State = plugin.StateIsSet | plugin.StateIsNull
}

func (r *mqlAkeyless) settings() (*mqlAkeylessAccountSettings, error) {
	conn := akeylessConn(r.MqlRuntime)
	s, err := conn.AccountSettings(context.Background())
	if err != nil {
		return nil, connection.Classify(err)
	}
	return newAccountSettings(r.MqlRuntime, s)
}

func newAccountSettings(runtime *plugin.Runtime, s *connection.AccountSettings) (*mqlAkeylessAccountSettings, error) {
	g := s.GeneralSettings
	if g == nil {
		g = &connection.AccountGeneralSettings{}
	}
	args := map[string]*llx.RawData{
		"__id":                              llx.StringData("akeyless.accountSettings/" + s.AccountID),
		"id":                                llx.StringData(s.AccountID),
		"companyName":                       llx.StringData(s.CompanyName),
		"defaultProtectionKeyLocked":        llx.BoolDataPtr(g.LockDefaultKey),
		"itemsProtectedByDefault":           llx.BoolDataPtr(g.ProtectItemsByDefault),
		"authMethodOwnerRequired":           llx.BoolDataPtr(g.RequireAuthMethodOwner),
		"accessRequestEnabled":              llx.BoolDataPtr(g.EnableRequestForAccess),
		"staticPasswordHidden":              llx.BoolDataPtr(g.HideStaticPassword),
		"secretRevealCopyHidden":            llx.BoolDataPtr(g.HideSecretRevealCopy),
		"allowedClientIps":                  llx.ArrayData([]any{}, types.String),
		"allowedClientIpsLocked":            llx.NilData,
		"allowedGatewayIps":                 llx.ArrayData([]any{}, types.String),
		"allowedGatewayIpsLocked":           llx.NilData,
		"allowedClientTypes":                llx.ArrayData([]any{}, types.String),
		"allowedClientTypesLocked":          llx.NilData,
		"jwtTtlDefaultMinutes":              llx.NilData,
		"jwtTtlMinimumMinutes":              llx.NilData,
		"jwtTtlMaximumMinutes":              llx.NilData,
		"dynamicSecretMaxTtlEnabled":        llx.NilData,
		"dynamicSecretMaxTtlMinutes":        llx.NilData,
		"rotationMaxIntervalEnabled":        llx.NilData,
		"rotationMaxIntervalDays":           llx.NilData,
		"passwordLength":                    llx.NilData,
		"passwordCapitalLettersEnabled":     llx.NilData,
		"passwordLowercaseLettersEnabled":   llx.NilData,
		"passwordNumbersEnabled":            llx.NilData,
		"passwordSpecialCharactersEnabled":  llx.NilData,
		"sharingEnabled":                    llx.NilData,
		"sharingAllowedEmailDomains":        llx.ArrayData([]any{}, types.String),
		"sharingDefaultLinkTtlMinutes":      llx.NilData,
		"itemUsageEventEnabled":             llx.NilData,
		"itemUsageEventIntervalDays":        llx.NilData,
		"authUsageEventEnabled":             llx.NilData,
		"authUsageEventIntervalDays":        llx.NilData,
		"itemLockingEnabled":                llx.NilData,
		"itemLockingMaxTtlMinutes":          llx.NilData,
		"classicKeyProtectionEnabled":       llx.NilData,
		"defaultVersioning":                 llx.NilData,
		"forceNewVersions":                  llx.NilData,
		"eventForwarderAllowedEmailDomains": llx.ArrayData(strSlice(g.EventForwarderAllowedEmailDomains), types.String),
	}
	if v := g.AllowedClientsIPs; v != nil {
		args["allowedClientIps"] = llx.ArrayData(strSlice(connection.SplitCIDRs(v.CidrWhitelist)), types.String)
		args["allowedClientIpsLocked"] = llx.BoolDataPtr(v.Lock)
	}
	if v := g.AllowedGatewaysIPs; v != nil {
		args["allowedGatewayIps"] = llx.ArrayData(strSlice(connection.SplitCIDRs(v.CidrWhitelist)), types.String)
		args["allowedGatewayIpsLocked"] = llx.BoolDataPtr(v.Lock)
	}
	if v := g.AllowedClientTypes; v != nil {
		args["allowedClientTypes"] = llx.ArrayData(strSlice(v.ClientTypes), types.String)
		args["allowedClientTypesLocked"] = llx.BoolDataPtr(v.Lock)
	}
	if v := s.SystemAccessCredsSettings; v != nil {
		args["jwtTtlDefaultMinutes"] = llx.IntDataPtr(v.JwtTTLDefault)
		args["jwtTtlMinimumMinutes"] = llx.IntDataPtr(v.JwtTTLMinimum)
		args["jwtTtlMaximumMinutes"] = llx.IntDataPtr(v.JwtTTLMaximum)
	}
	if v := g.DynamicSecretMaxTTL; v != nil {
		args["dynamicSecretMaxTtlEnabled"] = llx.BoolDataPtr(v.Enable)
		args["dynamicSecretMaxTtlMinutes"] = llx.IntDataPtr(v.MaxTTLByMinutes)
	}
	if v := g.RotationSecretMaxInterval; v != nil {
		args["rotationMaxIntervalEnabled"] = llx.BoolDataPtr(v.Enable)
		args["rotationMaxIntervalDays"] = llx.IntDataPtr(v.MaxIntervalByDays)
	}
	if v := g.PasswordPolicy; v != nil {
		args["passwordLength"] = llx.IntDataPtr(v.PasswordLength)
		args["passwordCapitalLettersEnabled"] = llx.BoolDataPtr(v.UseCapitalLetters)
		args["passwordLowercaseLettersEnabled"] = llx.BoolDataPtr(v.UseLowerLetters)
		args["passwordNumbersEnabled"] = llx.BoolDataPtr(v.UseNumbers)
		args["passwordSpecialCharactersEnabled"] = llx.BoolDataPtr(v.UseSpecialCharacters)
	}
	if v := g.SharingPolicy; v != nil {
		args["sharingEnabled"] = llx.BoolDataPtr(v.Enable)
		args["sharingAllowedEmailDomains"] = llx.ArrayData(strSlice(v.AllowedEmailDomains), types.String)
		args["sharingDefaultLinkTtlMinutes"] = llx.IntDataPtr(v.DefaultShareLinkTTL)
	}
	if v := g.ItemUsageEvent; v != nil {
		args["itemUsageEventEnabled"] = llx.BoolDataPtr(v.Enable)
		args["itemUsageEventIntervalDays"] = llx.IntDataPtr(v.IntervalByDays)
	}
	if v := g.AuthUsageEvent; v != nil {
		args["authUsageEventEnabled"] = llx.BoolDataPtr(v.Enable)
		args["authUsageEventIntervalDays"] = llx.IntDataPtr(v.IntervalByDays)
	}
	if v := g.ItemLocking; v != nil {
		args["itemLockingEnabled"] = llx.BoolDataPtr(v.Enable)
		args["itemLockingMaxTtlMinutes"] = llx.IntDataPtr(v.MaxLockTTLMins)
	}
	if v := g.DataProtectionSection; v != nil {
		args["classicKeyProtectionEnabled"] = llx.BoolDataPtr(v.EnableClassicKeyProtection)
	}
	if v := s.ObjectVersionSettings; v != nil {
		args["defaultVersioning"] = llx.BoolDataPtr(v.DefaultVersioning)
		args["forceNewVersions"] = llx.BoolDataPtr(v.ForceNewVersions)
	}

	res, err := CreateResource(runtime, "akeyless.accountSettings", args)
	if err != nil {
		return nil, err
	}
	m := res.(*mqlAkeylessAccountSettings)
	m.defaultKeyItemID = g.AccountDefaultKeyItemID
	m.defaultKeyName = g.AccountDefaultKeyName
	return m, nil
}

type mqlAkeylessAccountSettingsInternal struct {
	defaultKeyItemID *int64
	defaultKeyName   string
}

func (r *mqlAkeylessAccountSettings) defaultProtectionKey() (*mqlAkeylessItem, error) {
	id := r.defaultKeyItemID
	if id != nil && *id == 0 {
		id = nil
	}
	item, err := findItem(r.MqlRuntime, id, r.defaultKeyName)
	if err != nil {
		return nil, err
	}
	if item == nil {
		nullResource(&r.DefaultProtectionKey)
	}
	return item, nil
}
