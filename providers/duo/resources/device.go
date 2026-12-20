// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func (r *mqlDuo) phones() ([]any, error) {
	phones, err := cachedPhones(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(phones))
	for _, p := range phones {
		res, err := newMqlDuoPhone(r.MqlRuntime, p)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

type mqlDuoPhoneInternal struct {
	cacheUserIDs []string
}

func newMqlDuoPhone(runtime *plugin.Runtime, p apiPhone) (*mqlDuoPhone, error) {
	capabilities := p.Capabilities
	if capabilities == nil {
		capabilities = []string{}
	}
	res, err := CreateResource(runtime, "duo.phone", map[string]*llx.RawData{
		"__id":                   llx.StringData(p.PhoneID),
		"id":                     llx.StringData(p.PhoneID),
		"number":                 llx.StringData(p.Number),
		"extension":              llx.StringData(p.Extension),
		"name":                   llx.StringData(p.Name),
		"type":                   llx.StringData(p.Type),
		"platform":               llx.StringData(p.Platform),
		"model":                  llx.StringData(p.Model),
		"osVersion":              llx.StringData(p.OsVersion),
		"appVersion":             llx.StringData(p.AppVersion),
		"activated":              llx.BoolDataPtr(p.Activated.Ptr()),
		"capabilities":           strSliceData(capabilities),
		"encrypted":              llx.BoolDataPtr(triState(p.Encrypted, "Encrypted", "Unencrypted")),
		"biometricUnlockEnabled": llx.BoolDataPtr(triState(p.Fingerprint, "Configured", "Disabled")),
		"screenLockEnabled":      llx.BoolDataPtr(triState(p.Screenlock, "Locked", "Unlocked")),
		"tampered":               llx.BoolDataPtr(triState(p.Tampered, "Tampered", "Not tampered")),
		"quarantined":            llx.BoolDataPtr(p.Quarantined.Ptr()),
		"smsPasscodesSent":       llx.BoolDataPtr(p.SmsPasscodesSent.Ptr()),
		"lastSeenAt":             llx.TimeDataPtr(p.LastSeen.Ptr()),
	})
	if err != nil {
		return nil, err
	}
	mqlPhone := res.(*mqlDuoPhone)
	mqlPhone.cacheUserIDs = refIDs(p.Users, func(r apiIDRef) string { return r.UserID })
	return mqlPhone, nil
}

// triState reads one of the Duo Mobile device health values, which Duo
// writes as a word for yes, a word for no, or Unknown. Unknown, an empty
// value and any other word read as nil, so the field is null rather than
// false when Duo does not know.
func triState(v, yes, no string) *bool {
	v = strings.TrimSpace(v)
	switch {
	case strings.EqualFold(v, yes):
		t := true
		return &t
	case strings.EqualFold(v, no):
		f := false
		return &f
	}
	return nil
}

func (r *mqlDuoPhone) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlDuoPhone) users() ([]any, error) {
	return resolveUsers(r.MqlRuntime, r.cacheUserIDs)
}

func (r *mqlDuo) hardwareTokens() ([]any, error) {
	tokens, err := cachedTokens(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(tokens))
	for _, t := range tokens {
		res, err := newMqlDuoHardwareToken(r.MqlRuntime, t)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

type mqlDuoHardwareTokenInternal struct {
	cacheUserIDs  []string
	cacheAdminIDs []string
}

func newMqlDuoHardwareToken(runtime *plugin.Runtime, t apiToken) (*mqlDuoHardwareToken, error) {
	res, err := CreateResource(runtime, "duo.hardwareToken", map[string]*llx.RawData{
		"__id":     llx.StringData(t.TokenID),
		"id":       llx.StringData(t.TokenID),
		"type":     llx.StringData(t.Type),
		"serial":   llx.StringData(t.Serial),
		"totpStep": llx.IntDataPtr(t.TotpStep.Ptr()),
	})
	if err != nil {
		return nil, err
	}
	mqlToken := res.(*mqlDuoHardwareToken)
	mqlToken.cacheUserIDs = refIDs(t.Users, func(r apiIDRef) string { return r.UserID })
	mqlToken.cacheAdminIDs = refIDs(t.Admins, func(r apiIDRef) string { return r.AdminID })
	return mqlToken, nil
}

func (r *mqlDuoHardwareToken) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlDuoHardwareToken) users() ([]any, error) {
	return resolveUsers(r.MqlRuntime, r.cacheUserIDs)
}

func (r *mqlDuoHardwareToken) admins() ([]any, error) {
	return resolveAdmins(r.MqlRuntime, r.cacheAdminIDs)
}

func (r *mqlDuo) webauthnCredentials() ([]any, error) {
	creds, err := cachedWebauthn(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(creds))
	for _, c := range creds {
		res, err := newMqlDuoWebauthnCredential(r.MqlRuntime, c)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

type mqlDuoWebauthnCredentialInternal struct {
	cacheUserID  string
	cacheAdminID string
}

func newMqlDuoWebauthnCredential(runtime *plugin.Runtime, c apiWebauthn) (*mqlDuoWebauthnCredential, error) {
	transports := c.Transports
	if transports == nil {
		transports = []string{}
	}
	res, err := CreateResource(runtime, "duo.webauthnCredential", map[string]*llx.RawData{
		"__id":           llx.StringData(c.Webauthnkey),
		"key":            llx.StringData(c.Webauthnkey),
		"credentialName": llx.StringData(c.CredentialName),
		"label":          llx.StringData(c.Label),
		"aaguid":         llx.StringData(c.Aaguid),
		"registeredAs":   llx.StringData(c.RegisteredAs),
		"transports":     strSliceData(transports),
		"uvCapable":      llx.BoolDataPtr(c.UvCapable.Ptr()),
		"backupEligible": llx.BoolDataPtr(c.BackupEligible.Ptr()),
		"backupStatus":   llx.BoolDataPtr(c.BackupStatus.Ptr()),
		"createdAt":      llx.TimeDataPtr(c.DateAdded.Ptr()),
		"lastUsedAt":     llx.TimeDataPtr(c.DateLastUsed.Ptr()),
	})
	if err != nil {
		return nil, err
	}
	mqlCred := res.(*mqlDuoWebauthnCredential)
	if c.User != nil {
		mqlCred.cacheUserID = c.User.UserID
	}
	if c.Admin != nil {
		mqlCred.cacheAdminID = c.Admin.AdminID
	}
	return mqlCred, nil
}

func (r *mqlDuoWebauthnCredential) id() (string, error) {
	return r.Key.Data, nil
}

func (r *mqlDuoWebauthnCredential) user() (*mqlDuoUser, error) {
	u, err := findUser(r.MqlRuntime, r.cacheUserID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		r.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return u, nil
}

func (r *mqlDuoWebauthnCredential) admin() (*mqlDuoAdmin, error) {
	if r.cacheAdminID == "" {
		r.Admin.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	admins, err := resolveAdmins(r.MqlRuntime, []string{r.cacheAdminID})
	if err != nil {
		return nil, err
	}
	if len(admins) == 0 {
		r.Admin.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return admins[0].(*mqlDuoAdmin), nil
}
