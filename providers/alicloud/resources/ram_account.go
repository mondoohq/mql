// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"strings"
	"sync"
	"time"

	imsclient "github.com/alibabacloud-go/ims-20190815/v4/client"
	ramclient "github.com/alibabacloud-go/ram-20150501/v2/client"
	tea "github.com/alibabacloud-go/tea/tea"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
	"go.mondoo.com/mql/types"
)

// ramAccountState memoizes the account-level identity reads served by IMS, so
// the four SSO fields share one GetUserSsoSettings call. It is embedded in
// mqlAlicloudRamInternal (ram_identity.go).
type ramAccountState struct {
	ssoOnce sync.Once
	sso     *imsclient.GetUserSsoSettingsResponseBodyUserSsoSettings
	ssoErr  error

	identityPreferenceOnce sync.Once
	identityPreference     *imsclient.GetSecurityPreferenceResponseBodySecurityPreference
	identityPreferenceErr  error
}

// rootMfaEnabled reads whether the root identity has an MFA device bound.
func (r *mqlAlicloudRam) rootMfaEnabled() (bool, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.ImsClient()
	if err != nil {
		return false, err
	}
	resp, err := client.GetAccountMFAInfo()
	if err != nil {
		return false, classifyAlicloudError(err, "ram:GetAccountMFAInfo")
	}
	if resp == nil || resp.Body == nil || resp.Body.IsMFAEnable == nil {
		r.RootMfaEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *resp.Body.IsMFAEnable, nil
}

// rootAccessKeyCount reads the number of access keys the root identity holds
// from the account's security practice report.
func (r *mqlAlicloudRam) rootAccessKeyCount() (int64, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.ImsClient()
	if err != nil {
		return 0, err
	}
	resp, err := client.GetAccountSecurityPracticeReport()
	if err != nil {
		return 0, classifyAlicloudError(err, "ram:GetAccountSecurityPracticeReport")
	}
	count := rootAccessKeyCountFrom(resp)
	if count == nil {
		r.RootAccessKeyCount.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *count, nil
}

// rootAccessKeyCountFrom extracts the root access key count from a security
// practice report. A report without the value yields nil, so the field reads
// null rather than a zero that would claim the root identity holds no key.
func rootAccessKeyCountFrom(resp *imsclient.GetAccountSecurityPracticeReportResponse) *int64 {
	if resp == nil || resp.Body == nil || resp.Body.AccountSecurityPracticeInfo == nil {
		return nil
	}
	info := resp.Body.AccountSecurityPracticeInfo.AccountSecurityPracticeUserInfo
	if info == nil || info.RootWithAccessKey == nil {
		return nil
	}
	v := int64(*info.RootWithAccessKey)
	return &v
}

// ssoSettings reads the account's user-based SSO settings once. The metadata
// document is not exposed: it is the identity provider's signing certificate
// bundle and adds nothing an audit reads.
func (r *mqlAlicloudRam) ssoSettings() (*imsclient.GetUserSsoSettingsResponseBodyUserSsoSettings, error) {
	r.ssoOnce.Do(func() {
		conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
		client, err := conn.ImsClient()
		if err != nil {
			r.ssoErr = err
			return
		}
		resp, err := client.GetUserSsoSettings()
		if err != nil {
			r.ssoErr = classifyAlicloudError(err, "ram:GetUserSsoSettings")
			return
		}
		if resp != nil && resp.Body != nil {
			r.sso = resp.Body.UserSsoSettings
		}
	})
	return r.sso, r.ssoErr
}

func (r *mqlAlicloudRam) ssoEnabled() (bool, error) {
	s, err := r.ssoSettings()
	if err != nil {
		return false, err
	}
	if s == nil || s.SsoEnabled == nil {
		r.SsoEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *s.SsoEnabled, nil
}

func (r *mqlAlicloudRam) ssoLoginWithDomain() (bool, error) {
	s, err := r.ssoSettings()
	if err != nil {
		return false, err
	}
	if s == nil || s.SsoLoginWithDomain == nil {
		r.SsoLoginWithDomain.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *s.SsoLoginWithDomain, nil
}

func (r *mqlAlicloudRam) ssoAuxiliaryDomain() (string, error) {
	s, err := r.ssoSettings()
	if err != nil {
		return "", err
	}
	if s == nil || s.AuxiliaryDomain == nil {
		r.SsoAuxiliaryDomain.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *s.AuxiliaryDomain, nil
}

func (r *mqlAlicloudRam) ssoAuthnSignAlgorithm() (string, error) {
	s, err := r.ssoSettings()
	if err != nil {
		return "", err
	}
	if s == nil || s.AuthnSignAlgo == nil {
		r.SsoAuthnSignAlgorithm.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *s.AuthnSignAlgo, nil
}

// identitySecurityPreferences reads the account's security preferences from
// IMS once. IMS reports settings the RAM API of the same name does not carry:
// the MFA requirement for sign-in, the accepted MFA methods, the passkey, API
// key and DingTalk switches, and the idle limits. The fields the RAM API does
// carry keep reading it (securityPreferences in ram_identity.go).
func (r *mqlAlicloudRam) identitySecurityPreferences() (*imsclient.GetSecurityPreferenceResponseBodySecurityPreference, error) {
	r.identityPreferenceOnce.Do(func() {
		conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
		client, err := conn.ImsClient()
		if err != nil {
			r.identityPreferenceErr = err
			return
		}
		resp, err := client.GetSecurityPreference()
		if err != nil {
			r.identityPreferenceErr = classifyAlicloudError(err, "ram:GetSecurityPreference")
			return
		}
		if resp != nil && resp.Body != nil {
			r.identityPreference = resp.Body.SecurityPreference
		}
	})
	return r.identityPreference, r.identityPreferenceErr
}

// ramIdentityPreferences is the part of the IMS security preferences the RAM
// API does not report. Every value is a pointer, and the list is nil when
// absent, so a setting the account did not report stays distinguishable from
// one that is off.
type ramIdentityPreferences struct {
	mfaOperationForLogin                *string
	verificationTypes                   []any
	allowUserToLoginWithPasskey         *bool
	allowUserToManageServiceCredentials *bool
	allowUserToManagePersonalDingTalk   *bool
	maxIdleDaysForAccessKeys            *int64
	maxIdleDaysForUsers                 *int64
}

// ramIdentityPreferencesFrom picks the values out of the IMS response. A nil
// response or a missing preference group leaves its values nil.
func ramIdentityPreferencesFrom(sp *imsclient.GetSecurityPreferenceResponseBodySecurityPreference) ramIdentityPreferences {
	var out ramIdentityPreferences
	if sp == nil {
		return out
	}
	if lp := sp.LoginProfilePreference; lp != nil {
		if op := strings.TrimSpace(tea.StringValue(lp.MFAOperationForLogin)); op != "" {
			out.mfaOperationForLogin = &op
		}
		out.allowUserToLoginWithPasskey = lp.AllowUserToLoginWithPasskey
	}
	if ak := sp.AccessKeyPreference; ak != nil {
		out.allowUserToManageServiceCredentials = ak.AllowUserToManageServiceCredentials
	}
	if pi := sp.PersonalInfoPreference; pi != nil {
		out.allowUserToManagePersonalDingTalk = pi.AllowUserToManagePersonalDingTalk
	}
	if vp := sp.VerificationPreference; vp != nil {
		// the list can hold nil entries, which name no method
		types := []any{}
		for _, t := range vp.VerificationTypes {
			if v := strings.TrimSpace(tea.StringValue(t)); v != "" {
				types = append(types, v)
			}
		}
		out.verificationTypes = types
	}
	if idle := sp.MaxIdleDays; idle != nil {
		out.maxIdleDaysForAccessKeys = ramInt32ToInt64(idle.MaxIdleDaysForAccessKeys)
		out.maxIdleDaysForUsers = ramInt32ToInt64(idle.MaxIdleDaysForUsers)
	}
	return out
}

// ramInt32ToInt64 widens an optional int32, keeping an absent value absent.
func ramInt32ToInt64(i *int32) *int64 {
	if i == nil {
		return nil
	}
	v := int64(*i)
	return &v
}

// ramOptionalValue is the return path of a preference field: the value when
// the account reported one, and otherwise a null rather than a zero that would
// read as a setting that is off.
func ramOptionalValue[T any](field *plugin.TValue[T], value *T) (T, error) {
	if value == nil {
		var zero T
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return zero, nil
	}
	return *value, nil
}

func (r *mqlAlicloudRam) mfaOperationForLogin() (string, error) {
	sp, err := r.identitySecurityPreferences()
	if err != nil {
		return "", err
	}
	return ramOptionalValue(&r.MfaOperationForLogin, ramIdentityPreferencesFrom(sp).mfaOperationForLogin)
}

func (r *mqlAlicloudRam) verificationTypes() ([]any, error) {
	sp, err := r.identitySecurityPreferences()
	if err != nil {
		return nil, err
	}
	types := ramIdentityPreferencesFrom(sp).verificationTypes
	if types == nil {
		r.VerificationTypes.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return types, nil
}

func (r *mqlAlicloudRam) allowUserToLoginWithPasskey() (bool, error) {
	sp, err := r.identitySecurityPreferences()
	if err != nil {
		return false, err
	}
	return ramOptionalValue(&r.AllowUserToLoginWithPasskey, ramIdentityPreferencesFrom(sp).allowUserToLoginWithPasskey)
}

func (r *mqlAlicloudRam) allowUserToManageServiceCredentials() (bool, error) {
	sp, err := r.identitySecurityPreferences()
	if err != nil {
		return false, err
	}
	return ramOptionalValue(&r.AllowUserToManageServiceCredentials, ramIdentityPreferencesFrom(sp).allowUserToManageServiceCredentials)
}

func (r *mqlAlicloudRam) allowUserToManagePersonalDingTalk() (bool, error) {
	sp, err := r.identitySecurityPreferences()
	if err != nil {
		return false, err
	}
	return ramOptionalValue(&r.AllowUserToManagePersonalDingTalk, ramIdentityPreferencesFrom(sp).allowUserToManagePersonalDingTalk)
}

func (r *mqlAlicloudRam) maxIdleDaysForAccessKeys() (int64, error) {
	sp, err := r.identitySecurityPreferences()
	if err != nil {
		return 0, err
	}
	return ramOptionalValue(&r.MaxIdleDaysForAccessKeys, ramIdentityPreferencesFrom(sp).maxIdleDaysForAccessKeys)
}

func (r *mqlAlicloudRam) maxIdleDaysForUsers() (int64, error) {
	sp, err := r.identitySecurityPreferences()
	if err != nil {
		return 0, err
	}
	return ramOptionalValue(&r.MaxIdleDaysForUsers, ramIdentityPreferencesFrom(sp).maxIdleDaysForUsers)
}

// ramMarkerDone reports whether a marker-paged IMS listing is complete. A
// truncated page with no marker would repeat the same request forever, so it
// ends the walk too.
func ramMarkerDone(truncated *bool, marker *string) bool {
	return !tea.BoolValue(truncated) || tea.StringValue(marker) == ""
}

func (r *mqlAlicloudRam) samlProviders() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.ImsClient()
	if err != nil {
		return nil, err
	}

	res := []any{}
	req := &imsclient.ListSAMLProvidersRequest{MaxItems: tea.Int32(100)}
	for {
		resp, err := client.ListSAMLProviders(req)
		if err != nil {
			return nil, classifyAlicloudError(err, "ram:ListSAMLProviders")
		}
		if resp == nil || resp.Body == nil {
			break
		}
		if resp.Body.SAMLProviders != nil {
			for _, p := range resp.Body.SAMLProviders.SAMLProvider {
				if p == nil || tea.StringValue(p.SAMLProviderName) == "" {
					continue
				}
				mqlProvider, err := CreateResource(r.MqlRuntime, "alicloud.ram.samlProvider", map[string]*llx.RawData{
					"__id":             llx.StringData("alicloud.ram.samlProvider/" + tea.StringValue(p.SAMLProviderName)),
					"samlProviderName": llx.StringDataPtr(p.SAMLProviderName),
					"arn":              llx.StringDataPtr(p.Arn),
					"description":      llx.StringDataPtr(p.Description),
					"createDate":       llx.TimeDataPtr(parseAlicloudTime(p.CreateDate)),
					"updateDate":       llx.TimeDataPtr(parseAlicloudTime(p.UpdateDate)),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, mqlProvider)
			}
		}
		if ramMarkerDone(resp.Body.IsTruncated, resp.Body.Marker) {
			break
		}
		req.Marker = resp.Body.Marker
	}
	return res, nil
}

func (r *mqlAlicloudRam) oidcProviders() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.ImsClient()
	if err != nil {
		return nil, err
	}

	res := []any{}
	req := &imsclient.ListOIDCProvidersRequest{MaxItems: tea.Int32(100)}
	for {
		resp, err := client.ListOIDCProviders(req)
		if err != nil {
			return nil, classifyAlicloudError(err, "ram:ListOIDCProviders")
		}
		if resp == nil || resp.Body == nil {
			break
		}
		if resp.Body.OIDCProviders != nil {
			for _, p := range resp.Body.OIDCProviders.OIDCProvider {
				if p == nil || tea.StringValue(p.OIDCProviderName) == "" {
					continue
				}
				mqlProvider, err := newRamOidcProvider(r.MqlRuntime, p)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlProvider)
			}
		}
		if ramMarkerDone(resp.Body.IsTruncated, resp.Body.Marker) {
			break
		}
		req.Marker = resp.Body.Marker
	}
	return res, nil
}

func newRamOidcProvider(runtime *plugin.Runtime, p *imsclient.ListOIDCProvidersResponseBodyOIDCProvidersOIDCProvider) (plugin.Resource, error) {
	// IMS reports both CreateDate and GmtCreate; the Gmt* pair is the newer
	// spelling and is read when the older one is absent
	created := parseAlicloudTime(p.CreateDate)
	if created == nil {
		created = parseAlicloudTime(p.GmtCreate)
	}
	updated := parseAlicloudTime(p.UpdateDate)
	if updated == nil {
		updated = parseAlicloudTime(p.GmtModified)
	}
	return CreateResource(runtime, "alicloud.ram.oidcProvider", map[string]*llx.RawData{
		"__id":                  llx.StringData("alicloud.ram.oidcProvider/" + tea.StringValue(p.OIDCProviderName)),
		"oidcProviderName":      llx.StringDataPtr(p.OIDCProviderName),
		"arn":                   llx.StringDataPtr(p.Arn),
		"description":           llx.StringDataPtr(p.Description),
		"issuerUrl":             llx.StringDataPtr(p.IssuerUrl),
		"clientIds":             llx.ArrayData(stringsToAny(splitCommaList(p.ClientIds)), types.String),
		"fingerprints":          llx.ArrayData(stringsToAny(splitCommaList(p.Fingerprints)), types.String),
		"issuanceLimitTime":     llx.IntDataPtr(p.IssuanceLimitTime),
		"createDate":            llx.TimeDataPtr(created),
		"updateDate":            llx.TimeDataPtr(updated),
		"customConditionClaims": llx.MapData(ramConditionClaims(p.CustomConditionClaims), types.String),
	})
}

// ramConditionClaims decodes an OIDC provider's CustomConditionClaims, a JSON
// array of {"Name": ..., "Format": ...} objects, into a claim name to format
// map. Claim names are unique per provider. An absent, empty, or undecodable
// value yields an empty map, and entries without a name are skipped.
func ramConditionClaims(v *string) map[string]any {
	res := map[string]any{}
	raw := strings.TrimSpace(tea.StringValue(v))
	if raw == "" {
		return res
	}
	var claims []struct {
		Name   string `json:"Name"`
		Format string `json:"Format"`
	}
	if err := json.Unmarshal([]byte(raw), &claims); err != nil {
		return res
	}
	for _, c := range claims {
		if name := strings.TrimSpace(c.Name); name != "" {
			res[name] = c.Format
		}
	}
	return res
}

// lastUsedDate reads when the access key last called an API. A key that has
// never been used reads null.
func (r *mqlAlicloudRamAccessKey) lastUsedDate() (*time.Time, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.RamClient()
	if err != nil {
		return nil, err
	}
	resp, err := client.GetAccessKeyLastUsed(&ramclient.GetAccessKeyLastUsedRequest{
		UserName:        new(r.UserName.Data),
		UserAccessKeyId: new(r.AccessKeyId.Data),
	})
	if err != nil {
		return nil, classifyAlicloudError(err, "ram:GetAccessKeyLastUsed")
	}
	var last *time.Time
	if resp != nil && resp.Body != nil && resp.Body.AccessKeyLastUsed != nil {
		last = parseAlicloudTime(resp.Body.AccessKeyLastUsed.LastUsedDate)
	}
	if last == nil {
		r.LastUsedDate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return last, nil
}

// mqlAlicloudRamSamlProviderInternal memoizes the GetSAMLProvider detail,
// which carries the signing algorithm and the metadata document.
type mqlAlicloudRamSamlProviderInternal struct {
	detailLock    sync.Mutex
	detailFetched bool
	detail        *imsclient.GetSAMLProviderResponseBodySAMLProvider
	detailErr     error
}

func (r *mqlAlicloudRamSamlProvider) fetchDetail() (*imsclient.GetSAMLProviderResponseBodySAMLProvider, error) {
	r.detailLock.Lock()
	defer r.detailLock.Unlock()
	if r.detailFetched {
		return r.detail, r.detailErr
	}
	r.detailFetched = true

	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.ImsClient()
	if err != nil {
		r.detailErr = err
		return nil, err
	}
	resp, err := client.GetSAMLProvider(&imsclient.GetSAMLProviderRequest{
		SAMLProviderName: new(r.SamlProviderName.Data),
	})
	if err != nil {
		r.detailErr = classifyAlicloudError(err, "ram:GetSAMLProvider")
		return nil, r.detailErr
	}
	if resp != nil && resp.Body != nil {
		r.detail = resp.Body.SAMLProvider
	}
	return r.detail, nil
}

func (r *mqlAlicloudRamSamlProvider) authnSignAlgorithm() (string, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	if d == nil || tea.StringValue(d.AuthnSignAlgo) == "" {
		r.AuthnSignAlgorithm.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *d.AuthnSignAlgo, nil
}

func (r *mqlAlicloudRamSamlProvider) signingCertificates() ([]any, error) {
	d, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	if d == nil {
		return []any{}, nil
	}
	certs, err := samlMetadataCertificates(tea.StringValue(d.EncodedSAMLMetadataDocument))
	if err != nil {
		return nil, err
	}
	bundle := certificateBundles(certs)
	if bundle == "" {
		return []any{}, nil
	}
	return pemCertificates(r.MqlRuntime, bundle)
}
