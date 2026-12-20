// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/duo/connection"
)

func (r *mqlDuo) settings() (*mqlDuoAccountSettings, error) {
	conn := duoConn(r.MqlRuntime)
	var s apiSettings
	if err := getObject(conn, endpointSettings, connection.PermSettings, &s); err != nil {
		return nil, err
	}
	res, err := CreateResource(r.MqlRuntime, "duo.accountSettings", settingsArgs(conn.ApiHostname(), s))
	if err != nil {
		return nil, err
	}
	return res.(*mqlDuoAccountSettings), nil
}

func settingsArgs(host string, s apiSettings) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                             llx.StringData(host + "/settings"),
		"lockoutThreshold":                 llx.IntDataPtr(s.LockoutThreshold.Ptr()),
		"lockoutExpireMinutes":             llx.IntDataPtr(s.LockoutExpireDuration.Ptr()),
		"unenrolledUserLockoutThreshold":   llx.IntDataPtr(s.UnenrolledUserLockoutThreshold.Ptr()),
		"inactiveUserExpirationDays":       llx.IntDataPtr(s.InactiveUserExpiration.Ptr()),
		"pendingDeletionDays":              llx.IntDataPtr(s.PendingDeletionDays.Ptr()),
		"logRetentionDays":                 llx.IntDataPtr(s.LogRetentionDays.Ptr()),
		"smsBatch":                         llx.IntDataPtr(s.SmsBatch.Ptr()),
		"smsExpirationMinutes":             llx.IntDataPtr(s.SmsExpiration.Ptr()),
		"smsRefresh":                       llx.BoolDataPtr(s.SmsRefresh.Ptr()),
		"smsMessage":                       llx.StringDataPtr(s.SmsMessage),
		"telephonyWarningMinimum":          llx.IntDataPtr(s.TelephonyWarningMin.Ptr()),
		"userTelephonyCostMax":             llx.FloatDataPtr(s.UserTelephonyCostMax.Ptr()),
		"callerId":                         llx.StringDataPtr(s.CallerID),
		"keypressConfirm":                  llx.StringDataPtr(s.KeypressConfirm),
		"keypressFraud":                    llx.StringDataPtr(s.KeypressFraud),
		"fraudEmailEnabled":                llx.BoolDataPtr(s.FraudEmailEnabled.Ptr()),
		"fraudEmail":                       llx.StringDataPtr(s.FraudEmail),
		"timezone":                         llx.StringDataPtr(s.Timezone),
		"minimumPasswordLength":            llx.IntDataPtr(s.MinimumPasswordLength.Ptr()),
		"passwordRequiresUpperAlpha":       llx.BoolDataPtr(s.PasswordRequiresUpperAlpha.Ptr()),
		"passwordRequiresLowerAlpha":       llx.BoolDataPtr(s.PasswordRequiresLowerAlpha.Ptr()),
		"passwordRequiresNumeric":          llx.BoolDataPtr(s.PasswordRequiresNumeric.Ptr()),
		"passwordRequiresSpecial":          llx.BoolDataPtr(s.PasswordRequiresSpecial.Ptr()),
		"helpdeskBypass":                   llx.StringDataPtr(s.HelpdeskBypass),
		"helpdeskBypassExpirationMinutes":  llx.IntDataPtr(s.HelpdeskBypassExpiration.Ptr()),
		"helpdeskMessage":                  llx.StringDataPtr(s.HelpdeskMessage),
		"helpdeskCanSendEnrollEmail":       llx.BoolDataPtr(s.HelpdeskCanSendEnrollEmail.Ptr()),
		"userManagersCanPutUsersInBypass":  llx.BoolDataPtr(s.UserManagersCanPutUsersInBypass.Ptr()),
		"securityCheckupEnabled":           llx.BoolDataPtr(s.SecurityCheckupEnabled.Ptr()),
		"emailActivityNotificationEnabled": llx.BoolDataPtr(s.EmailActivityNotificationEnabled.Ptr()),
		"pushActivityNotificationEnabled":  llx.BoolDataPtr(s.PushActivityNotificationEnabled.Ptr()),
		"enrollmentUniversalPromptEnabled": llx.BoolDataPtr(s.EnrollmentUniversalPromptEnabled.Ptr()),
	}
}

func (r *mqlDuoAccountSettings) id() (string, error) {
	return r.__id, nil
}

func (r *mqlDuo) adminAllowedAuthMethods() (*mqlDuoAdminAuthMethods, error) {
	conn := duoConn(r.MqlRuntime)
	var m apiAdminAuthMethods
	if err := getObject(conn, endpointAdminAuthMethods, connection.PermAdministrators, &m); err != nil {
		return nil, err
	}
	res, err := CreateResource(r.MqlRuntime, "duo.adminAuthMethods", adminAuthMethodsArgs(conn.ApiHostname(), m))
	if err != nil {
		return nil, err
	}
	return res.(*mqlDuoAdminAuthMethods), nil
}

func adminAuthMethodsArgs(host string, m apiAdminAuthMethods) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                 llx.StringData(host + "/adminAllowedAuthMethods"),
		"pushEnabled":          llx.BoolDataPtr(m.PushEnabled.Ptr()),
		"verifiedPushEnabled":  llx.BoolDataPtr(m.VerifiedPushEnabled.Ptr()),
		"verifiedPushLength":   llx.IntDataPtr(m.VerifiedPushLength.Ptr()),
		"smsEnabled":           llx.BoolDataPtr(m.SmsEnabled.Ptr()),
		"voiceEnabled":         llx.BoolDataPtr(m.VoiceEnabled.Ptr()),
		"mobileOtpEnabled":     llx.BoolDataPtr(m.MobileOtpEnabled.Ptr()),
		"hardwareTokenEnabled": llx.BoolDataPtr(m.HardwareTokenEnabled.Ptr()),
		"yubikeyEnabled":       llx.BoolDataPtr(m.YubikeyEnabled.Ptr()),
		"webauthnEnabled":      llx.BoolDataPtr(m.WebauthnEnabled.Ptr()),
	}
}

func (r *mqlDuoAdminAuthMethods) id() (string, error) {
	return r.__id, nil
}
