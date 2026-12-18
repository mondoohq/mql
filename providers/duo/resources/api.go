// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// The Admin API documents most values as strings "unless otherwise
// documented", and its examples show numbers, booleans and 1/0 integers for
// the same kinds of setting. The flex types below accept each of those
// spellings and keep an absent or null value as nil, so a setting the
// account does not report reads as null rather than as zero or false.

// flexInt decodes a JSON number or a numeric string. null, an empty string
// and an absent member stay nil.
type flexInt struct{ v *int64 }

func (f *flexInt) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if string(b) == "null" {
		f.v = nil
		return nil
	}
	s := string(b)
	if len(b) > 0 && b[0] == '"' {
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			f.v = nil
			return nil
		}
	}
	switch s {
	case "true":
		one := int64(1)
		f.v = &one
		return nil
	case "false":
		zero := int64(0)
		f.v = &zero
		return nil
	}
	n, err := parseWholeNumber(s)
	if err != nil {
		return err
	}
	f.v = &n
	return nil
}

// parseWholeNumber parses an integer, also when it is written with a zero
// fraction or an exponent ("12.0", "1e3"). A value with a fraction is an
// error, not a rounded number: the decode fails as malformed data instead of
// reporting a setting the account does not have.
func parseWholeNumber(s string) (int64, error) {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, nil
	}
	fl, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsInf(fl, 0) || math.IsNaN(fl) {
		return 0, fmt.Errorf("%q is not an integer", s)
	}
	if fl != math.Trunc(fl) || fl < math.MinInt64 || fl >= math.MaxInt64 {
		return 0, fmt.Errorf("%q is not a whole number", s)
	}
	return int64(fl), nil
}

// Ptr returns the value, nil when it was absent or null.
func (f flexInt) Ptr() *int64 { return f.v }

// flexFloat decodes a JSON number or a numeric string.
type flexFloat struct{ v *float64 }

func (f *flexFloat) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if string(b) == "null" {
		f.v = nil
		return nil
	}
	s := string(b)
	if len(b) > 0 && b[0] == '"' {
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			f.v = nil
			return nil
		}
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fmt.Errorf("%q is not a number", s)
	}
	f.v = &n
	return nil
}

func (f flexFloat) Ptr() *float64 { return f.v }

// flexBool decodes true/false, 1/0 and their string spellings.
type flexBool struct{ v *bool }

func (f *flexBool) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if string(b) == "null" {
		f.v = nil
		return nil
	}
	s := string(b)
	if len(b) > 0 && b[0] == '"' {
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
	}
	var v bool
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "1":
		v = true
	case "false", "0":
		v = false
	case "":
		f.v = nil
		return nil
	default:
		return fmt.Errorf("%q is not a boolean", s)
	}
	f.v = &v
	return nil
}

func (f flexBool) Ptr() *bool { return f.v }

// unixTime decodes a Unix time in seconds, as a number or a numeric string.
// null, an empty string and 0 stay nil.
type unixTime struct{ v *time.Time }

func (u *unixTime) UnmarshalJSON(b []byte) error {
	// A fraction is a sub-second part, which a time keeps, so the value is
	// read as a float rather than as a whole number.
	var n flexFloat
	if err := n.UnmarshalJSON(b); err != nil {
		return err
	}
	if n.v == nil || *n.v == 0 {
		u.v = nil
		return nil
	}
	sec, frac := math.Modf(*n.v)
	t := time.Unix(int64(sec), int64(frac*1e9)).UTC()
	u.v = &t
	return nil
}

func (u unixTime) Ptr() *time.Time { return u.v }

// isoTime decodes the phone timestamps, which the Admin API writes as an
// ISO 8601 string, with or without a UTC offset ("2025-03-04T15:04:04"). A
// value without an offset is UTC.
type isoTime struct{ v *time.Time }

var isoLayouts = []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05"}

func (t *isoTime) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if string(b) == "null" {
		t.v = nil
		return nil
	}
	if len(b) > 0 && b[0] != '"' {
		// A number: Unix seconds.
		var u unixTime
		if err := u.UnmarshalJSON(b); err != nil {
			return err
		}
		t.v = u.v
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	s = strings.TrimSpace(s)
	if s == "" {
		t.v = nil
		return nil
	}
	for _, layout := range isoLayouts {
		if parsed, err := time.Parse(layout, s); err == nil {
			parsed = parsed.UTC()
			t.v = &parsed
			return nil
		}
	}
	return fmt.Errorf("%q is not an ISO 8601 time", s)
}

func (t isoTime) Ptr() *time.Time { return t.v }

// commaList decodes a list that the Admin API writes either as a
// comma-separated string or as a JSON array of strings.
type commaList []string

func (c *commaList) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if string(b) == "null" {
		*c = nil
		return nil
	}
	if len(b) > 0 && b[0] == '[' {
		var list []string
		if err := json.Unmarshal(b, &list); err != nil {
			return err
		}
		*c = trimAll(list)
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*c = splitComma(s)
	return nil
}

func splitComma(s string) []string {
	return trimAll(strings.Split(s, ","))
}

func trimAll(in []string) []string {
	out := []string{}
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// decodeIDList decodes a list of IDs that is written either as strings or
// as objects carrying the ID under key.
func decodeIDList(raw json.RawMessage, key string) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(items))
	for _, item := range items {
		item = bytes.TrimSpace(item)
		if len(item) > 0 && item[0] == '"' {
			var s string
			if err := json.Unmarshal(item, &s); err != nil {
				return nil, err
			}
			if s != "" {
				ids = append(ids, s)
			}
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(item, &obj); err != nil {
			return nil, err
		}
		if s, ok := obj[key].(string); ok && s != "" {
			ids = append(ids, s)
		}
	}
	return ids, nil
}

// The records below carry only what the provider reports. Members that are
// not listed, among them an integration's secret_key, are never decoded.

type apiSettings struct {
	LockoutThreshold                 flexInt   `json:"lockout_threshold"`
	LockoutExpireDuration            flexInt   `json:"lockout_expire_duration"`
	UnenrolledUserLockoutThreshold   flexInt   `json:"unenrolled_user_lockout_threshold"`
	InactiveUserExpiration           flexInt   `json:"inactive_user_expiration"`
	PendingDeletionDays              flexInt   `json:"pending_deletion_days"`
	LogRetentionDays                 flexInt   `json:"log_retention_days"`
	SmsBatch                         flexInt   `json:"sms_batch"`
	SmsExpiration                    flexInt   `json:"sms_expiration"`
	SmsRefresh                       flexBool  `json:"sms_refresh"`
	SmsMessage                       *string   `json:"sms_message"`
	TelephonyWarningMin              flexInt   `json:"telephony_warning_min"`
	UserTelephonyCostMax             flexFloat `json:"user_telephony_cost_max"`
	CallerID                         *string   `json:"caller_id"`
	KeypressConfirm                  *string   `json:"keypress_confirm"`
	KeypressFraud                    *string   `json:"keypress_fraud"`
	FraudEmailEnabled                flexBool  `json:"fraud_email_enabled"`
	FraudEmail                       *string   `json:"fraud_email"`
	Timezone                         *string   `json:"timezone"`
	MinimumPasswordLength            flexInt   `json:"minimum_password_length"`
	PasswordRequiresUpperAlpha       flexBool  `json:"password_requires_upper_alpha"`
	PasswordRequiresLowerAlpha       flexBool  `json:"password_requires_lower_alpha"`
	PasswordRequiresNumeric          flexBool  `json:"password_requires_numeric"`
	PasswordRequiresSpecial          flexBool  `json:"password_requires_special"`
	HelpdeskBypass                   *string   `json:"helpdesk_bypass"`
	HelpdeskBypassExpiration         flexInt   `json:"helpdesk_bypass_expiration"`
	HelpdeskMessage                  *string   `json:"helpdesk_message"`
	HelpdeskCanSendEnrollEmail       flexBool  `json:"helpdesk_can_send_enroll_email"`
	UserManagersCanPutUsersInBypass  flexBool  `json:"user_managers_can_put_users_in_bypass"`
	SecurityCheckupEnabled           flexBool  `json:"security_checkup_enabled"`
	EmailActivityNotificationEnabled flexBool  `json:"email_activity_notification_enabled"`
	PushActivityNotificationEnabled  flexBool  `json:"push_activity_notification_enabled"`
	EnrollmentUniversalPromptEnabled flexBool  `json:"enrollment_universal_prompt_enabled"`
}

type apiAdminAuthMethods struct {
	PushEnabled          flexBool `json:"push_enabled"`
	VerifiedPushEnabled  flexBool `json:"verified_push_enabled"`
	VerifiedPushLength   flexInt  `json:"verified_push_length"`
	SmsEnabled           flexBool `json:"sms_enabled"`
	VoiceEnabled         flexBool `json:"voice_enabled"`
	MobileOtpEnabled     flexBool `json:"mobile_otp_enabled"`
	HardwareTokenEnabled flexBool `json:"hardware_token_enabled"`
	YubikeyEnabled       flexBool `json:"yubikey_enabled"`
	WebauthnEnabled      flexBool `json:"webauthn_enabled"`
}

type apiPolicy struct {
	PolicyKey      string         `json:"policy_key"`
	PolicyName     string         `json:"policy_name"`
	IsGlobalPolicy flexBool       `json:"is_global_policy"`
	CreatedAt      unixTime       `json:"created_at"`
	UpdatedAt      unixTime       `json:"updated_at"`
	Sections       map[string]any `json:"sections"`
}

type apiHardTokenRef struct {
	TokenID string `json:"token_id"`
	Serial  string `json:"serial"`
	Type    string `json:"type"`
}

type apiWebauthnRef struct {
	Webauthnkey string `json:"webauthnkey"`
}

type apiAdmin struct {
	AdminID                string           `json:"admin_id"`
	Name                   string           `json:"name"`
	Email                  string           `json:"email"`
	Phone                  *string          `json:"phone"`
	Role                   *string          `json:"role"`
	RoleID                 *string          `json:"role_id"`
	Status                 string           `json:"status"`
	Created                unixTime         `json:"created"`
	LastLogin              unixTime         `json:"last_login"`
	LastDirectorySync      unixTime         `json:"last_directory_sync"`
	PasswordChangeRequired flexBool         `json:"password_change_required"`
	RestrictedByAdminUnits flexBool         `json:"restricted_by_admin_units"`
	AdminUnits             json.RawMessage  `json:"admin_units"`
	Hardtoken              *apiHardTokenRef `json:"hardtoken"`
	WebauthnCredentials    []apiWebauthnRef `json:"webauthncredentials"`
}

// AdminUnitIDs returns the IDs of the administrator's administrative units,
// which the Admin API writes as a list of IDs.
func (a apiAdmin) AdminUnitIDs() ([]string, error) {
	return decodeIDList(a.AdminUnits, "admin_unit_id")
}

type apiAdminUnit struct {
	AdminUnitID            string          `json:"admin_unit_id"`
	Name                   string          `json:"name"`
	Description            string          `json:"description"`
	RestrictByGroups       flexBool        `json:"restrict_by_groups"`
	RestrictByIntegrations flexBool        `json:"restrict_by_integrations"`
	Admins                 json.RawMessage `json:"admins"`
	Groups                 json.RawMessage `json:"groups"`
	Integrations           json.RawMessage `json:"integrations"`
}

type apiIDRef struct {
	UserID  string `json:"user_id"`
	GroupID string `json:"group_id"`
	PhoneID string `json:"phone_id"`
	TokenID string `json:"token_id"`
	AdminID string `json:"admin_id"`
}

type apiUser struct {
	UserID              string            `json:"user_id"`
	Username            string            `json:"username"`
	Alias1              *string           `json:"alias1"`
	Alias2              *string           `json:"alias2"`
	Alias3              *string           `json:"alias3"`
	Alias4              *string           `json:"alias4"`
	Aliases             map[string]string `json:"aliases"`
	Realname            *string           `json:"realname"`
	Firstname           *string           `json:"firstname"`
	Lastname            *string           `json:"lastname"`
	Email               *string           `json:"email"`
	Status              string            `json:"status"`
	IsEnrolled          flexBool          `json:"is_enrolled"`
	LockoutReason       *string           `json:"lockout_reason"`
	Created             unixTime          `json:"created"`
	LastLogin           unixTime          `json:"last_login"`
	LastDirectorySync   unixTime          `json:"last_directory_sync"`
	DirectoryKey        string            `json:"directory_key"`
	Notes               string            `json:"notes"`
	Groups              []apiIDRef        `json:"groups"`
	Phones              []apiIDRef        `json:"phones"`
	Tokens              []apiIDRef        `json:"tokens"`
	WebauthnCredentials []apiWebauthnRef  `json:"webauthncredentials"`
}

// AliasList returns the user's aliases: those in the aliases object, in the
// order of its keys (alias1 to alias8), and the legacy alias1 to alias4
// members that the object does not already carry.
func (u apiUser) AliasList() []string {
	out := []string{}
	seen := map[string]bool{}
	add := func(v string) {
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for i := 1; i <= 8; i++ {
		add(u.Aliases["alias"+strconv.Itoa(i)])
	}
	for _, p := range []*string{u.Alias1, u.Alias2, u.Alias3, u.Alias4} {
		if p != nil {
			add(*p)
		}
	}
	return out
}

type apiGroup struct {
	GroupID string `json:"group_id"`
	Name    string `json:"name"`
	Desc    string `json:"desc"`
	Status  string `json:"status"`
}

type apiPhone struct {
	PhoneID          string     `json:"phone_id"`
	Number           string     `json:"number"`
	Extension        string     `json:"extension"`
	Name             string     `json:"name"`
	Type             string     `json:"type"`
	Platform         string     `json:"platform"`
	Model            string     `json:"model"`
	OsVersion        string     `json:"os_version"`
	AppVersion       string     `json:"app_version"`
	Activated        flexBool   `json:"activated"`
	Capabilities     []string   `json:"capabilities"`
	Encrypted        string     `json:"encrypted"`
	Fingerprint      string     `json:"fingerprint"`
	Screenlock       string     `json:"screenlock"`
	Tampered         string     `json:"tampered"`
	Quarantined      flexBool   `json:"quarantined"`
	SmsPasscodesSent flexBool   `json:"sms_passcodes_sent"`
	LastSeen         isoTime    `json:"last_seen"`
	Users            []apiIDRef `json:"users"`
}

type apiToken struct {
	TokenID  string     `json:"token_id"`
	Type     string     `json:"type"`
	Serial   string     `json:"serial"`
	TotpStep flexInt    `json:"totp_step"`
	Users    []apiIDRef `json:"users"`
	Admins   []apiIDRef `json:"admins"`
}

type apiWebauthn struct {
	Webauthnkey    string    `json:"webauthnkey"`
	CredentialName string    `json:"credential_name"`
	Label          string    `json:"label"`
	Aaguid         string    `json:"aaguid"`
	RegisteredAs   string    `json:"registered_as"`
	Transports     []string  `json:"transports"`
	UvCapable      flexBool  `json:"uv_capable"`
	BackupEligible flexBool  `json:"backup_eligible"`
	BackupStatus   flexBool  `json:"backup_status"`
	DateAdded      unixTime  `json:"date_added"`
	DateLastUsed   unixTime  `json:"date_last_used"`
	User           *apiIDRef `json:"user"`
	Admin          *apiIDRef `json:"admin"`
}

type apiOwner struct {
	Ukey  string `json:"ukey"`
	Uname string `json:"uname"`
}

type apiIntegration struct {
	IntegrationKey              string     `json:"integration_key"`
	Name                        string     `json:"name"`
	Type                        string     `json:"type"`
	Notes                       string     `json:"notes"`
	Greeting                    string     `json:"greeting"`
	EnrollPolicy                string     `json:"enroll_policy"`
	UserAccess                  *string    `json:"user_access"`
	GroupsAllowed               []string   `json:"groups_allowed"`
	PolicyKey                   string     `json:"policy_key"`
	SelfServiceAllowed          flexBool   `json:"self_service_allowed"`
	UsernameNormalizationPolicy *string    `json:"username_normalization_policy"`
	NetworksForAPIAccess        commaList  `json:"networks_for_api_access"`
	FramelessAuthPromptEnabled  flexBool   `json:"frameless_auth_prompt_enabled"`
	PromptV4Enabled             flexBool   `json:"prompt_v4_enabled"`
	WebReferersEnabled          flexBool   `json:"web_referers_enabled"`
	SensitivityLevel            *string    `json:"sensitivity_level"`
	ComplianceRequirements      []string   `json:"compliance_requirements"`
	BusinessOwners              []apiOwner `json:"business_owners"`
	TechnicalOwners             []apiOwner `json:"technical_owners"`

	AdminapiAdmins                flexBool `json:"adminapi_admins"`
	AdminapiAdminsRead            flexBool `json:"adminapi_admins_read"`
	AdminapiAllowToSetPermissions flexBool `json:"adminapi_allow_to_set_permissions"`
	AdminapiInfo                  flexBool `json:"adminapi_info"`
	AdminapiIntegrations          flexBool `json:"adminapi_integrations"`
	AdminapiReadLog               flexBool `json:"adminapi_read_log"`
	AdminapiReadResource          flexBool `json:"adminapi_read_resource"`
	AdminapiSettings              flexBool `json:"adminapi_settings"`
	AdminapiWriteResource         flexBool `json:"adminapi_write_resource"`
}

type apiKeyName struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

type apiAuthLog struct {
	Txid                  string         `json:"txid"`
	Timestamp             unixTime       `json:"timestamp"`
	EventType             string         `json:"event_type"`
	Result                string         `json:"result"`
	Reason                *string        `json:"reason"`
	Factor                string         `json:"factor"`
	Alias                 string         `json:"alias"`
	Email                 string         `json:"email"`
	TrustedEndpointStatus *string        `json:"trusted_endpoint_status"`
	User                  *apiKeyName    `json:"user"`
	Application           *apiKeyName    `json:"application"`
	AccessDevice          map[string]any `json:"access_device"`
	AuthDevice            map[string]any `json:"auth_device"`
}

type apiAuthLogPage struct {
	Authlogs []apiAuthLog     `json:"authlogs"`
	Metadata apiAuthLogPaging `json:"metadata"`
}

// apiAuthLogPaging is the paging metadata of the authentication log.
// next_offset is set (a timestamp and txid pair) when more events match the
// query than the page holds. total_objects is a number, or an object with a
// value and a relation, depending on the account.
type apiAuthLogPaging struct {
	NextOffset   json.RawMessage `json:"next_offset"`
	TotalObjects json.RawMessage `json:"total_objects"`
}

// Truncated reports that the page of n events does not hold every event of
// the window. Duo sets next_offset on a page even when nothing follows, so
// total_objects decides when it carries a count; without one, a full page
// with a next_offset counts as truncated.
func (m apiAuthLogPaging) Truncated(n, pageSize int) bool {
	if total, ok := m.total(); ok {
		return total > int64(n)
	}
	v := bytes.TrimSpace(m.NextOffset)
	switch string(v) {
	case "", "null", "[]", `""`:
		return false
	}
	return n >= pageSize
}

// total reads total_objects, written as a number or as an object with a
// value and a relation.
func (m apiAuthLogPaging) total() (int64, bool) {
	raw := bytes.TrimSpace(m.TotalObjects)
	if len(raw) == 0 || string(raw) == "null" {
		return 0, false
	}
	if raw[0] == '{' {
		var obj struct {
			Value flexInt `json:"value"`
		}
		if err := json.Unmarshal(raw, &obj); err != nil || obj.Value.Ptr() == nil {
			return 0, false
		}
		return *obj.Value.Ptr(), true
	}
	var n flexInt
	if err := json.Unmarshal(raw, &n); err != nil || n.Ptr() == nil {
		return 0, false
	}
	return *n.Ptr(), true
}

// Total returns total_objects as Duo wrote it, for the log.
func (m apiAuthLogPaging) Total() string {
	return string(bytes.TrimSpace(m.TotalObjects))
}

type apiAdminLog struct {
	Timestamp   unixTime `json:"timestamp"`
	Username    string   `json:"username"`
	Action      string   `json:"action"`
	Object      *string  `json:"object"`
	Description *string  `json:"description"`
}
