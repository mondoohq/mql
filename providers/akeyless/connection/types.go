// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// The types below decode the answers of the Akeyless v2 API. JSON names
// follow the API's OpenAPI schema (github.com/akeylesslabs/akeyless-go,
// model_*.go). Only metadata is decoded: no secret value, key material or
// credential is ever read into these structs.

type AuthMethod struct {
	ID               *int64                      `json:"auth_method_id"`
	Name             string                      `json:"auth_method_name"`
	AccessID         string                      `json:"auth_method_access_id"`
	Description      string                      `json:"description"`
	AccountID        string                      `json:"account_id"`
	Owner            string                      `json:"owner"`
	DeleteProtection *bool                       `json:"delete_protection"`
	IsApproved       *bool                       `json:"is_approved"`
	CreationDate     *time.Time                  `json:"creation_date"`
	ModificationDate *time.Time                  `json:"modification_date"`
	AccessDate       *time.Time                  `json:"access_date"`
	AssociatedGwIDs  []int64                     `json:"associated_gw_ids"`
	AccessInfo       *AuthMethodAccessInfo       `json:"access_info"`
	RoleAssociations []AuthMethodRoleAssociation `json:"auth_method_roles_assoc"`
	ExpirationEvents []ExpirationEvent           `json:"expiration_events"`
}

type ExpirationEvent struct {
	SecondsBefore *int64 `json:"seconds_before"`
}

type AuthMethodAccessInfo struct {
	RulesType           string   `json:"rules_type"`
	AccessExpires       *int64   `json:"access_expires"`
	AccessIDAlias       string   `json:"access_id_alias"`
	CidrWhitelist       string   `json:"cidr_whitelist"`
	GwCidrWhitelist     string   `json:"gw_cidr_whitelist"`
	JwtTTL              *int64   `json:"jwt_ttl"`
	ForceSubClaims      *bool    `json:"force_sub_claims"`
	AuditLogsClaims     []string `json:"audit_logs_claims"`
	ProductTypes        []string `json:"product_types"`
	AllowedClientType   []string `json:"allowed_client_type"`
	EnforceClientType   *bool    `json:"enforce_client_type"`
	SubClaimsDelimiters []string `json:"sub_claims_delimiters"`

	// rules is the type-specific *_access_rules block, already reduced to
	// the keys in allowedRuleKeys and the bound_* keys, and rulesErr the
	// error of decoding it. The raw access_info is not kept: some blocks
	// carry client secrets, password hashes, signing keys or certificates.
	rules    map[string]any `json:"-"`
	rulesErr error          `json:"-"`
}

func (a *AuthMethodAccessInfo) UnmarshalJSON(data []byte) error {
	type plain AuthMethodAccessInfo
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*a = AuthMethodAccessInfo(p)
	a.rules, a.rulesErr = filterRules(rulesBlock(raw, a.RulesType))
	return nil
}

// rulesBlock returns the non-empty *_access_rules block of an access_info
// answer. The API sends one block, named after the method type; if an
// answer carries several, the one matching rulesType wins, else the first by
// key order, so the choice never depends on map iteration order.
func rulesBlock(raw map[string]json.RawMessage, rulesType string) json.RawMessage {
	keys := make([]string, 0, len(raw))
	for k, v := range raw {
		if !strings.HasSuffix(k, "_access_rules") {
			continue
		}
		if s := strings.TrimSpace(string(v)); s == "" || s == "null" || s == "{}" {
			continue
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)
	want := strings.ReplaceAll(rulesType, "-", "_") + "_access_rules"
	for _, k := range keys {
		if k == want {
			return raw[k]
		}
	}
	return raw[keys[0]]
}

// filterRules decodes a rules block and drops every key that is not in
// allowedRuleKeys and not a bound_* key. A nil block gives nil.
func filterRules(block json.RawMessage) (map[string]any, error) {
	if block == nil {
		return nil, nil
	}
	var rules map[string]any
	if err := json.Unmarshal(block, &rules); err != nil {
		return nil, err
	}
	for k := range rules {
		if !allowedRuleKeys[k] && !strings.HasPrefix(k, "bound_") {
			delete(rules, k)
		}
	}
	return rules, nil
}

// allowedRuleKeys are the keys of an access-rules block that describe who
// may authenticate (bound identities, issuers, audiences, TTLs). Everything
// else is dropped: some blocks carry a client secret, a password hash, a
// service account credential, signing keys or certificates, and new keys the
// API adds are not exposed until someone has checked them.
var allowedRuleKeys = map[string]bool{
	"account_id": true, "ad_endpoint": true, "alg": true, "allowed_cors": true,
	"allowed_redirect_URIs": true, "arn": true, "audience": true, "auth_endpoint": true,
	"authorized_gw_cluster_name": true, "azure_cloud": true, "child_ttl_limit": true,
	"deny_inheritance": true, "deny_rotate": true, "domain_id": true, "domain_name": true,
	"gen_key_pair": true, "group_ocids": true, "idp_metadata_url": true, "is_internal": true,
	"issuer": true, "jwks_uri": true, "mfa_type": true, "require_crl_dp": true,
	"required_scopes": true, "required_scopes_prefix": true, "resource_id": true,
	"revoked_cert_ids": true, "role_id": true, "role_name": true, "sts_endpoint": true,
	"tenant_id": true, "tenant_name": true, "tenant_ocid": true, "tree_length": true,
	"ttl": true, "type": true, "unique_identifier": true, "use_dedicated_saml_urls": true,
	"user_id": true, "user_name": true,
}

// AccessRules returns the type-specific rules block of the auth method (for
// example aws_iam_access_rules for an AWS IAM method), reduced to the keys in
// allowedRuleKeys and the bound_* keys. It returns nil when the method has
// none.
func (a *AuthMethodAccessInfo) AccessRules() (map[string]any, error) {
	if a == nil {
		return nil, nil
	}
	return a.rules, a.rulesErr
}

type AuthMethodRoleAssociation struct {
	AssocID                  string              `json:"assoc_id"`
	RoleID                   *int64              `json:"role_id"`
	RoleName                 string              `json:"role_name"`
	AuthMethodSubClaims      map[string][]string `json:"auth_method_sub_claims"`
	IsSubClaimsCaseSensitive *bool               `json:"is_sub_claims_case_sensitive"`
}

type Role struct {
	ID               *int64                      `json:"role_id"`
	Name             string                      `json:"role_name"`
	Comment          string                      `json:"comment"`
	DeleteProtection *bool                       `json:"delete_protection"`
	CreationDate     *time.Time                  `json:"creation_date"`
	ModificationDate *time.Time                  `json:"modification_date"`
	AccessDate       *time.Time                  `json:"access_date"`
	Rules            *Rules                      `json:"rules"`
	AuthMethodAssocs []RoleAuthMethodAssociation `json:"role_auth_methods_assoc"`
}

type Rules struct {
	Admin     *bool      `json:"admin"`
	PathRules []PathRule `json:"path_rules"`
}

type PathRule struct {
	Type         string   `json:"type"`
	Path         string   `json:"path"`
	Capabilities []string `json:"capabilities"`
	TTL          *int64   `json:"ttl"`
}

type RoleAuthMethodAssociation struct {
	AssocID                string              `json:"assoc_id"`
	AuthMethodID           *int64              `json:"auth_method_id"`
	AuthMethodName         string              `json:"auth_method_name"`
	AuthMethodAccessID     string              `json:"auth_method_access_id"`
	AuthMethodSubClaims    map[string][]string `json:"auth_method_sub_claims"`
	SubClaimsCaseSensitive *bool               `json:"sub_claims_case_sensitive"`
}

type Target struct {
	ID                     *int64                  `json:"target_id"`
	Name                   string                  `json:"target_name"`
	Type                   string                  `json:"target_type"`
	SubType                string                  `json:"target_sub_type"`
	Comment                string                  `json:"comment"`
	ProtectionKeyName      string                  `json:"protection_key_name"`
	DeleteProtection       *bool                   `json:"delete_protection"`
	IsAccessRequestEnabled *bool                   `json:"is_access_request_enabled"`
	WithCustomerFragment   *bool                   `json:"with_customer_fragment"`
	LastVersion            *int64                  `json:"last_version"`
	ParentTargetName       string                  `json:"parent_target_name"`
	CreationDate           *time.Time              `json:"creation_date"`
	ModificationDate       *time.Time              `json:"modification_date"`
	AccessDate             *time.Time              `json:"access_date"`
	ItemAssocs             []TargetItemAssociation `json:"target_items_assoc"`
}

type TargetItemAssociation struct {
	AssocID      string `json:"assoc_id"`
	ItemID       *int64 `json:"item_id"`
	ItemName     string `json:"item_name"`
	ItemType     string `json:"item_type"`
	Relationship string `json:"relationship"`
}

type Item struct {
	ID                     *int64                  `json:"item_id"`
	DisplayID              string                  `json:"display_id"`
	Name                   string                  `json:"item_name"`
	Type                   string                  `json:"item_type"`
	SubType                string                  `json:"item_sub_type"`
	Metadata               string                  `json:"item_metadata"`
	Tags                   []string                `json:"item_tags"`
	State                  string                  `json:"item_state"`
	IsEnabled              *bool                   `json:"is_enabled"`
	DeleteProtection       *bool                   `json:"delete_protection"`
	ProtectionKeyName      string                  `json:"protection_key_name"`
	ProtectionKeyType      string                  `json:"protection_key_type"`
	WithCustomerFragment   *bool                   `json:"with_customer_fragment"`
	IsAccessRequestEnabled *bool                   `json:"is_access_request_enabled"`
	AutoRotate             *bool                   `json:"auto_rotate"`
	RotationInterval       *int64                  `json:"rotation_interval"`
	LastRotationDate       *time.Time              `json:"last_rotation_date"`
	NextRotationDate       *time.Time              `json:"next_rotation_date"`
	LastVersion            *int64                  `json:"last_version"`
	CreationDate           *time.Time              `json:"creation_date"`
	ModificationDate       *time.Time              `json:"modification_date"`
	AccessDate             *time.Time              `json:"access_date"`
	DeletionDate           *time.Time              `json:"deletion_date"`
	TargetAssocs           []ItemTargetAssociation `json:"item_targets_assoc"`
	GatewayDetails         []ItemGatewayDetails    `json:"gateway_details"`
	GeneralInfo            *ItemGeneralInfo        `json:"item_general_info"`
}

type ItemTargetAssociation struct {
	AssocID    string `json:"assoc_id"`
	TargetID   *int64 `json:"target_id"`
	TargetName string `json:"target_name"`
	TargetType string `json:"target_type"`
}

type ItemGatewayDetails struct {
	ClusterID   *int64 `json:"cluster_id"`
	ClusterName string `json:"cluster_name"`
}

type ItemGeneralInfo struct {
	RotatedSecretDetails *RotatedSecretDetails `json:"rotated_secret_details"`
}

type RotatedSecretDetails struct {
	RotatorType   string `json:"rotator_type"`
	RotatorStatus string `json:"rotator_status"`
	RotationHour  *int64 `json:"rotation_hour"`
	GwClusterID   *int64 `json:"gw_cluster_id"`
}

type Gateway struct {
	ID                     *int64   `json:"id"`
	ClusterName            string   `json:"cluster_name"`
	DisplayName            string   `json:"display_name"`
	ClusterURL             string   `json:"cluster_url"`
	Status                 string   `json:"status"`
	StatusDescription      string   `json:"status_description"`
	AllowedAccessIDs       []string `json:"allowed_access_ids"`
	CustomerFragmentIDs    []string `json:"customer_fragment_ids"`
	DefaultProtectionKeyID *int64   `json:"default_protection_key_id"`
	DefaultSecretLocation  string   `json:"default_secret_location"`
	IsKerberosAuthEnabled  *bool    `json:"is_kerberos_auth_enabled"`
	IsLdapAuthEnabled      *bool    `json:"is_ldap_auth_enabled"`
	ServerlessType         string   `json:"serverless_type"`
}

type AccountSettings struct {
	AccountID                 string                     `json:"account_id"`
	CompanyName               string                     `json:"company_name"`
	GeneralSettings           *AccountGeneralSettings    `json:"general_settings"`
	ObjectVersionSettings     *ObjectVersionSettings     `json:"object_version_settings"`
	SystemAccessCredsSettings *SystemAccessCredsSettings `json:"system_access_creds_settings"`
}

type AccountGeneralSettings struct {
	AccountDefaultKeyItemID           *int64                     `json:"account_default_key_item_id"`
	AccountDefaultKeyName             string                     `json:"account_default_key_name"`
	LockDefaultKey                    *bool                      `json:"lock_default_key"`
	ProtectItemsByDefault             *bool                      `json:"protect_items_by_default"`
	RequireAuthMethodOwner            *bool                      `json:"require_auth_method_owner"`
	EnableRequestForAccess            *bool                      `json:"enable_request_for_access"`
	HideStaticPassword                *bool                      `json:"hide_static_password"`
	HideSecretRevealCopy              *bool                      `json:"hide_secret_reveal_copy"`
	AllowedClientsIPs                 *AllowedIPSettings         `json:"allowed_clients_ips"`
	AllowedGatewaysIPs                *AllowedIPSettings         `json:"allowed_gateways_ips"`
	AllowedClientTypes                *AllowedClientTypes        `json:"allowed_client_types"`
	DynamicSecretMaxTTL               *DynamicSecretMaxTTL       `json:"dynamic_secret_max_ttl"`
	RotationSecretMaxInterval         *RotationSecretMaxInterval `json:"rotation_secret_max_interval"`
	PasswordPolicy                    *PasswordPolicy            `json:"password_policy"`
	SharingPolicy                     *SharingPolicy             `json:"sharing_policy"`
	ItemUsageEvent                    *UsageEventSetting         `json:"item_usage_event"`
	AuthUsageEvent                    *UsageEventSetting         `json:"auth_usage_event"`
	ItemLocking                       *ItemLockingSetting        `json:"item_locking"`
	DataProtectionSection             *DataProtectionSection     `json:"data_protection_section"`
	EventForwarderAllowedEmailDomains []string                   `json:"event_forwarder_allowed_email_domains"`
}

type AllowedIPSettings struct {
	CidrWhitelist string `json:"cidr_whitelist"`
	Lock          *bool  `json:"lock"`
}

type AllowedClientTypes struct {
	ClientTypes []string `json:"client_types"`
	Lock        *bool    `json:"lock"`
}

type DynamicSecretMaxTTL struct {
	Enable          *bool  `json:"enable"`
	MaxTTLByMinutes *int64 `json:"max_ttl_by_minutes"`
}

type RotationSecretMaxInterval struct {
	Enable            *bool  `json:"enable"`
	MaxIntervalByDays *int64 `json:"max_interval_by_days"`
}

type PasswordPolicy struct {
	PasswordLength       *int64 `json:"password_length"`
	UseCapitalLetters    *bool  `json:"use_capital_letters"`
	UseLowerLetters      *bool  `json:"use_lower_letters"`
	UseNumbers           *bool  `json:"use_numbers"`
	UseSpecialCharacters *bool  `json:"use_special_characters"`
}

type SharingPolicy struct {
	Enable              *bool    `json:"enable"`
	AllowedEmailDomains []string `json:"allowed_email_domains"`
	DefaultShareLinkTTL *int64   `json:"default_share_link_ttl"`
}

type UsageEventSetting struct {
	Enable         *bool  `json:"enable"`
	IntervalByDays *int64 `json:"interval_by_days"`
}

type ItemLockingSetting struct {
	Enable         *bool  `json:"enable"`
	MaxLockTTLMins *int64 `json:"max_lock_ttl_mins"`
}

type DataProtectionSection struct {
	EnableClassicKeyProtection *bool `json:"enable_classic_key_protection"`
}

type ObjectVersionSettings struct {
	DefaultVersioning *bool `json:"default-versioning"`
	ForceNewVersions  *bool `json:"force_new_versions"`
}

type SystemAccessCredsSettings struct {
	JwtTTLDefault *int64 `json:"jwt_ttl_default"`
	JwtTTLMaximum *int64 `json:"jwt_ttl_maximum"`
	JwtTTLMinimum *int64 `json:"jwt_ttl_minimum"`
}

// SplitCIDRs turns the comma-separated CIDR list the API stores into a list,
// dropping blanks. An empty input gives an empty, non-nil list.
func SplitCIDRs(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
