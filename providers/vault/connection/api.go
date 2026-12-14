// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// Health is the answer of sys/health.
type Health struct {
	Initialized                bool   `json:"initialized"`
	Sealed                     bool   `json:"sealed"`
	Standby                    bool   `json:"standby"`
	PerformanceStandby         bool   `json:"performance_standby"`
	ReplicationPerformanceMode string `json:"replication_performance_mode"`
	ReplicationDRMode          string `json:"replication_dr_mode"`
	Version                    string `json:"version"`
	Enterprise                 bool   `json:"enterprise"`
	ClusterName                string `json:"cluster_name"`
	ClusterID                  string `json:"cluster_id"`
}

// healthQuery makes sys/health answer 200 whatever state the node is in.
// Without it a standby answers 429, a sealed node 503 and an uninitialized
// one 501, each with the same body.
var healthQuery = url.Values{
	"standbyok":       []string{"true"},
	"perfstandbyok":   []string{"true"},
	"sealedcode":      []string{"200"},
	"uninitcode":      []string{"200"},
	"drsecondarycode": []string{"200"},
}

// Health reads sys/health. It needs no token.
func (c *Client) Health(ctx context.Context) (*Health, error) {
	var res Health
	if err := c.ReadRaw(ctx, "sys/health", healthQuery, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// SealStatus is the answer of sys/seal-status.
type SealStatus struct {
	Type         string `json:"type"`
	Initialized  bool   `json:"initialized"`
	Sealed       bool   `json:"sealed"`
	Threshold    int64  `json:"t"`
	Shares       int64  `json:"n"`
	Progress     int64  `json:"progress"`
	Version      string `json:"version"`
	BuildDate    string `json:"build_date"`
	Migration    bool   `json:"migration"`
	RecoverySeal bool   `json:"recovery_seal"`
	StorageType  string `json:"storage_type"`
}

// SealStatus reads sys/seal-status. It needs no token.
func (c *Client) SealStatus(ctx context.Context) (*SealStatus, error) {
	var res SealStatus
	if err := c.ReadRaw(ctx, "sys/seal-status", nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// LookupSelf reads the properties of the token in use. Every token may read
// its own entry through the default policy, so this is the cheapest call that
// proves the token is valid.
func (c *Client) LookupSelf(ctx context.Context) (*TokenInfo, error) {
	var res TokenInfo
	if err := c.Read(ctx, "auth/token/lookup-self", &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// TokenInfo is the part of auth/token/lookup-self the provider uses.
type TokenInfo struct {
	DisplayName string   `json:"display_name"`
	Policies    []string `json:"policies"`
	TTL         Seconds  `json:"ttl"`
}

// Mount is one entry of sys/mounts or sys/auth.
type Mount struct {
	// Path is the key the entry is listed under, for example "pki/".
	Path                  string            `json:"-"`
	Type                  string            `json:"type"`
	Description           string            `json:"description"`
	Accessor              string            `json:"accessor"`
	UUID                  string            `json:"uuid"`
	Local                 bool              `json:"local"`
	SealWrap              bool              `json:"seal_wrap"`
	ExternalEntropyAccess bool              `json:"external_entropy_access"`
	Options               map[string]string `json:"options"`
	PluginVersion         string            `json:"plugin_version"`
	RunningPluginVersion  string            `json:"running_plugin_version"`
	DeprecationStatus     string            `json:"deprecation_status"`
	Config                MountConfig       `json:"config"`
}

// MountConfig is the tuning of a mount.
type MountConfig struct {
	DefaultLeaseTTL Seconds `json:"default_lease_ttl"`
	MaxLeaseTTL     Seconds `json:"max_lease_ttl"`
	ForceNoCache    bool    `json:"force_no_cache"`
	// TokenType is set on auth methods only.
	TokenType string `json:"token_type"`
}

// SecretsEngines reads sys/mounts.
func (c *Client) SecretsEngines(ctx context.Context) ([]Mount, error) {
	return c.mounts(ctx, "sys/mounts")
}

// AuthMethods reads sys/auth.
func (c *Client) AuthMethods(ctx context.Context) ([]Mount, error) {
	return c.mounts(ctx, "sys/auth")
}

func (c *Client) mounts(ctx context.Context, path string) ([]Mount, error) {
	var byPath map[string]Mount
	if err := c.Read(ctx, path, &byPath); err != nil {
		return nil, err
	}
	res := make([]Mount, 0, len(byPath))
	for _, key := range sortedKeys(byPath) {
		m := byPath[key]
		m.Path = key
		res = append(res, m)
	}
	return res, nil
}

// AuditDevice is one entry of sys/audit.
type AuditDevice struct {
	Path        string            `json:"-"`
	Type        string            `json:"type"`
	Description string            `json:"description"`
	Local       bool              `json:"local"`
	Options     map[string]string `json:"options"`
}

// AuditDevices reads sys/audit. Vault requires sudo on that path.
func (c *Client) AuditDevices(ctx context.Context) ([]AuditDevice, error) {
	var byPath map[string]AuditDevice
	if err := c.Read(ctx, "sys/audit", &byPath); err != nil {
		return nil, err
	}
	res := make([]AuditDevice, 0, len(byPath))
	for _, key := range sortedKeys(byPath) {
		d := byPath[key]
		d.Path = key
		res = append(res, d)
	}
	return res, nil
}

// PolicyNames lists the ACL policies.
func (c *Client) PolicyNames(ctx context.Context) ([]string, error) {
	return c.List(ctx, "sys/policies/acl")
}

// PolicyRules reads the text of one ACL policy.
func (c *Client) PolicyRules(ctx context.Context, name string) (string, error) {
	var res struct {
		Policy string `json:"policy"`
		// Older servers return the text as "rules".
		Rules string `json:"rules"`
	}
	if err := c.Read(ctx, "sys/policies/acl/"+url.PathEscape(name), &res); err != nil {
		return "", err
	}
	if res.Policy != "" {
		return res.Policy, nil
	}
	return res.Rules, nil
}

// mountPath joins a mount path ("pki/" or "pki") and a path below it. A mount
// path is never empty: every mount of sys/mounts has one. An empty one would
// turn "<mount>/config/crl" into a path at the root of the API, so it is an
// error and no request is sent.
func mountPath(mount, sub string) (string, error) {
	mount = strings.Trim(mount, "/")
	if mount == "" {
		return "", fmt.Errorf("cannot read %q of a secrets engine without a mount path", sub)
	}
	return mount + "/" + sub, nil
}

// readMount reads a path below a mount.
func (c *Client) readMount(ctx context.Context, mount, sub string, out any) error {
	path, err := mountPath(mount, sub)
	if err != nil {
		return err
	}
	return c.Read(ctx, path, out)
}

// listMount lists the keys of a path below a mount.
func (c *Client) listMount(ctx context.Context, mount, sub string) ([]string, error) {
	path, err := mountPath(mount, sub)
	if err != nil {
		return nil, err
	}
	return c.List(ctx, path)
}

// PKICRLConfig is the answer of <mount>/config/crl.
type PKICRLConfig struct {
	Expiry                 Seconds `json:"expiry"`
	Disable                bool    `json:"disable"`
	OCSPDisable            bool    `json:"ocsp_disable"`
	OCSPExpiry             Seconds `json:"ocsp_expiry"`
	AutoRebuild            bool    `json:"auto_rebuild"`
	AutoRebuildGracePeriod Seconds `json:"auto_rebuild_grace_period"`
	EnableDelta            bool    `json:"enable_delta"`
	DeltaRebuildInterval   Seconds `json:"delta_rebuild_interval"`
}

// PKICRLConfig reads the CRL and OCSP settings of a PKI mount.
func (c *Client) PKICRLConfig(ctx context.Context, mount string) (*PKICRLConfig, error) {
	var res PKICRLConfig
	if err := c.readMount(ctx, mount, "config/crl", &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// PKIURLs is the answer of <mount>/config/urls.
type PKIURLs struct {
	IssuingCertificates   []string `json:"issuing_certificates"`
	CRLDistributionPoints []string `json:"crl_distribution_points"`
	OCSPServers           []string `json:"ocsp_servers"`
}

// PKIURLs reads the AIA and CRL URLs a PKI mount writes into certificates.
func (c *Client) PKIURLs(ctx context.Context, mount string) (*PKIURLs, error) {
	var res PKIURLs
	if err := c.readMount(ctx, mount, "config/urls", &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// PKIIssuersConfig is the answer of <mount>/config/issuers.
type PKIIssuersConfig struct {
	Default                    string `json:"default"`
	DefaultFollowsLatestIssuer bool   `json:"default_follows_latest_issuer"`
}

// PKIIssuersConfig reads which issuer of a PKI mount is the default.
func (c *Client) PKIIssuersConfig(ctx context.Context, mount string) (*PKIIssuersConfig, error) {
	var res PKIIssuersConfig
	if err := c.readMount(ctx, mount, "config/issuers", &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// PKIAutoTidy is the part of <mount>/config/auto-tidy the provider reports.
type PKIAutoTidy struct {
	Enabled          bool    `json:"enabled"`
	IntervalDuration Seconds `json:"interval_duration"`
	SafetyBuffer     Seconds `json:"safety_buffer"`
	TidyCertStore    bool    `json:"tidy_cert_store"`
	TidyRevokedCerts bool    `json:"tidy_revoked_certs"`
}

// PKIAutoTidy reads the automatic tidy settings of a PKI mount.
func (c *Client) PKIAutoTidy(ctx context.Context, mount string) (*PKIAutoTidy, error) {
	var res PKIAutoTidy
	if err := c.readMount(ctx, mount, "config/auto-tidy", &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// PKIIssuer is the answer of <mount>/issuer/<id>.
type PKIIssuer struct {
	ID                           string   `json:"issuer_id"`
	Name                         string   `json:"issuer_name"`
	KeyID                        string   `json:"key_id"`
	Certificate                  string   `json:"certificate"`
	CAChain                      []string `json:"ca_chain"`
	Usage                        string   `json:"usage"`
	LeafNotAfterBehavior         string   `json:"leaf_not_after_behavior"`
	RevocationSignatureAlgorithm string   `json:"revocation_signature_algorithm"`
	Revoked                      bool     `json:"revoked"`
	RevocationTimeRFC3339        string   `json:"revocation_time_rfc3339"`
	IssuingCertificates          []string `json:"issuing_certificates"`
	CRLDistributionPoints        []string `json:"crl_distribution_points"`
	OCSPServers                  []string `json:"ocsp_servers"`
	EnableAIAURLTemplating       bool     `json:"enable_aia_url_templating"`
}

// PKIIssuerIDs lists the issuers of a PKI mount.
func (c *Client) PKIIssuerIDs(ctx context.Context, mount string) ([]string, error) {
	return c.listMount(ctx, mount, "issuers")
}

// PKIIssuer reads one issuer of a PKI mount.
func (c *Client) PKIIssuer(ctx context.Context, mount, id string) (*PKIIssuer, error) {
	var res PKIIssuer
	if err := c.readMount(ctx, mount, "issuer/"+url.PathEscape(id), &res); err != nil {
		return nil, err
	}
	if res.ID == "" {
		res.ID = id
	}
	return &res, nil
}

// PKIKey is the answer of <mount>/key/<id>. It carries no key material.
type PKIKey struct {
	ID   string `json:"key_id"`
	Name string `json:"key_name"`
	Type string `json:"key_type"`
	// ParameterSet is the ML-DSA parameter set. Vault 2.2 also sends
	// ml-dsa-44 for keys of other types, so it means nothing unless Type
	// is ml-dsa.
	ParameterSet string `json:"parameter_set"`
	SubjectKeyID string `json:"subject_key_id"`
	// ManagedKeyName is set only for a key held in an HSM or cloud KMS
	// through a managed key.
	ManagedKeyName string `json:"managed_key_name"`
}

// PKIKeyList is the answer of LIST <mount>/keys: the key ids, and which one
// is the default of the engine.
type PKIKeyList struct {
	Keys    []string `json:"keys"`
	KeyInfo map[string]struct {
		IsDefault bool `json:"is_default"`
	} `json:"key_info"`
}

// PKIKeys lists the keys of a PKI mount. A mount without keys has an empty
// list.
func (c *Client) PKIKeys(ctx context.Context, mount string) (*PKIKeyList, error) {
	path, err := mountPath(mount, "keys")
	if err != nil {
		return nil, err
	}
	var res PKIKeyList
	if err := c.listInto(ctx, path, &res); err != nil {
		return nil, err
	}
	sort.Strings(res.Keys)
	return &res, nil
}

// PKIKey reads one key of a PKI mount.
func (c *Client) PKIKey(ctx context.Context, mount, id string) (*PKIKey, error) {
	var res PKIKey
	if err := c.readMount(ctx, mount, "key/"+url.PathEscape(id), &res); err != nil {
		return nil, err
	}
	if res.ID == "" {
		res.ID = id
	}
	return &res, nil
}

// PKIRole is the answer of <mount>/roles/<name>.
type PKIRole struct {
	Name                      string   `json:"-"`
	IssuerRef                 string   `json:"issuer_ref"`
	KeyType                   string   `json:"key_type"`
	KeyBits                   int64    `json:"key_bits"`
	SignatureBits             int64    `json:"signature_bits"`
	UsePSS                    bool     `json:"use_pss"`
	TTL                       Seconds  `json:"ttl"`
	MaxTTL                    Seconds  `json:"max_ttl"`
	NotBeforeDuration         Seconds  `json:"not_before_duration"`
	AllowedDomains            []string `json:"allowed_domains"`
	AllowAnyName              bool     `json:"allow_any_name"`
	AllowBareDomains          bool     `json:"allow_bare_domains"`
	AllowSubdomains           bool     `json:"allow_subdomains"`
	AllowGlobDomains          bool     `json:"allow_glob_domains"`
	AllowWildcardCertificates *bool    `json:"allow_wildcard_certificates"`
	AllowLocalhost            bool     `json:"allow_localhost"`
	AllowIPSANs               bool     `json:"allow_ip_sans"`
	EnforceHostnames          bool     `json:"enforce_hostnames"`
	ServerFlag                bool     `json:"server_flag"`
	ClientFlag                bool     `json:"client_flag"`
	CodeSigningFlag           bool     `json:"code_signing_flag"`
	EmailProtectionFlag       bool     `json:"email_protection_flag"`
	KeyUsage                  []string `json:"key_usage"`
	ExtKeyUsage               []string `json:"ext_key_usage"`
	NoStore                   bool     `json:"no_store"`
	RequireCN                 bool     `json:"require_cn"`
	Organization              []string `json:"organization"`
	ParameterSet              string   `json:"parameter_set"`
}

// PKIRoleNames lists the roles of a PKI mount.
func (c *Client) PKIRoleNames(ctx context.Context, mount string) ([]string, error) {
	return c.listMount(ctx, mount, "roles")
}

// PKIRole reads one role of a PKI mount.
func (c *Client) PKIRole(ctx context.Context, mount, name string) (*PKIRole, error) {
	var res PKIRole
	if err := c.readMount(ctx, mount, "roles/"+url.PathEscape(name), &res); err != nil {
		return nil, err
	}
	res.Name = name
	return &res, nil
}

// PKICertificate is the answer of <mount>/cert/<serial>.
type PKICertificate struct {
	SerialNumber          string `json:"-"`
	Certificate           string `json:"certificate"`
	RevocationTime        int64  `json:"revocation_time"`
	RevocationTimeRFC3339 string `json:"revocation_time_rfc3339"`
	// IssuerID is set by servers that record the issuer with the certificate.
	IssuerID string `json:"issuer_id"`
}

// PKICertificateSerials lists the serial numbers of the certificates a PKI
// mount has stored, in the colon-separated form Vault uses.
func (c *Client) PKICertificateSerials(ctx context.Context, mount string) ([]string, error) {
	return c.listMount(ctx, mount, "certs")
}

// PKICertificate reads one stored certificate of a PKI mount.
func (c *Client) PKICertificate(ctx context.Context, mount, serial string) (*PKICertificate, error) {
	var res PKICertificate
	if err := c.readMount(ctx, mount, "cert/"+url.PathEscape(serial), &res); err != nil {
		return nil, err
	}
	res.SerialNumber = serial
	return &res, nil
}
