// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/url"
	"sort"
	"strings"

	"go.mondoo.com/mql/llx"
)

// AuthRoleTypes are the auth methods whose roles the provider reads. Each
// keeps its roles at auth/<mount>/role/<name>, except the token method, whose
// roles are at auth/token/roles/<name>, and the cert method, whose roles are
// at auth/<mount>/certs/<name>.
var AuthRoleTypes = map[string]bool{
	"approle":    true,
	"cert":       true,
	"kubernetes": true,
	"jwt":        true,
	"oidc":       true,
	"token":      true,
}

// authRolesSegment is the path segment below the mount of an auth method of
// the given type that holds its roles.
func authRolesSegment(methodType string) string {
	switch methodType {
	case "token":
		return "roles"
	case "cert":
		return "certs"
	}
	return "role"
}

// AuthConfigTypes are the auth methods whose settings the provider reads,
// from auth/<mount>/config. AppRole has no such endpoint.
var AuthConfigTypes = map[string]bool{
	"kubernetes": true,
	"jwt":        true,
	"oidc":       true,
}

// AuthRole is the answer of auth/<mount>/role/<name> for an AppRole,
// Kubernetes, JWT or OIDC role, and of auth/token/roles/<name> for a role of
// the token method. The token settings are common to all of them;
// a setting of one method type is nil in a role of another, because the
// server does not send it.
type AuthRole struct {
	TokenTTL             Seconds  `json:"token_ttl"`
	TokenMaxTTL          Seconds  `json:"token_max_ttl"`
	TokenExplicitMaxTTL  Seconds  `json:"token_explicit_max_ttl"`
	TokenPeriod          Seconds  `json:"token_period"`
	TokenNumUses         int64    `json:"token_num_uses"`
	TokenType            string   `json:"token_type"`
	TokenPolicies        []string `json:"token_policies"`
	TokenNoDefaultPolicy bool     `json:"token_no_default_policy"`
	TokenBoundCIDRs      []string `json:"token_bound_cidrs"`

	// AppRole
	BindSecretID       *bool     `json:"bind_secret_id"`
	SecretIDTTL        *Seconds  `json:"secret_id_ttl"`
	SecretIDNumUses    *int64    `json:"secret_id_num_uses"`
	SecretIDBoundCIDRs *[]string `json:"secret_id_bound_cidrs"`

	// Kubernetes
	BoundServiceAccountNames      *[]string `json:"bound_service_account_names"`
	BoundServiceAccountNamespaces *[]string `json:"bound_service_account_namespaces"`

	// JWT and OIDC
	RoleType            *string        `json:"role_type"`
	BoundAudiences      *[]string      `json:"bound_audiences"`
	BoundSubject        *string        `json:"bound_subject"`
	BoundClaims         map[string]any `json:"bound_claims"`
	UserClaim           *string        `json:"user_claim"`
	AllowedRedirectURIs *[]string      `json:"allowed_redirect_uris"`

	// Cert. Certificate and OCSPCACertificates are PEM bundles.
	Certificate        *string   `json:"certificate"`
	AllowedCommonNames *[]string `json:"allowed_common_names"`
	OCSPEnabled        *bool     `json:"ocsp_enabled"`
	OCSPCACertificates *string   `json:"ocsp_ca_certificates"`

	// Token. The server also sends the legacy explicit_max_ttl and period,
	// which a role written with token_explicit_max_ttl or token_period leaves
	// at zero; the token_ settings above are the ones in effect.
	AllowedPolicies        *[]string `json:"allowed_policies"`
	AllowedPoliciesGlob    *[]string `json:"allowed_policies_glob"`
	DisallowedPolicies     *[]string `json:"disallowed_policies"`
	DisallowedPoliciesGlob *[]string `json:"disallowed_policies_glob"`
	AllowedEntityAliases   *[]string `json:"allowed_entity_aliases"`
	Orphan                 *bool     `json:"orphan"`
	Renewable              *bool     `json:"renewable"`
}

// authMount turns the path of an auth method ("approle/") into the mount
// path below auth/ that its endpoints live at.
func authMount(path string) string {
	return "auth/" + strings.Trim(path, "/")
}

// AuthRoleNames lists the roles of an auth method of the given type mounted
// at path.
func (c *Client) AuthRoleNames(ctx context.Context, path, methodType string) ([]string, error) {
	names, err := c.listMount(ctx, authMount(path), authRolesSegment(methodType))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

// AuthRole reads one role of an auth method of the given type mounted at
// path.
func (c *Client) AuthRole(ctx context.Context, path, methodType, name string) (*AuthRole, error) {
	var res AuthRole
	if err := c.readMount(ctx, authMount(path), authRolesSegment(methodType)+"/"+url.PathEscape(name), &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// AuthConfig is the answer of auth/<mount>/config of a Kubernetes, JWT or
// OIDC auth method. Each method type fills its own settings; it carries no
// secret (the reviewer JWT and the OIDC client secret are not returned).
type AuthConfig struct {
	// Kubernetes
	KubernetesHost       string `json:"kubernetes_host"`
	Issuer               string `json:"issuer"`
	DisableISSValidation bool   `json:"disable_iss_validation"`
	DisableLocalCAJWT    bool   `json:"disable_local_ca_jwt"`
	KubernetesCACert     string `json:"kubernetes_ca_cert"`

	// JWT and OIDC
	BoundIssuer          string   `json:"bound_issuer"`
	JWKSURL              string   `json:"jwks_url"`
	OIDCDiscoveryURL     string   `json:"oidc_discovery_url"`
	JWTValidationPubkeys []string `json:"jwt_validation_pubkeys"`
	JWTSupportedAlgs     []string `json:"jwt_supported_algs"`
	DefaultRole          string   `json:"default_role"`
	JWKSCAPEM            string   `json:"jwks_ca_pem"`
	JWKSPairs            []struct {
		JWKSURL   string `json:"jwks_url"`
		JWKSCAPEM string `json:"jwks_ca_pem"`
	} `json:"jwks_pairs"`
	OIDCDiscoveryCAPEM string `json:"oidc_discovery_ca_pem"`
}

// JWKSCAPEMs is the CA certificates of the JWKS URL and of every JWKS pair,
// as PEM. A pair without CA certificates is left out.
func (c *AuthConfig) JWKSCAPEMs() []string {
	res := []string{}
	if strings.TrimSpace(c.JWKSCAPEM) != "" {
		res = append(res, c.JWKSCAPEM)
	}
	for _, p := range c.JWKSPairs {
		if strings.TrimSpace(p.JWKSCAPEM) != "" {
			res = append(res, p.JWKSCAPEM)
		}
	}
	return res
}

// AuthConfig reads the settings of an auth method mounted at path. It is nil
// for a method that was enabled but never configured: Vault answers 404
// without a message for its config.
func (c *Client) AuthConfig(ctx context.Context, path string) (*AuthConfig, error) {
	var res AuthConfig
	if err := c.readMount(ctx, authMount(path), "config", &res); err != nil {
		if isEmptyNotFound(err) {
			return nil, nil
		}
		if IsNotFound(err) {
			return nil, llx.NotFound(err)
		}
		return nil, err
	}
	return &res, nil
}
