// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/vault/connection"
	"go.mondoo.com/mql/types"
)

type mqlVaultAuthMethodInternal struct {
	config once[*connection.AuthConfig]
}

func (r *mqlVaultAuthMethod) roles() ([]any, error) {
	if !connection.AuthRoleTypes[r.Type.Data] {
		return []any{}, nil
	}
	client := vaultClient(r.MqlRuntime)
	ctx := context.Background()
	path := r.Path.Data
	names, err := client.AuthRoleNames(ctx, path, r.Type.Data)
	if err != nil {
		return nil, err
	}
	records := fetchAll(names, fetchWorkers, func(name string) (*connection.AuthRole, error) {
		return client.AuthRole(ctx, path, r.Type.Data, name)
	})
	if err := firstError(names, records); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(names))
	for _, name := range names {
		role, err := newAuthRole(r.MqlRuntime, path, r.Type.Data, name, records[name].rec)
		if err != nil {
			return nil, err
		}
		res = append(res, role)
	}
	return res, nil
}

// authRoleID is the cache id of a role: the path of its method and its name,
// so roles of the same name in two methods stay apart.
func authRoleID(path, name string) string {
	return engineID("vault.authMethod", path, "role", name)
}

func newAuthRole(runtime *plugin.Runtime, path, methodType, name string, rec *connection.AuthRole) (*mqlVaultAuthMethodRole, error) {
	args := map[string]*llx.RawData{
		"__id":                       llx.StringData(authRoleID(path, name)),
		"name":                       llx.StringData(name),
		"tokenTtlSeconds":            llx.IntData(int64(rec.TokenTTL)),
		"tokenMaxTtlSeconds":         llx.IntData(int64(rec.TokenMaxTTL)),
		"tokenExplicitMaxTtlSeconds": llx.IntData(int64(rec.TokenExplicitMaxTTL)),
		"tokenPeriodSeconds":         llx.IntData(int64(rec.TokenPeriod)),
		"tokenNumUses":               llx.IntData(rec.TokenNumUses),
		"tokenType":                  llx.StringData(rec.TokenType),
		"tokenPolicies":              llx.ArrayData(stringList(rec.TokenPolicies), types.String),
		"tokenNoDefaultPolicy":       llx.BoolData(rec.TokenNoDefaultPolicy),
		"tokenBoundCidrs":            llx.ArrayData(stringList(rec.TokenBoundCIDRs), types.String),
	}
	for k, v := range authRoleTypeFields(methodType, rec) {
		args[k] = v
	}
	res, err := CreateResource(runtime, ResourceVaultAuthMethodRole, args)
	if err != nil {
		return nil, err
	}
	role := res.(*mqlVaultAuthMethodRole)
	role.methodPath = path
	role.methodType = methodType
	role.certificatePEM = deref(rec.Certificate)
	role.ocspCAPEM = deref(rec.OCSPCACertificates)
	return role, nil
}

// authRoleTypeFields are the fields of a role that belong to one method
// type. Which ones are null is decided by the type of the method, not by
// what the server sent: Vault leaves out an empty setting (an approle role
// without secret_id_bound_cidrs has no such key), and that is an empty
// value, never "a role of another type".
func authRoleTypeFields(methodType string, rec *connection.AuthRole) map[string]*llx.RawData {
	approle := methodType == "approle"
	cert := methodType == "cert"
	kubernetes := methodType == "kubernetes"
	jwt := methodType == "jwt" || methodType == "oidc"
	token := methodType == "token"
	res := map[string]*llx.RawData{
		"allowedPolicies":               llx.NilData,
		"allowedPoliciesGlob":           llx.NilData,
		"disallowedPolicies":            llx.NilData,
		"disallowedPoliciesGlob":        llx.NilData,
		"allowedEntityAliases":          llx.NilData,
		"orphan":                        llx.NilData,
		"renewable":                     llx.NilData,
		"bindSecretId":                  llx.NilData,
		"secretIdTtlSeconds":            llx.NilData,
		"secretIdNumUses":               llx.NilData,
		"secretIdBoundCidrs":            llx.NilData,
		"boundServiceAccountNames":      llx.NilData,
		"boundServiceAccountNamespaces": llx.NilData,
		"roleType":                      llx.NilData,
		"boundAudiences":                llx.NilData,
		"boundSubject":                  llx.NilData,
		"boundClaims":                   llx.NilData,
		"userClaim":                     llx.NilData,
		"allowedRedirectUris":           llx.NilData,
		"allowedCommonNames":            llx.NilData,
		"ocspEnabled":                   llx.NilData,
	}
	switch {
	case approle:
		// bind_secret_id defaults to true; a server that leaves it out keeps
		// the default.
		res["bindSecretId"] = llx.BoolData(rec.BindSecretID == nil || *rec.BindSecretID)
		res["secretIdTtlSeconds"] = llx.IntData(int64(deref(rec.SecretIDTTL)))
		res["secretIdNumUses"] = llx.IntData(deref(rec.SecretIDNumUses))
		res["secretIdBoundCidrs"] = stringListData(rec.SecretIDBoundCIDRs)
	case cert:
		res["allowedCommonNames"] = stringListData(rec.AllowedCommonNames)
		res["ocspEnabled"] = llx.BoolData(deref(rec.OCSPEnabled))
	case kubernetes:
		res["boundServiceAccountNames"] = stringListData(rec.BoundServiceAccountNames)
		res["boundServiceAccountNamespaces"] = stringListData(rec.BoundServiceAccountNamespaces)
	case jwt:
		res["roleType"] = llx.StringData(deref(rec.RoleType))
		res["boundAudiences"] = stringListData(rec.BoundAudiences)
		res["boundSubject"] = llx.StringData(deref(rec.BoundSubject))
		claims := rec.BoundClaims
		if claims == nil {
			claims = map[string]any{}
		}
		res["boundClaims"] = llx.DictData(claims)
		res["userClaim"] = llx.StringData(deref(rec.UserClaim))
		res["allowedRedirectUris"] = stringListData(rec.AllowedRedirectURIs)
	case token:
		res["allowedPolicies"] = stringListData(rec.AllowedPolicies)
		res["allowedPoliciesGlob"] = stringListData(rec.AllowedPoliciesGlob)
		res["disallowedPolicies"] = stringListData(rec.DisallowedPolicies)
		res["disallowedPoliciesGlob"] = stringListData(rec.DisallowedPoliciesGlob)
		res["allowedEntityAliases"] = stringListData(rec.AllowedEntityAliases)
		res["orphan"] = llx.BoolData(deref(rec.Orphan))
		// renewable defaults to true; a server that leaves it out keeps the
		// default.
		res["renewable"] = llx.BoolData(rec.Renewable == nil || *rec.Renewable)
	}
	return res
}

// deref is the value of p, or the zero value when the server did not send it.
func deref[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}

// stringListData is a list of strings; one the server did not send is empty.
func stringListData(values *[]string) *llx.RawData {
	return llx.ArrayData(stringList(deref(values)), types.String)
}

type mqlVaultAuthMethodRoleInternal struct {
	methodPath     string
	methodType     string
	certificatePEM string
	ocspCAPEM      string
}

func (r *mqlVaultAuthMethodRole) trustedCertificates() ([]any, error) {
	if r.methodType != "cert" {
		r.TrustedCertificates.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return certificateResources(r.MqlRuntime, r.certificatePEM)
}

func (r *mqlVaultAuthMethodRole) ocspCaCertificates() ([]any, error) {
	if r.methodType != "cert" {
		r.OcspCaCertificates.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return certificateResources(r.MqlRuntime, r.ocspCAPEM)
}

func initVaultAuthMethodRole(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return nil, nil, errNotStandalone("vault.authMethod.role", "authMethods { roles }")
}

func (r *mqlVaultAuthMethodRole) authMethod() (*mqlVaultAuthMethod, error) {
	methods, err := vaultConnection(r.MqlRuntime).AuthMethods()
	if err != nil {
		return nil, err
	}
	for i := range methods {
		if methods[i].Path == r.methodPath {
			return newAuthMethod(r.MqlRuntime, &methods[i])
		}
	}
	return nil, fmt.Errorf("vault.authMethod with path %q not found", r.methodPath)
}

func (r *mqlVaultAuthMethodRole) policies() ([]any, error) {
	names, err := vaultConnection(r.MqlRuntime).PolicyNames()
	if err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(names))
	for _, n := range names {
		known[n] = true
	}
	res := []any{}
	for _, p := range r.TokenPolicies.Data {
		name, _ := p.(string)
		if !known[name] {
			continue
		}
		policy, err := newPolicy(r.MqlRuntime, name)
		if err != nil {
			return nil, err
		}
		res = append(res, policy)
	}
	return res, nil
}

// authConfig is the configuration of a kubernetes, jwt or oidc method. ok
// is false for a method of another type and for a method that was never
// configured, whose fields are null.
func (r *mqlVaultAuthMethod) authConfig(types ...string) (*connection.AuthConfig, bool, error) {
	match := false
	for _, t := range types {
		if r.Type.Data == t {
			match = true
		}
	}
	if !match || !connection.AuthConfigTypes[r.Type.Data] {
		return nil, false, nil
	}
	c, err := r.config.get(func() (*connection.AuthConfig, error) {
		return vaultClient(r.MqlRuntime).AuthConfig(context.Background(), r.Path.Data)
	})
	return c, err == nil && c != nil, err
}

func (r *mqlVaultAuthMethod) kubernetesHost() (string, error) {
	c, ok, err := r.authConfig("kubernetes")
	if !ok {
		r.KubernetesHost.State = plugin.StateIsSet | plugin.StateIsNull
		return "", err
	}
	return c.KubernetesHost, nil
}

func (r *mqlVaultAuthMethod) kubernetesIssuer() (string, error) {
	c, ok, err := r.authConfig("kubernetes")
	if !ok {
		r.KubernetesIssuer.State = plugin.StateIsSet | plugin.StateIsNull
		return "", err
	}
	return c.Issuer, nil
}

func (r *mqlVaultAuthMethod) kubernetesIssuerValidationDisabled() (bool, error) {
	c, ok, err := r.authConfig("kubernetes")
	if !ok {
		r.KubernetesIssuerValidationDisabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, err
	}
	return c.DisableISSValidation, nil
}

func (r *mqlVaultAuthMethod) jwtBoundIssuer() (string, error) {
	c, ok, err := r.authConfig("jwt", "oidc")
	if !ok {
		r.JwtBoundIssuer.State = plugin.StateIsSet | plugin.StateIsNull
		return "", err
	}
	return c.BoundIssuer, nil
}

func (r *mqlVaultAuthMethod) jwtJwksUrl() (string, error) {
	c, ok, err := r.authConfig("jwt", "oidc")
	if !ok {
		r.JwtJwksUrl.State = plugin.StateIsSet | plugin.StateIsNull
		return "", err
	}
	return c.JWKSURL, nil
}

func (r *mqlVaultAuthMethod) jwtOidcDiscoveryUrl() (string, error) {
	c, ok, err := r.authConfig("jwt", "oidc")
	if !ok {
		r.JwtOidcDiscoveryUrl.State = plugin.StateIsSet | plugin.StateIsNull
		return "", err
	}
	return c.OIDCDiscoveryURL, nil
}

func (r *mqlVaultAuthMethod) jwtValidationPublicKeys() (int64, error) {
	c, ok, err := r.authConfig("jwt", "oidc")
	if !ok {
		r.JwtValidationPublicKeys.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, err
	}
	return int64(len(c.JWTValidationPubkeys)), nil
}

func (r *mqlVaultAuthMethod) jwtSupportedAlgorithms() ([]any, error) {
	c, ok, err := r.authConfig("jwt", "oidc")
	if !ok {
		r.JwtSupportedAlgorithms.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, err
	}
	return stringList(c.JWTSupportedAlgs), nil
}

func (r *mqlVaultAuthMethod) jwtDefaultRole() (string, error) {
	c, ok, err := r.authConfig("jwt", "oidc")
	if !ok {
		r.JwtDefaultRole.State = plugin.StateIsSet | plugin.StateIsNull
		return "", err
	}
	return c.DefaultRole, nil
}

func (r *mqlVaultAuthMethod) kubernetesCaCertificates() ([]any, error) {
	c, ok, err := r.authConfig("kubernetes")
	if !ok {
		r.KubernetesCaCertificates.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, err
	}
	return certificateResources(r.MqlRuntime, c.KubernetesCACert)
}

func (r *mqlVaultAuthMethod) jwtJwksCaCertificates() ([]any, error) {
	c, ok, err := r.authConfig("jwt", "oidc")
	if !ok {
		r.JwtJwksCaCertificates.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, err
	}
	return certificateResources(r.MqlRuntime, strings.Join(c.JWKSCAPEMs(), "\n"))
}

func (r *mqlVaultAuthMethod) jwtOidcDiscoveryCaCertificates() ([]any, error) {
	c, ok, err := r.authConfig("jwt", "oidc")
	if !ok {
		r.JwtOidcDiscoveryCaCertificates.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, err
	}
	return certificateResources(r.MqlRuntime, c.OIDCDiscoveryCAPEM)
}
