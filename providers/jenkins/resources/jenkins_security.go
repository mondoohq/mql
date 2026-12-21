// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/jenkins/connection"
	"go.mondoo.com/mql/types"
	"go.yaml.in/yaml/v3"
)

// initJenkinsSecurity assembles the controller-wide security posture
// singleton from a single deep fetch against the Jenkins root API tree. It is
// queried directly as `jenkins.security`.
func initJenkinsSecurity(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}

	conn := runtime.Connection.(*connection.JenkinsConnection)

	// Pointers so that a field the controller does not export stays null: a
	// Jenkins tree query drops what it cannot answer instead of failing, and
	// a value type would report that silence as a real setting.
	var resp struct {
		UseSecurity    *bool  `json:"useSecurity"`
		UseCrumbs      *bool  `json:"useCrumbs"`
		SlaveAgentPort *int64 `json:"slaveAgentPort"`
	}

	err := conn.GetJSON(context.Background(), "/", &resp, map[string]string{
		"tree": "useSecurity,useCrumbs,slaveAgentPort",
	})
	if err != nil {
		return nil, nil, err
	}

	args["__id"] = llx.StringData(conn.BaseUrl() + "/security")
	args["securityEnabled"] = llx.BoolDataPtr(resp.UseSecurity)
	args["csrfProtectionEnabled"] = llx.BoolDataPtr(resp.UseCrumbs)
	// Jenkins still exports the inbound agent port under its old name.
	args["agentPort"] = llx.IntDataPtr(resp.SlaveAgentPort)

	return args, nil, nil
}

// securityConfig is the part of the Configuration as Code export that the
// security fields read. The export names each configured object by its
// symbol, either as a bare string ("loggedInUsersCanDoAnything") or as a
// mapping with one key holding the object's attributes
// ({"globalMatrix": {"entries": ...}}).
type securityConfig struct {
	securityRealm         string
	realmAttrs            map[string]any
	authorizationStrategy string
	strategyAttrs         map[string]any
	markupFormatter       string

	legacyApiTokenCreationEnabled       *bool
	legacyApiTokenOnUserCreationEnabled *bool
	apiTokenUsageStatisticsEnabled      *bool
}

// permissionGrant is the controller-wide permissions of one principal.
type permissionGrant struct {
	principal     string
	principalType string
	permissions   []string
}

// parseSecurityConfig reads the security settings out of a Configuration as
// Code export.
func parseSecurityConfig(data []byte) (*securityConfig, error) {
	var doc struct {
		Jenkins struct {
			SecurityRealm         any `yaml:"securityRealm"`
			AuthorizationStrategy any `yaml:"authorizationStrategy"`
			MarkupFormatter       any `yaml:"markupFormatter"`
		} `yaml:"jenkins"`
		Security struct {
			APIToken struct {
				CreationOfLegacyTokenEnabled     *bool `yaml:"creationOfLegacyTokenEnabled"`
				TokenGenerationOnCreationEnabled *bool `yaml:"tokenGenerationOnCreationEnabled"`
				UsageStatisticsEnabled           *bool `yaml:"usageStatisticsEnabled"`
			} `yaml:"apiToken"`
		} `yaml:"security"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("cannot decode the Configuration as Code export of Jenkins: %w", err))
	}
	// Every export carries the top-level jenkins key. Without it the answer
	// was not an export (a login page of a proxy, for example).
	var top map[string]any
	if err := yaml.Unmarshal(data, &top); err != nil || top["jenkins"] == nil {
		return nil, llx.MalformedData(errors.New("the answer of Jenkins is not a Configuration as Code export"))
	}

	cfg := &securityConfig{
		legacyApiTokenCreationEnabled:       doc.Security.APIToken.CreationOfLegacyTokenEnabled,
		legacyApiTokenOnUserCreationEnabled: doc.Security.APIToken.TokenGenerationOnCreationEnabled,
		apiTokenUsageStatisticsEnabled:      doc.Security.APIToken.UsageStatisticsEnabled,
	}
	cfg.securityRealm, cfg.realmAttrs = describable(doc.Jenkins.SecurityRealm)
	cfg.authorizationStrategy, cfg.strategyAttrs = describable(doc.Jenkins.AuthorizationStrategy)
	cfg.markupFormatter, _ = describable(doc.Jenkins.MarkupFormatter)

	// The export leaves out a setting that has Jenkins' default value.
	// Measured on 2.580.3: a controller without security has neither key,
	// and the default realm and strategy are "no realm" and "anyone can do
	// anything".
	if doc.Jenkins.SecurityRealm == nil {
		cfg.securityRealm = "none"
	}
	if doc.Jenkins.AuthorizationStrategy == nil {
		cfg.authorizationStrategy = "unsecured"
	}
	return cfg, nil
}

// describable splits a configured object of the export into its symbol and
// its attributes.
func describable(v any) (string, map[string]any) {
	switch x := v.(type) {
	case string:
		return x, nil
	case map[string]any:
		if len(x) != 1 {
			return "", nil
		}
		for k, attrs := range x {
			m, _ := attrs.(map[string]any)
			return k, m
		}
	}
	return "", nil
}

// signupEnabled is the allowsSignup setting of the controller's own user
// database, nil for any other realm.
func (c *securityConfig) signupEnabled() *bool {
	if c.securityRealm != "local" {
		return nil
	}
	b, ok := c.realmAttrs["allowsSignup"].(bool)
	if !ok {
		return nil
	}
	return &b
}

// unsafeHtmlAllowed tells whether the markup formatter renders HTML without
// sanitizing it, nil for a formatter this does not know.
func (c *securityConfig) unsafeHtmlAllowed() *bool {
	var allowed bool
	switch c.markupFormatter {
	case "plainText", "rawHtml":
		allowed = false
	case "unsafe":
		allowed = true
	default:
		return nil
	}
	return &allowed
}

// permissionGrants returns the controller-wide permissions the authorization
// strategy grants, sorted by principal. ok is false when the grants cannot
// be read from the configuration.
func (c *securityConfig) permissionGrants() (grants []permissionGrant, ok bool) {
	acc := grantSet{}
	switch c.authorizationStrategy {
	case "unsecured":
		acc.add("user", "anonymous", "Overall/Administer")
	case "loggedInUsersCanDoAnything":
		acc.add("group", "authenticated", "Overall/Administer")
		// Measured on 2.580.3: the export leaves out allowAnonymousRead
		// when it is true, its default.
		if allow, set := c.strategyAttrs["allowAnonymousRead"].(bool); !set || allow {
			acc.add("user", "anonymous", "Overall/Read")
		}
	case "globalMatrix", "projectMatrix":
		addMatrixEntries(acc, c.strategyAttrs)
	case "roleBased":
		addGlobalRoles(acc, c.strategyAttrs)
	default:
		return nil, false
	}
	return acc.sorted(), true
}

// addMatrixEntries reads the entries of a matrix strategy. Current versions
// of the Matrix Authorization Strategy plugin export
// entries: [{user: {name, permissions}}, {group: ...}, {userOrGroup: ...}];
// older ones exported permissions: ["USER:Overall/Read:alice", ...], where
// the type prefix is optional.
func addMatrixEntries(acc grantSet, attrs map[string]any) {
	for _, e := range asList(attrs["entries"]) {
		kind, entry := describable(e)
		principalType, known := matrixPrincipalTypes[kind]
		if !known {
			continue
		}
		name, _ := entry["name"].(string)
		if name == "" {
			continue
		}
		for _, p := range asStrings(entry["permissions"]) {
			acc.add(principalType, name, p)
		}
	}
	for _, p := range asStrings(attrs["permissions"]) {
		principalType := "userOrGroup"
		for prefix, t := range legacyMatrixPrefixes {
			if strings.HasPrefix(p, prefix) {
				principalType = t
				p = strings.TrimPrefix(p, prefix)
				break
			}
		}
		perm, name, found := strings.Cut(p, ":")
		if !found || perm == "" || name == "" {
			continue
		}
		acc.add(principalType, name, perm)
	}
}

var matrixPrincipalTypes = map[string]string{
	"user":        "user",
	"group":       "group",
	"userOrGroup": "userOrGroup",
}

var legacyMatrixPrefixes = map[string]string{
	"USER:":   "user",
	"GROUP:":  "group",
	"EITHER:": "userOrGroup",
}

// addGlobalRoles reads the global roles of the Role-based Authorization
// Strategy plugin. A role lists its principals as
// entries: [{user: alice}, {group: ops}, {either: bob}], or in older
// versions as assignments: [alice], which does not say whether a name is a
// user or a group.
func addGlobalRoles(acc grantSet, attrs map[string]any) {
	roles, _ := attrs["roles"].(map[string]any)
	for _, r := range asList(roles["global"]) {
		role, _ := r.(map[string]any)
		perms := asStrings(role["permissions"])
		for _, e := range asList(role["entries"]) {
			entry, _ := e.(map[string]any)
			for kind, principalType := range rolePrincipalTypes {
				if name, ok := entry[kind].(string); ok && name != "" {
					for _, p := range perms {
						acc.add(principalType, name, p)
					}
				}
			}
		}
		for _, name := range asStrings(role["assignments"]) {
			for _, p := range perms {
				acc.add("userOrGroup", name, p)
			}
		}
	}
}

var rolePrincipalTypes = map[string]string{
	"user":   "user",
	"group":  "group",
	"either": "userOrGroup",
}

// grantSet collects permissions by principal type and name.
type grantSet map[[2]string]map[string]struct{}

func (g grantSet) add(principalType string, name string, permission string) {
	key := [2]string{principalType, name}
	if g[key] == nil {
		g[key] = map[string]struct{}{}
	}
	g[key][permission] = struct{}{}
}

func (g grantSet) sorted() []permissionGrant {
	res := make([]permissionGrant, 0, len(g))
	for key, perms := range g {
		grant := permissionGrant{principalType: key[0], principal: key[1]}
		for p := range perms {
			grant.permissions = append(grant.permissions, p)
		}
		sort.Strings(grant.permissions)
		res = append(res, grant)
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].principal != res[j].principal {
			return res[i].principal < res[j].principal
		}
		return res[i].principalType < res[j].principalType
	})
	return res
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func asStrings(v any) []string {
	var res []string
	for _, x := range asList(v) {
		if s, ok := x.(string); ok && s != "" {
			res = append(res, s)
		}
	}
	return res
}

type mqlJenkinsSecurityInternal struct {
	configLock sync.Mutex
	config     *securityConfig
	configErr  error
	configRead bool
}

// securityConfig reads and parses the configuration export once for all the
// fields that come from it.
func (r *mqlJenkinsSecurity) securityConfig() (*securityConfig, error) {
	r.configLock.Lock()
	defer r.configLock.Unlock()
	if r.configRead {
		return r.config, r.configErr
	}
	conn := r.MqlRuntime.Connection.(*connection.JenkinsConnection)
	data, err := conn.ExportedConfiguration(context.Background())
	if err == nil {
		r.config, r.configErr = parseSecurityConfig(data)
	} else {
		r.configErr = err
	}
	r.configRead = true
	return r.config, r.configErr
}

func (r *mqlJenkinsSecurity) anonymousReadAllowed() (bool, error) {
	conn := r.MqlRuntime.Connection.(*connection.JenkinsConnection)
	return conn.AnonymousReadAllowed(context.Background())
}

func (r *mqlJenkinsSecurity) securityRealm() (string, error) {
	cfg, err := r.securityConfig()
	if err != nil {
		return "", err
	}
	if cfg.securityRealm == "" {
		r.SecurityRealm.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return cfg.securityRealm, nil
}

func (r *mqlJenkinsSecurity) signupEnabled() (bool, error) {
	cfg, err := r.securityConfig()
	if err != nil {
		return false, err
	}
	return r.boolOrNull(&r.SignupEnabled, cfg.signupEnabled())
}

func (r *mqlJenkinsSecurity) authorizationStrategy() (string, error) {
	cfg, err := r.securityConfig()
	if err != nil {
		return "", err
	}
	if cfg.authorizationStrategy == "" {
		r.AuthorizationStrategy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return cfg.authorizationStrategy, nil
}

func (r *mqlJenkinsSecurity) permissionGrants() ([]any, error) {
	cfg, err := r.securityConfig()
	if err != nil {
		return nil, err
	}
	grants, ok := cfg.permissionGrants()
	if !ok {
		r.PermissionGrants.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := r.MqlRuntime.Connection.(*connection.JenkinsConnection)
	res := make([]any, 0, len(grants))
	for _, g := range grants {
		perms := make([]any, 0, len(g.permissions))
		for _, p := range g.permissions {
			perms = append(perms, p)
		}
		grant, err := CreateResource(r.MqlRuntime, "jenkins.security.permissionGrant", map[string]*llx.RawData{
			"__id":          llx.StringData(conn.BaseUrl() + "/security/grant/" + g.principalType + "/" + g.principal),
			"principal":     llx.StringData(g.principal),
			"principalType": llx.StringData(g.principalType),
			"permissions":   llx.ArrayData(perms, types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, grant)
	}
	return res, nil
}

func (r *mqlJenkinsSecurity) markupFormatter() (string, error) {
	cfg, err := r.securityConfig()
	if err != nil {
		return "", err
	}
	if cfg.markupFormatter == "" {
		r.MarkupFormatter.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return cfg.markupFormatter, nil
}

func (r *mqlJenkinsSecurity) unsafeHtmlAllowed() (bool, error) {
	cfg, err := r.securityConfig()
	if err != nil {
		return false, err
	}
	return r.boolOrNull(&r.UnsafeHtmlAllowed, cfg.unsafeHtmlAllowed())
}

func (r *mqlJenkinsSecurity) legacyApiTokenCreationEnabled() (bool, error) {
	cfg, err := r.securityConfig()
	if err != nil {
		return false, err
	}
	return r.boolOrNull(&r.LegacyApiTokenCreationEnabled, cfg.legacyApiTokenCreationEnabled)
}

func (r *mqlJenkinsSecurity) legacyApiTokenOnUserCreationEnabled() (bool, error) {
	cfg, err := r.securityConfig()
	if err != nil {
		return false, err
	}
	return r.boolOrNull(&r.LegacyApiTokenOnUserCreationEnabled, cfg.legacyApiTokenOnUserCreationEnabled)
}

func (r *mqlJenkinsSecurity) apiTokenUsageStatisticsEnabled() (bool, error) {
	cfg, err := r.securityConfig()
	if err != nil {
		return false, err
	}
	return r.boolOrNull(&r.ApiTokenUsageStatisticsEnabled, cfg.apiTokenUsageStatisticsEnabled)
}

// boolOrNull returns *v, or marks field as null when v is nil.
func (r *mqlJenkinsSecurity) boolOrNull(field *plugin.TValue[bool], v *bool) (bool, error) {
	if v == nil {
		*field = plugin.TValue[bool]{State: plugin.StateIsSet | plugin.StateIsNull}
		return false, nil
	}
	return *v, nil
}
