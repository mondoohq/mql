// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	consulapi "github.com/hashicorp/consul/api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// authMethodConfigKeys lists the auth method configuration keys that carry no
// secret. The configuration is free-form per method type and holds client
// secrets (OIDCClientSecret) and service account tokens (ServiceAccountJWT)
// next to the settings worth auditing, so it is filtered by an allowlist: a key
// a future Consul release adds stays hidden until somebody decides it is safe.
var authMethodConfigKeys = []string{
	// kubernetes
	"Host",
	"MapNamespaces",
	"ConsulNamespacePrefix",
	"ConsulNamespaceSuffix",
	// jwt and oidc
	"OIDCDiscoveryURL",
	"OIDCClientID",
	"BoundIssuer",
	"BoundAudiences",
	"AllowedRedirectURIs",
	"OIDCScopes",
	"JWKSURL",
	"JWTSupportedAlgs",
	"ClaimMappings",
	"ListClaimMappings",
	// aws-iam
	"BoundIAMPrincipalARNs",
	"EnableIAMEntityDetails",
}

// mqlConsulAclAuthMethodInternal carries the ACL system the method resolves its
// binding rules against.
type mqlConsulAclAuthMethodInternal struct {
	cachedSystem *mqlConsulAcl
}

// mqlConsulAclBindingRuleInternal carries the cache key of the auth method the
// rule was listed with, plus the ACL system it resolves against.
type mqlConsulAclBindingRuleInternal struct {
	cachedSystem        *mqlConsulAcl
	cachedAuthMethodKey string
}

// filterAuthMethodConfig keeps only the allowlisted keys of an auth method
// configuration.
func filterAuthMethodConfig(config map[string]any) map[string]any {
	res := map[string]any{}
	for _, key := range authMethodConfigKeys {
		if value, ok := config[key]; ok && value != nil {
			res[key] = value
		}
	}
	return res
}

// authMethodID builds the cache key of an auth method. Names are unique per
// namespace and partition, so both are part of the key.
func authMethodID(partition, namespace, name string) string {
	return strings.Join([]string{
		url.PathEscape(partition),
		url.PathEscape(namespace),
		url.PathEscape(name),
	}, "/")
}

// durationSeconds renders a duration as whole seconds.
func durationSeconds(d time.Duration) int64 {
	return int64(d / time.Second)
}

func (r *mqlConsulAcl) authMethods() ([]any, error) {
	list, _, err := r.fetchAuthMethods()
	return list, err
}

// fetchAuthMethods reads the auth method inventory once and indexes it by cache
// key, so tokens and binding rules resolve their auth method without a call
// each.
func (r *mqlConsulAcl) fetchAuthMethods() ([]any, map[string]*mqlConsulAclAuthMethod, error) {
	if err := r.authMethodOnce.Do(func() {
		r.authMethodList = []any{}
		r.authMethodByName = map[string]*mqlConsulAclAuthMethod{}

		enabled, err := r.aclEnabled()
		if err != nil {
			r.authMethodErr = err
			return
		}
		if !enabled {
			return
		}

		client, err := consulClient(r.MqlRuntime)
		if err != nil {
			r.authMethodErr = err
			return
		}
		scopes, err := partitionScopes(r.MqlRuntime)
		if err != nil {
			r.authMethodErr = err
			return
		}

		for _, scope := range scopes {
			entries, _, err := client.ACL().AuthMethodList(scope.queryOptions(true))
			if err != nil {
				if isACLSystemDisabled(err) {
					return
				}
				r.authMethodErr = classifyError(err, "acl:read")
				return
			}

			for _, entry := range entries {
				if entry == nil {
					continue
				}
				method, err := r.newAuthMethod(entry)
				if err != nil {
					r.authMethodErr = err
					return
				}
				r.authMethodList = append(r.authMethodList, method)
				r.authMethodByName[authMethodID(entry.Partition, entry.Namespace, entry.Name)] = method
			}
		}
	}, &r.authMethodErr); err != nil {
		return nil, nil, err
	}
	return r.authMethodList, r.authMethodByName, nil
}

func (r *mqlConsulAcl) newAuthMethod(entry *consulapi.ACLAuthMethodListEntry) (*mqlConsulAclAuthMethod, error) {
	res, err := CreateResource(r.MqlRuntime, "consul.acl.authMethod", map[string]*llx.RawData{
		"__id":               llx.StringData(authMethodID(entry.Partition, entry.Namespace, entry.Name)),
		"name":               llx.StringData(entry.Name),
		"type":               llx.StringData(entry.Type),
		"displayName":        llx.StringData(entry.DisplayName),
		"description":        llx.StringData(entry.Description),
		"maxTokenTtlSeconds": llx.IntData(durationSeconds(entry.MaxTokenTTL)),
		"tokenLocality":      llx.StringData(entry.TokenLocality),
		"namespace":          llx.StringData(entry.Namespace),
		"partition":          llx.StringData(entry.Partition),
	})
	if err != nil {
		return nil, err
	}
	method := res.(*mqlConsulAclAuthMethod)
	method.cachedSystem = r
	return method, nil
}

// resolveAuthMethod finds an auth method by cache key in the cached inventory.
// An empty key, or a method no longer in the inventory, resolves to nil.
func resolveAuthMethod(system *mqlConsulAcl, key string) (*mqlConsulAclAuthMethod, error) {
	if key == "" {
		return nil, nil
	}
	if system == nil {
		return nil, errNoAclSystem
	}
	_, byKey, err := system.fetchAuthMethods()
	if err != nil {
		return nil, err
	}
	return byKey[key], nil
}

func initConsulAclAuthMethod(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	name, ok := stringArg(args, "name")
	if !ok {
		return nil, nil, errors.New("consul.acl.authMethod requires a name")
	}
	system, err := consulAclSystem(runtime)
	if err != nil {
		return nil, nil, err
	}
	list, _, err := system.fetchAuthMethods()
	if err != nil {
		return nil, nil, err
	}
	var match []*mqlConsulAclAuthMethod
	for _, item := range list {
		method := item.(*mqlConsulAclAuthMethod)
		if method.Name.Data == name {
			match = append(match, method)
		}
	}
	switch len(match) {
	case 0:
		return nil, nil, fmt.Errorf("consul.acl.authMethod with name %q not found", name)
	case 1:
		return nil, match[0], nil
	default:
		return nil, nil, fmt.Errorf("consul.acl.authMethod with name %q exists in several namespaces", name)
	}
}

func (r *mqlConsulAclAuthMethod) config() (map[string]any, error) {
	client, err := consulClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	// The list endpoint leaves the configuration out, so it is read per method,
	// and only when asked for.
	method, _, err := client.ACL().AuthMethodRead(r.Name.Data, &consulapi.QueryOptions{
		Namespace: r.Namespace.Data,
		Partition: r.Partition.Data,
	})
	if err != nil {
		if isNotFound(err) {
			r.Config.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, classifyError(err, "acl:read")
	}
	if method == nil {
		r.Config.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return filterAuthMethodConfig(method.Config), nil
}

func (r *mqlConsulAclAuthMethod) bindingRules() ([]any, error) {
	if r.cachedSystem == nil {
		return nil, errNoAclSystem
	}
	all, err := r.cachedSystem.fetchBindingRules()
	if err != nil {
		return nil, err
	}
	key := authMethodID(r.Partition.Data, r.Namespace.Data, r.Name.Data)
	res := []any{}
	for _, item := range all {
		rule := item.(*mqlConsulAclBindingRule)
		if rule.cachedAuthMethodKey == key {
			res = append(res, rule)
		}
	}
	return res, nil
}

func (r *mqlConsulAcl) bindingRules() ([]any, error) {
	return r.fetchBindingRules()
}

// fetchBindingRules reads every binding rule once. An empty method name asks
// the agent for the rules of all auth methods.
func (r *mqlConsulAcl) fetchBindingRules() ([]any, error) {
	if err := r.bindingRuleOnce.Do(func() {
		r.bindingRuleList = []any{}

		enabled, err := r.aclEnabled()
		if err != nil {
			r.bindingRuleErr = err
			return
		}
		if !enabled {
			return
		}

		client, err := consulClient(r.MqlRuntime)
		if err != nil {
			r.bindingRuleErr = err
			return
		}
		scopes, err := partitionScopes(r.MqlRuntime)
		if err != nil {
			r.bindingRuleErr = err
			return
		}

		for _, scope := range scopes {
			entries, _, err := client.ACL().BindingRuleList("", scope.queryOptions(true))
			if err != nil {
				if isACLSystemDisabled(err) {
					return
				}
				r.bindingRuleErr = classifyError(err, "acl:read")
				return
			}

			for _, entry := range entries {
				if entry == nil {
					continue
				}
				rule, err := r.newBindingRule(entry)
				if err != nil {
					r.bindingRuleErr = err
					return
				}
				r.bindingRuleList = append(r.bindingRuleList, rule)
			}
		}
	}, &r.bindingRuleErr); err != nil {
		return nil, err
	}
	return r.bindingRuleList, nil
}

// bindVarsDict renders the variables of a templated-policy binding. Absent
// variables render as an empty object so every rule has the same shape.
func bindVarsDict(vars *consulapi.ACLTemplatedPolicyVariables) map[string]any {
	res := map[string]any{}
	if vars != nil && vars.Name != "" {
		res["name"] = vars.Name
	}
	return res
}

func (r *mqlConsulAcl) newBindingRule(entry *consulapi.ACLBindingRule) (*mqlConsulAclBindingRule, error) {
	res, err := CreateResource(r.MqlRuntime, "consul.acl.bindingRule", map[string]*llx.RawData{
		"__id":        llx.StringData(entry.ID),
		"id":          llx.StringData(entry.ID),
		"description": llx.StringData(entry.Description),
		"selector":    llx.StringData(entry.Selector),
		"bindType":    llx.StringData(string(entry.BindType)),
		"bindName":    llx.StringData(entry.BindName),
		"bindVars":    llx.DictData(bindVarsDict(entry.BindVars)),
		"namespace":   llx.StringData(entry.Namespace),
		"partition":   llx.StringData(entry.Partition),
	})
	if err != nil {
		return nil, err
	}
	rule := res.(*mqlConsulAclBindingRule)
	rule.cachedSystem = r
	rule.cachedAuthMethodKey = authMethodID(entry.Partition, entry.Namespace, entry.AuthMethod)
	return rule, nil
}

func (r *mqlConsulAclBindingRule) authMethod() (*mqlConsulAclAuthMethod, error) {
	method, err := resolveAuthMethod(r.cachedSystem, r.cachedAuthMethodKey)
	if err != nil {
		return nil, err
	}
	if method == nil {
		r.AuthMethod.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return method, nil
}
