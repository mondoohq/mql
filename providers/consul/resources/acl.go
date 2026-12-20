// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	consulapi "github.com/hashicorp/consul/api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
)

const (
	// anonymousTokenAccessorID is the reserved accessor of the token every
	// request without a token of its own resolves to.
	anonymousTokenAccessorID = "00000000-0000-0000-0000-000000000002"

	// globalManagementPolicyID is the reserved identifier of the built-in
	// policy granting read and write on every Consul feature. Matching on it
	// as well as on the name means renaming the policy does not hide it.
	globalManagementPolicyID = "00000000-0000-0000-0000-000000000001"

	// globalManagementPolicyName is the name that same policy ships under.
	globalManagementPolicyName = "global-management"

	// aclPolicyDeny is the default policy value that denies an unmatched
	// request.
	aclPolicyDeny = "deny"

	// defaultNamespace is the namespace every Consul Enterprise partition
	// starts with. Policies in it may be linked from tokens and roles in any
	// namespace of the partition.
	defaultNamespace = "default"
)

// aclScopeKey is the namespace and partition an ACL object lives in, which is
// what a link carrying only a name is resolved within.
type aclScopeKey struct {
	partition string
	namespace string
}

// aclNameKey identifies an ACL object by name. Names are unique per namespace
// and partition, so both are part of the key.
func aclNameKey(scope aclScopeKey, name string) string {
	return strings.Join([]string{
		url.PathEscape(scope.partition),
		url.PathEscape(scope.namespace),
		url.PathEscape(name),
	}, "/")
}

// aclObjectID builds the cache key of a policy or role. The identifier Consul
// assigns is unique in the datacenter; a link carrying only a name falls back
// to the scoped name, so two such links never share the empty key and report
// each other's values.
func aclObjectID(id string, scope aclScopeKey, name string) string {
	if id != "" {
		return id
	}
	return "name:" + aclNameKey(scope, name)
}

// matchLink finds the object a grant link points at, by identifier first and
// then by name, because a link created by name carries no identifier until the
// server fills it in.
func matchLink[T any](byID, byName map[string]T, scope aclScopeKey, link *consulapi.ACLLink) (T, bool) {
	var zero T
	if link == nil {
		return zero, false
	}
	if link.ID != "" {
		if v, ok := byID[link.ID]; ok {
			return v, true
		}
	}
	if link.Name != "" {
		return lookupByScopedName(byName, scope, link.Name)
	}
	return zero, false
}

// lookupByScopedName finds an object by name in the scope of the object that
// links to it, then in the default namespace of the same partition, where
// Consul Enterprise keeps the objects every namespace may link.
func lookupByScopedName[T any](byName map[string]T, scope aclScopeKey, name string) (T, bool) {
	if v, ok := byName[aclNameKey(scope, name)]; ok {
		return v, true
	}
	if scope.namespace != "" && scope.namespace != defaultNamespace {
		if v, ok := byName[aclNameKey(aclScopeKey{partition: scope.partition, namespace: defaultNamespace}, name)]; ok {
			return v, true
		}
	}
	var zero T
	return zero, false
}

// mqlConsulAclInternal caches the policy and role inventories. Tokens and
// roles resolve their grants against these, so a datacenter with many tokens
// costs one list call per kind rather than one lookup per link.
type mqlConsulAclInternal struct {
	policyOnce   loadOnce
	policyList   []any
	policyErr    error
	policyByID   map[string]*mqlConsulAclPolicy
	policyByName map[string]*mqlConsulAclPolicy

	roleOnce   loadOnce
	roleList   []any
	roleErr    error
	roleByID   map[string]*mqlConsulAclRole
	roleByName map[string]*mqlConsulAclRole

	authMethodOnce   loadOnce
	authMethodList   []any
	authMethodErr    error
	authMethodByName map[string]*mqlConsulAclAuthMethod

	bindingRuleOnce loadOnce
	bindingRuleList []any
	bindingRuleErr  error

	reverseMu sync.Mutex
	reverse   *aclReverseIndex
}

// aclReverseIndex answers which tokens and roles link a policy, and which
// tokens link a role. The links are stored on the tokens and roles, so the
// index is built once from the inventories rather than by walking every token
// for every policy asked about. Keys are the cache keys of the policy or role.
type aclReverseIndex struct {
	policyTokens map[string][]any
	policyRoles  map[string][]any
	roleTokens   map[string][]any
}

// mqlConsulAclTokenInternal carries the grant links the token was listed with,
// plus the ACL system they resolve against.
type mqlConsulAclTokenInternal struct {
	cachedSystem        *mqlConsulAcl
	cachedScope         aclScopeKey
	cachedAuthMethodKey string
	cachedPolicyLinks   []*consulapi.ACLLink
	cachedRoleLinks     []*consulapi.ACLLink
}

// mqlConsulAclRoleInternal carries the policy links the role was listed with,
// plus the ACL system they resolve against.
type mqlConsulAclRoleInternal struct {
	cachedSystem      *mqlConsulAcl
	cachedScope       aclScopeKey
	cachedPolicyLinks []*consulapi.ACLLink
}

// aclDefaultDeny reports whether an unmatched request is denied. A default
// policy of "deny" on an agent with its ACL system switched off denies nothing,
// so both halves have to hold.
func aclDefaultDeny(enabled bool, defaultPolicy string) bool {
	return enabled && strings.EqualFold(strings.TrimSpace(defaultPolicy), aclPolicyDeny)
}

// linksIncludeGlobalManagement reports whether one of the links names the
// built-in unrestricted policy, by reserved identifier or by name.
func linksIncludeGlobalManagement(links []*consulapi.ACLLink) bool {
	for _, link := range links {
		if link == nil {
			continue
		}
		if link.ID == globalManagementPolicyID || link.Name == globalManagementPolicyName {
			return true
		}
	}
	return false
}

// isGlobalManagementPolicy reports whether a policy is the built-in
// unrestricted one.
func isGlobalManagementPolicy(id, name string) bool {
	return id == globalManagementPolicyID || name == globalManagementPolicyName
}

// aclTokenRecord is the shape both the token list and a single token read are
// normalized into, so one mapping serves both and the derived predicates have
// one input type to be tested against.
type aclTokenRecord struct {
	AccessorID          string
	Description         string
	Namespace           string
	Partition           string
	AuthMethodNamespace string
	Local               bool
	AuthMethod          string
	ExpirationTime      *time.Time
	CreateTime          time.Time
	Policies            []*consulapi.ACLLink
	Roles               []*consulapi.ACLLink
	ServiceIdentities   []*consulapi.ACLServiceIdentity
	NodeIdentities      []*consulapi.ACLNodeIdentity
	TemplatedPolicies   []*consulapi.ACLTemplatedPolicy
}

// tokenRecordFromListEntry normalizes an entry of the token list. The secret
// half of the token is deliberately not carried across, even though the list
// endpoint returns it to a caller holding a management token.
func tokenRecordFromListEntry(entry *consulapi.ACLTokenListEntry) aclTokenRecord {
	if entry == nil {
		return aclTokenRecord{}
	}
	return aclTokenRecord{
		AccessorID:          entry.AccessorID,
		Description:         entry.Description,
		Namespace:           entry.Namespace,
		Partition:           entry.Partition,
		AuthMethodNamespace: entry.AuthMethodNamespace,
		Local:               entry.Local,
		AuthMethod:          entry.AuthMethod,
		ExpirationTime:      entry.ExpirationTime,
		CreateTime:          entry.CreateTime,
		Policies:            entry.Policies,
		Roles:               entry.Roles,
		ServiceIdentities:   entry.ServiceIdentities,
		NodeIdentities:      entry.NodeIdentities,
		TemplatedPolicies:   entry.TemplatedPolicies,
	}
}

// tokenRecordFromToken normalizes a single token read, dropping its secret for
// the same reason.
func tokenRecordFromToken(token *consulapi.ACLToken) aclTokenRecord {
	if token == nil {
		return aclTokenRecord{}
	}
	return aclTokenRecord{
		AccessorID:          token.AccessorID,
		Description:         token.Description,
		Namespace:           token.Namespace,
		Partition:           token.Partition,
		AuthMethodNamespace: token.AuthMethodNamespace,
		Local:               token.Local,
		AuthMethod:          token.AuthMethod,
		ExpirationTime:      token.ExpirationTime,
		CreateTime:          token.CreateTime,
		Policies:            token.Policies,
		Roles:               token.Roles,
		ServiceIdentities:   token.ServiceIdentities,
		NodeIdentities:      token.NodeIdentities,
		TemplatedPolicies:   token.TemplatedPolicies,
	}
}

// scope is the namespace and partition the token lives in.
func (r aclTokenRecord) scope() aclScopeKey {
	return aclScopeKey{partition: r.Partition, namespace: r.Namespace}
}

// authMethodKey is the cache key of the auth method that minted the token, or
// empty for a token created directly. The method may live in another namespace
// than the token, which the record names separately.
func (r aclTokenRecord) authMethodKey() string {
	if r.AuthMethod == "" {
		return ""
	}
	namespace := r.AuthMethodNamespace
	if namespace == "" {
		namespace = r.Namespace
	}
	return authMethodID(r.Partition, namespace, r.AuthMethod)
}

// hasGrants reports whether the token authorizes anything. A token with no
// grants still authenticates, but authorizes no request.
func (r aclTokenRecord) hasGrants() bool {
	return len(r.Policies) > 0 ||
		len(r.Roles) > 0 ||
		len(r.ServiceIdentities) > 0 ||
		len(r.NodeIdentities) > 0 ||
		len(r.TemplatedPolicies) > 0
}

// serviceIdentityDicts renders service identities for the schema. Nil entries
// are skipped rather than rendered as an identity with no service name.
func serviceIdentityDicts(identities []*consulapi.ACLServiceIdentity) []any {
	res := make([]any, 0, len(identities))
	for _, identity := range identities {
		if identity == nil {
			continue
		}
		res = append(res, map[string]any{
			"serviceName": identity.ServiceName,
			"datacenters": convert.SliceAnyToInterface(identity.Datacenters),
		})
	}
	return res
}

// nodeIdentityDicts renders node identities for the schema.
func nodeIdentityDicts(identities []*consulapi.ACLNodeIdentity) []any {
	res := make([]any, 0, len(identities))
	for _, identity := range identities {
		if identity == nil {
			continue
		}
		res = append(res, map[string]any{
			"nodeName":   identity.NodeName,
			"datacenter": identity.Datacenter,
		})
	}
	return res
}

// templatedPolicyDicts renders templated policies for the schema. The template
// variables block is optional, so it is rendered as an empty object rather than
// omitted, which keeps the shape the same for every entry.
func templatedPolicyDicts(policies []*consulapi.ACLTemplatedPolicy) []any {
	res := make([]any, 0, len(policies))
	for _, policy := range policies {
		if policy == nil {
			continue
		}
		variables := map[string]any{}
		if policy.TemplateVariables != nil {
			variables["name"] = policy.TemplateVariables.Name
		}
		res = append(res, map[string]any{
			"templateName":      policy.TemplateName,
			"templateVariables": variables,
			"datacenters":       convert.SliceAnyToInterface(policy.Datacenters),
		})
	}
	return res
}

// nullableTime renders a timestamp the API leaves at its zero value as null
// rather than as a date in year one.
func nullableTime(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	return &value
}

// aclEnabled reports whether the ACL system is switched on, surfacing the error
// if that could not be read. Treating an unread flag as "off" would turn a
// failure to reach the agent into an empty inventory, and every check written
// against that inventory would pass.
func (r *mqlConsulAcl) aclEnabled() (bool, error) {
	enabled := r.GetEnabled()
	if enabled.Error != nil {
		return false, enabled.Error
	}
	return enabled.Data, nil
}

func (r *mqlConsulAcl) tokens() ([]any, error) {
	enabled, err := r.aclEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		// The token endpoint does not exist on an agent with ACLs switched
		// off, so an empty inventory is a fact about the agent.
		return []any{}, nil
	}

	client, err := consulClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	scopes, err := partitionScopes(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	res := []any{}
	for _, scope := range scopes {
		entries, _, err := client.ACL().TokenList(scope.queryOptions(true))
		if err != nil {
			if isACLSystemDisabled(err) {
				return []any{}, nil
			}
			return nil, classifyError(err, "acl:read")
		}

		for _, entry := range entries {
			if entry == nil {
				continue
			}
			token, err := r.newToken(tokenRecordFromListEntry(entry))
			if err != nil {
				return nil, err
			}
			res = append(res, token)
		}
	}
	return res, nil
}

func initConsulAclToken(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	accessorID, ok := stringArg(args, "accessorId")
	if !ok {
		return nil, nil, errors.New("consul.acl.token requires an accessorId")
	}
	system, err := consulAclSystem(runtime)
	if err != nil {
		return nil, nil, err
	}
	tokens := system.GetTokens()
	if tokens.Error != nil {
		return nil, nil, tokens.Error
	}
	for _, item := range tokens.Data {
		token := item.(*mqlConsulAclToken)
		if token.AccessorId.Data == accessorID {
			return nil, token, nil
		}
	}
	return nil, nil, fmt.Errorf("consul.acl.token with accessorId %q not found", accessorID)
}

// consulAclSystem returns the ACL resource, a singleton cached by the runtime,
// which holds the policy, role and auth method inventories.
func consulAclSystem(runtime *plugin.Runtime) (*mqlConsulAcl, error) {
	res, err := CreateResource(runtime, "consul.acl", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlConsulAcl), nil
}

func (r *mqlConsulAcl) anonymousToken() (*mqlConsulAclToken, error) {
	enabled, err := r.aclEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		r.AnonymousToken.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	client, err := consulClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	token, _, err := client.ACL().TokenRead(anonymousTokenAccessorID, nil)
	if err != nil {
		if isACLSystemDisabled(err) || isNotFound(err) {
			// The reserved token is absent. A permission failure is not an
			// absence and falls through to the error below.
			r.AnonymousToken.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, classifyError(err, "acl:read")
	}
	if token == nil {
		r.AnonymousToken.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	return r.newToken(tokenRecordFromToken(token))
}

// newToken maps one normalized token record onto the schema.
func (r *mqlConsulAcl) newToken(record aclTokenRecord) (*mqlConsulAclToken, error) {
	res, err := CreateResource(r.MqlRuntime, "consul.acl.token", map[string]*llx.RawData{
		"__id":              llx.StringData(record.AccessorID),
		"accessorId":        llx.StringData(record.AccessorID),
		"description":       llx.StringData(record.Description),
		"namespace":         llx.StringData(record.Namespace),
		"partition":         llx.StringData(record.Partition),
		"local":             llx.BoolData(record.Local),
		"expiresAt":         llx.TimeDataPtr(record.ExpirationTime),
		"createdAt":         llx.TimeDataPtr(nullableTime(record.CreateTime)),
		"hasGrants":         llx.BoolData(record.hasGrants()),
		"serviceIdentities": llx.ArrayData(serviceIdentityDicts(record.ServiceIdentities), types.Dict),
		"nodeIdentities":    llx.ArrayData(nodeIdentityDicts(record.NodeIdentities), types.Dict),
		"templatedPolicies": llx.ArrayData(templatedPolicyDicts(record.TemplatedPolicies), types.Dict),
	})
	if err != nil {
		return nil, err
	}

	token := res.(*mqlConsulAclToken)
	token.cachedSystem = r
	token.cachedScope = record.scope()
	token.cachedPolicyLinks = record.Policies
	token.cachedRoleLinks = record.Roles
	token.cachedAuthMethodKey = record.authMethodKey()
	return token, nil
}

func (r *mqlConsulAcl) policies() ([]any, error) {
	list, _, _, err := r.fetchPolicies()
	return list, err
}

// fetchPolicies reads the policy inventory once and indexes it, so tokens and
// roles resolve their links without a call per link.
func (r *mqlConsulAcl) fetchPolicies() ([]any, map[string]*mqlConsulAclPolicy, map[string]*mqlConsulAclPolicy, error) {
	if err := r.policyOnce.Do(func() {
		r.policyList = []any{}
		r.policyByID = map[string]*mqlConsulAclPolicy{}
		r.policyByName = map[string]*mqlConsulAclPolicy{}

		enabled, err := r.aclEnabled()
		if err != nil {
			r.policyErr = err
			return
		}
		if !enabled {
			return
		}

		client, err := consulClient(r.MqlRuntime)
		if err != nil {
			r.policyErr = err
			return
		}
		scopes, err := partitionScopes(r.MqlRuntime)
		if err != nil {
			r.policyErr = err
			return
		}

		for _, scope := range scopes {
			entries, _, err := client.ACL().PolicyList(scope.queryOptions(true))
			if err != nil {
				if isACLSystemDisabled(err) {
					return
				}
				r.policyErr = classifyError(err, "acl:read")
				return
			}

			for _, entry := range entries {
				if entry == nil {
					continue
				}
				policy, err := r.newPolicy(aclPolicyRecord{
					ID:          entry.ID,
					Name:        entry.Name,
					Description: entry.Description,
					Datacenters: entry.Datacenters,
					Scope:       aclScopeKey{partition: entry.Partition, namespace: entry.Namespace},
				})
				if err != nil {
					r.policyErr = err
					return
				}
				r.policyList = append(r.policyList, policy)
				r.policyByID[entry.ID] = policy
				r.policyByName[aclNameKey(aclScopeKey{partition: entry.Partition, namespace: entry.Namespace}, entry.Name)] = policy
			}
		}
	}, &r.policyErr); err != nil {
		return nil, nil, nil, err
	}
	return r.policyList, r.policyByID, r.policyByName, nil
}

// aclPolicyRecord is what a policy resource is built from: a list entry, or
// the link of a policy missing from the list.
type aclPolicyRecord struct {
	ID          string
	Name        string
	Description string
	Datacenters []string
	Scope       aclScopeKey
}

// newPolicy maps one policy onto the schema. Rules are not read here: the list
// endpoint does not carry them, and fetching them per policy would cost a call
// per policy on every query that only wants names.
func (r *mqlConsulAcl) newPolicy(record aclPolicyRecord) (*mqlConsulAclPolicy, error) {
	res, err := CreateResource(r.MqlRuntime, "consul.acl.policy", map[string]*llx.RawData{
		"__id":               llx.StringData(aclObjectID(record.ID, record.Scope, record.Name)),
		"id":                 llx.StringData(record.ID),
		"name":               llx.StringData(record.Name),
		"description":        llx.StringData(record.Description),
		"namespace":          llx.StringData(record.Scope.namespace),
		"partition":          llx.StringData(record.Scope.partition),
		"datacenters":        llx.ArrayData(convert.SliceAnyToInterface(record.Datacenters), types.String),
		"isGlobalManagement": llx.BoolData(isGlobalManagementPolicy(record.ID, record.Name)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlConsulAclPolicy), nil
}

func initConsulAclPolicy(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id, hasID := stringArg(args, "id")
	name, hasName := stringArg(args, "name")
	if !hasID && !hasName {
		return nil, nil, errors.New("consul.acl.policy requires an id or a name")
	}
	system, err := consulAclSystem(runtime)
	if err != nil {
		return nil, nil, err
	}
	list, _, _, err := system.fetchPolicies()
	if err != nil {
		return nil, nil, err
	}
	candidates := make([]aclNamed[*mqlConsulAclPolicy], 0, len(list))
	for _, item := range list {
		policy := item.(*mqlConsulAclPolicy)
		candidates = append(candidates, aclNamed[*mqlConsulAclPolicy]{id: policy.Id.Data, name: policy.Name.Data, value: policy})
	}
	policy, err := selectACLObject(candidates, id, name)
	if err != nil {
		return nil, nil, fmt.Errorf("consul.acl.policy %w", err)
	}
	return nil, policy, nil
}

// aclNamed is a policy or role reduced to what an init looks it up by.
type aclNamed[T any] struct {
	id    string
	name  string
	value T
}

// selectACLObject picks the policy or role an init asked for. An identifier
// wins over a name, and a name repeated across Enterprise namespaces is
// refused rather than answered with whichever came first.
func selectACLObject[T any](candidates []aclNamed[T], id, name string) (T, error) {
	var zero T
	var match []T
	for _, c := range candidates {
		if id != "" {
			if c.id == id && (name == "" || c.name == name) {
				return c.value, nil
			}
			continue
		}
		if c.name == name {
			match = append(match, c.value)
		}
	}
	if id != "" {
		return zero, fmt.Errorf("with id %q not found", id)
	}
	switch len(match) {
	case 0:
		return zero, fmt.Errorf("with name %q not found", name)
	case 1:
		return match[0], nil
	default:
		return zero, fmt.Errorf("with name %q exists in several namespaces, pass id to pick one", name)
	}
}

func (r *mqlConsulAcl) roles() ([]any, error) {
	list, _, _, err := r.fetchRoles()
	return list, err
}

// fetchRoles reads the role inventory once and indexes it, for the same reason
// fetchPolicies does.
func (r *mqlConsulAcl) fetchRoles() ([]any, map[string]*mqlConsulAclRole, map[string]*mqlConsulAclRole, error) {
	if err := r.roleOnce.Do(func() {
		r.roleList = []any{}
		r.roleByID = map[string]*mqlConsulAclRole{}
		r.roleByName = map[string]*mqlConsulAclRole{}

		enabled, err := r.aclEnabled()
		if err != nil {
			r.roleErr = err
			return
		}
		if !enabled {
			return
		}

		client, err := consulClient(r.MqlRuntime)
		if err != nil {
			r.roleErr = err
			return
		}
		scopes, err := partitionScopes(r.MqlRuntime)
		if err != nil {
			r.roleErr = err
			return
		}

		for _, scope := range scopes {
			entries, _, err := client.ACL().RoleList(scope.queryOptions(true))
			if err != nil {
				if isACLSystemDisabled(err) {
					return
				}
				r.roleErr = classifyError(err, "acl:read")
				return
			}

			for _, entry := range entries {
				if entry == nil {
					continue
				}
				role, err := r.newRole(entry)
				if err != nil {
					r.roleErr = err
					return
				}
				r.roleList = append(r.roleList, role)
				r.roleByID[entry.ID] = role
				r.roleByName[aclNameKey(aclScopeKey{partition: entry.Partition, namespace: entry.Namespace}, entry.Name)] = role
			}
		}
	}, &r.roleErr); err != nil {
		return nil, nil, nil, err
	}
	return r.roleList, r.roleByID, r.roleByName, nil
}

// newRole maps one role onto the schema.
func (r *mqlConsulAcl) newRole(entry *consulapi.ACLRole) (*mqlConsulAclRole, error) {
	scope := aclScopeKey{partition: entry.Partition, namespace: entry.Namespace}
	res, err := CreateResource(r.MqlRuntime, "consul.acl.role", map[string]*llx.RawData{
		"__id":              llx.StringData(aclObjectID(entry.ID, scope, entry.Name)),
		"id":                llx.StringData(entry.ID),
		"name":              llx.StringData(entry.Name),
		"description":       llx.StringData(entry.Description),
		"namespace":         llx.StringData(entry.Namespace),
		"partition":         llx.StringData(entry.Partition),
		"serviceIdentities": llx.ArrayData(serviceIdentityDicts(entry.ServiceIdentities), types.Dict),
		"nodeIdentities":    llx.ArrayData(nodeIdentityDicts(entry.NodeIdentities), types.Dict),
		"templatedPolicies": llx.ArrayData(templatedPolicyDicts(entry.TemplatedPolicies), types.Dict),
	})
	if err != nil {
		return nil, err
	}

	role := res.(*mqlConsulAclRole)
	role.cachedSystem = r
	role.cachedScope = scope
	role.cachedPolicyLinks = entry.Policies
	return role, nil
}

func initConsulAclRole(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id, hasID := stringArg(args, "id")
	name, hasName := stringArg(args, "name")
	if !hasID && !hasName {
		return nil, nil, errors.New("consul.acl.role requires an id or a name")
	}
	system, err := consulAclSystem(runtime)
	if err != nil {
		return nil, nil, err
	}
	list, _, _, err := system.fetchRoles()
	if err != nil {
		return nil, nil, err
	}
	candidates := make([]aclNamed[*mqlConsulAclRole], 0, len(list))
	for _, item := range list {
		role := item.(*mqlConsulAclRole)
		candidates = append(candidates, aclNamed[*mqlConsulAclRole]{id: role.Id.Data, name: role.Name.Data, value: role})
	}
	role, err := selectACLObject(candidates, id, name)
	if err != nil {
		return nil, nil, fmt.Errorf("consul.acl.role %w", err)
	}
	return nil, role, nil
}

// resolvePolicyLinks turns grant links into policy resources. Links are matched
// against the indexed inventory first, by identifier and then by name, because
// a link created by name carries no identifier until the server fills it in. A
// link matching nothing in the inventory is still returned, built from what the
// link itself carries, so a policy created between the two reads shortens
// nobody's list.
func resolvePolicyLinks(system *mqlConsulAcl, scope aclScopeKey, links []*consulapi.ACLLink) ([]any, error) {
	if len(links) == 0 {
		return []any{}, nil
	}
	if system == nil {
		return nil, errNoAclSystem
	}

	_, byID, byName, err := system.fetchPolicies()
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(links))
	for _, link := range links {
		if link == nil {
			continue
		}
		if policy, ok := matchLink(byID, byName, scope, link); ok {
			res = append(res, policy)
			continue
		}
		policy, err := system.newPolicy(aclPolicyRecord{ID: link.ID, Name: link.Name, Scope: scope})
		if err != nil {
			return nil, err
		}
		res = append(res, policy)
	}
	return res, nil
}

// resolveRoleLinks turns role links into role resources, with the same matching
// and fallback rules as resolvePolicyLinks.
func resolveRoleLinks(system *mqlConsulAcl, scope aclScopeKey, links []*consulapi.ACLLink) ([]any, error) {
	if len(links) == 0 {
		return []any{}, nil
	}
	if system == nil {
		return nil, errNoAclSystem
	}

	_, byID, byName, err := system.fetchRoles()
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(links))
	for _, link := range links {
		if link == nil {
			continue
		}
		if role, ok := matchLink(byID, byName, scope, link); ok {
			res = append(res, role)
			continue
		}
		role, err := system.newRole(&consulapi.ACLRole{
			ID:        link.ID,
			Name:      link.Name,
			Namespace: scope.namespace,
			Partition: scope.partition,
		})
		if err != nil {
			return nil, err
		}
		res = append(res, role)
	}
	return res, nil
}

func (r *mqlConsulAclToken) policies() ([]any, error) {
	return resolvePolicyLinks(r.cachedSystem, r.cachedScope, r.cachedPolicyLinks)
}

func (r *mqlConsulAclToken) roles() ([]any, error) {
	return resolveRoleLinks(r.cachedSystem, r.cachedScope, r.cachedRoleLinks)
}

// isGlobalManagement reports whether the unrestricted policy reaches the token,
// directly or through a role. The role inventory is read only when no direct
// link already answers the question.
func (r *mqlConsulAclToken) isGlobalManagement() (bool, error) {
	if linksIncludeGlobalManagement(r.cachedPolicyLinks) {
		return true, nil
	}
	if len(r.cachedRoleLinks) == 0 {
		return false, nil
	}
	if r.cachedSystem == nil {
		return false, errNoAclSystem
	}
	_, byID, byName, err := r.cachedSystem.fetchRoles()
	if err != nil {
		return false, err
	}
	return rolesGrantGlobalManagement(r.cachedRoleLinks, r.cachedScope, byID, byName), nil
}

// rolesGrantGlobalManagement reports whether one of the linked roles carries
// the unrestricted policy. A link matching no role in the inventory grants
// nothing that can be read, so it does not count.
func rolesGrantGlobalManagement(links []*consulapi.ACLLink, scope aclScopeKey, byID, byName map[string]*mqlConsulAclRole) bool {
	for _, link := range links {
		role, ok := matchLink(byID, byName, scope, link)
		if !ok {
			continue
		}
		if role != nil && linksIncludeGlobalManagement(role.cachedPolicyLinks) {
			return true
		}
	}
	return false
}

func (r *mqlConsulAclToken) authMethod() (*mqlConsulAclAuthMethod, error) {
	method, err := resolveAuthMethod(r.cachedSystem, r.cachedAuthMethodKey)
	if err != nil {
		return nil, err
	}
	if method == nil {
		r.AuthMethod.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return method, nil
}

func (r *mqlConsulAclRole) policies() ([]any, error) {
	return resolvePolicyLinks(r.cachedSystem, r.cachedScope, r.cachedPolicyLinks)
}

func (r *mqlConsulAclPolicy) rules() (string, error) {
	id := r.GetId().Data
	if id == "" {
		// A policy known only by name carries no handle to read its document
		// with, so the field is null rather than an empty document, which
		// would read as a policy granting nothing.
		r.Rules.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}

	client, err := consulClient(r.MqlRuntime)
	if err != nil {
		return "", err
	}

	var opts *consulapi.QueryOptions
	if r.Namespace.Data != "" || r.Partition.Data != "" {
		opts = &consulapi.QueryOptions{Namespace: r.Namespace.Data, Partition: r.Partition.Data}
	}
	policy, _, err := client.ACL().PolicyRead(id, opts)
	if err != nil {
		if isNotFound(err) {
			r.Rules.State = plugin.StateIsSet | plugin.StateIsNull
			return "", nil
		}
		return "", classifyError(err, "acl:read")
	}
	if policy == nil {
		r.Rules.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return policy.Rules, nil
}

// reverseIndex builds the reverse link index once the token, policy and role
// inventories are read. A failure to read one of them is returned and not
// kept, since the inventories decide themselves which failures are lasting.
func (r *mqlConsulAcl) reverseIndex() (*aclReverseIndex, error) {
	r.reverseMu.Lock()
	defer r.reverseMu.Unlock()
	if r.reverse != nil {
		return r.reverse, nil
	}

	tokens := r.GetTokens()
	if tokens.Error != nil {
		return nil, tokens.Error
	}
	_, policyByID, policyByName, err := r.fetchPolicies()
	if err != nil {
		return nil, err
	}
	roles, roleByID, roleByName, err := r.fetchRoles()
	if err != nil {
		return nil, err
	}

	tokenList := make([]*mqlConsulAclToken, 0, len(tokens.Data))
	for _, item := range tokens.Data {
		tokenList = append(tokenList, item.(*mqlConsulAclToken))
	}
	roleList := make([]*mqlConsulAclRole, 0, len(roles))
	for _, item := range roles {
		roleList = append(roleList, item.(*mqlConsulAclRole))
	}
	r.reverse = buildACLReverseIndex(tokenList, roleList, policyByID, policyByName, roleByID, roleByName)
	return r.reverse, nil
}

// buildACLReverseIndex walks the links of every token and role once. A link
// pointing at nothing in the inventories is skipped: there is no listed object
// to attach it to.
func buildACLReverseIndex(
	tokens []*mqlConsulAclToken,
	roles []*mqlConsulAclRole,
	policyByID, policyByName map[string]*mqlConsulAclPolicy,
	roleByID, roleByName map[string]*mqlConsulAclRole,
) *aclReverseIndex {
	idx := &aclReverseIndex{
		policyTokens: map[string][]any{},
		policyRoles:  map[string][]any{},
		roleTokens:   map[string][]any{},
	}
	for _, token := range tokens {
		seen := map[string]bool{}
		for _, link := range token.cachedPolicyLinks {
			if policy, ok := matchLink(policyByID, policyByName, token.cachedScope, link); ok && !seen[policy.__id] {
				seen[policy.__id] = true
				idx.policyTokens[policy.__id] = append(idx.policyTokens[policy.__id], token)
			}
		}
		for _, link := range token.cachedRoleLinks {
			if role, ok := matchLink(roleByID, roleByName, token.cachedScope, link); ok && !seen["role/"+role.__id] {
				seen["role/"+role.__id] = true
				idx.roleTokens[role.__id] = append(idx.roleTokens[role.__id], token)
			}
		}
	}
	for _, role := range roles {
		seen := map[string]bool{}
		for _, link := range role.cachedPolicyLinks {
			if policy, ok := matchLink(policyByID, policyByName, role.cachedScope, link); ok && !seen[policy.__id] {
				seen[policy.__id] = true
				idx.policyRoles[policy.__id] = append(idx.policyRoles[policy.__id], role)
			}
		}
	}
	return idx
}

// copyList returns a copy of an index entry, so a caller appending to its
// result never writes into the shared index.
func copyList(list []any) []any {
	res := make([]any, len(list))
	copy(res, list)
	return res
}

func (r *mqlConsulAclPolicy) tokens() ([]any, error) {
	system, err := consulAclSystem(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := system.reverseIndex()
	if err != nil {
		return nil, err
	}
	return copyList(idx.policyTokens[r.__id]), nil
}

func (r *mqlConsulAclPolicy) roles() ([]any, error) {
	system, err := consulAclSystem(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := system.reverseIndex()
	if err != nil {
		return nil, err
	}
	return copyList(idx.policyRoles[r.__id]), nil
}

func (r *mqlConsulAclRole) tokens() ([]any, error) {
	system, err := consulAclSystem(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := system.reverseIndex()
	if err != nil {
		return nil, err
	}
	return copyList(idx.roleTokens[r.__id]), nil
}
