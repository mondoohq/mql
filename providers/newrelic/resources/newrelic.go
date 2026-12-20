// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/newrelic/connection"
)

func (r *mqlNewrelic) id() (string, error) {
	conn, err := newrelicConn(r.MqlRuntime)
	if err != nil {
		return "", err
	}
	return connection.NewAccountIdentifier(conn.Region(), conn.AccountID()), nil
}

// newrelicConn pulls the connection off the runtime.
func newrelicConn(runtime *plugin.Runtime) (*connection.NewrelicConnection, error) {
	conn, ok := runtime.Connection.(*connection.NewrelicConnection)
	if !ok {
		return nil, errors.New("no New Relic connection on the runtime")
	}
	return conn, nil
}

// accountScope returns the account a record belongs to, as the string its cache
// key is scoped by. A record that leaves its account ID out was listed for the
// connected account, so that account scopes it.
func accountScope(runtime *plugin.Runtime, accountID int) (string, error) {
	if accountID > 0 {
		return strconv.Itoa(accountID), nil
	}
	conn, err := newrelicConn(runtime)
	if err != nil {
		return "", err
	}
	return strconv.Itoa(conn.AccountID()), nil
}

// memoized runs fetch at most once per connection for the given key. Every list
// on this provider goes through it, which is what keeps a typed reference from
// costing an API call per row: the reference resolves against the list that has
// already been read rather than looking its target up on its own.
func memoized[T any](runtime *plugin.Runtime, key string, fetch func(ctx context.Context, conn *connection.NewrelicConnection) (T, error)) (T, error) {
	var zero T

	conn, err := newrelicConn(runtime)
	if err != nil {
		return zero, err
	}

	value, err := conn.Memoize(key, func() (any, error) {
		return fetch(context.Background(), conn)
	})
	if err != nil {
		return zero, err
	}

	typed, ok := value.(T)
	if !ok {
		return zero, fmt.Errorf("the cached New Relic %s has an unexpected type %T", key, value)
	}
	return typed, nil
}

// memoizedIndex maps a memoized list by key, built once per connection under
// the same lock as the list itself. The map holds pointers into the cached
// slice, so it costs one pointer per record rather than a copy of each. The
// first record wins when two share a key, matching what a linear scan would
// return.
func memoizedIndex[K comparable, T any](runtime *plugin.Runtime, key string, list func(*plugin.Runtime) ([]T, error), keyOf func(*T) K) (map[K]*T, error) {
	return memoized(runtime, key+"#index", func(context.Context, *connection.NewrelicConnection) (map[K]*T, error) {
		items, err := list(runtime)
		if err != nil {
			return nil, err
		}
		return indexBy(items, keyOf), nil
	})
}

// memoizedGroupBy maps a memoized list onto every key each record carries, in
// list order, built once per connection.
func memoizedGroupBy[K comparable, T any](runtime *plugin.Runtime, key string, list func(*plugin.Runtime) ([]T, error), keysOf func(*T) []K) (map[K][]*T, error) {
	return memoized(runtime, key+"#groupBy", func(context.Context, *connection.NewrelicConnection) (map[K][]*T, error) {
		items, err := list(runtime)
		if err != nil {
			return nil, err
		}
		return groupBy(items, keysOf), nil
	})
}

func indexBy[K comparable, T any](items []T, keyOf func(*T) K) map[K]*T {
	byKey := make(map[K]*T, len(items))
	for i := range items {
		k := keyOf(&items[i])
		if _, dup := byKey[k]; !dup {
			byKey[k] = &items[i]
		}
	}
	return byKey
}

func groupBy[K comparable, T any](items []T, keysOf func(*T) []K) map[K][]*T {
	byKey := map[K][]*T{}
	for i := range items {
		for _, k := range keysOf(&items[i]) {
			byKey[k] = append(byKey[k], &items[i])
		}
	}
	return byKey
}

// one wraps a single key for memoizedGroupBy.
func one[K any](k K) []K { return []K{k} }

// -----------------------------------------------------------------------------
// init lookups
// -----------------------------------------------------------------------------

// initFromCache resolves a resource selected by one or more string arguments
// against a collection that is already read once per connection, so selecting a
// resource by its key costs no request beyond the list itself. Every argument
// given must match. A selection matching nothing is a not-found error and one
// matching more than one record is an ambiguity error, so a lookup never builds
// a blank resource or silently picks one of several.
func initFromCache[T any](
	runtime *plugin.Runtime,
	args map[string]*llx.RawData,
	resource string,
	keys []string,
	list func(*plugin.Runtime) ([]T, error),
	field func(item T, key string) string,
	build func(item T) (plugin.Resource, error),
) (map[string]*llx.RawData, plugin.Resource, error) {
	// The caller already holds a complete resource, there is nothing to look up.
	if len(args) > 2 {
		return args, nil, nil
	}

	wanted, err := selectionArgs(args, resource, keys)
	if err != nil {
		return nil, nil, err
	}

	items, err := list(runtime)
	if err != nil {
		return nil, nil, err
	}

	var match *T
	for i := range items {
		if !matchesSelection(items[i], wanted, field) {
			continue
		}
		if match != nil {
			return nil, nil, fmt.Errorf("%s with %s matches more than one record, add another argument to narrow it", resource, describeSelection(wanted))
		}
		match = &items[i]
	}
	if match == nil {
		return nil, nil, fmt.Errorf("%s with %s not found", resource, describeSelection(wanted))
	}

	res, err := build(*match)
	if err != nil {
		return nil, nil, err
	}
	return args, res, nil
}

// selectionArgs reads the string arguments a lookup selects on. At least one of
// keys must be given, and none may hold anything but a string.
func selectionArgs(args map[string]*llx.RawData, resource string, keys []string) (map[string]string, error) {
	wanted := map[string]string{}
	for _, key := range keys {
		raw, ok := args[key]
		if !ok || raw == nil || raw.Value == nil {
			continue
		}
		value, ok := raw.Value.(string)
		if !ok {
			return nil, fmt.Errorf("%s needs %s to be a string, got %T", resource, key, raw.Value)
		}
		if value != "" {
			wanted[key] = value
		}
	}
	if len(wanted) == 0 {
		return nil, fmt.Errorf("%s needs %s, for example %s(%s: \"...\")", resource, strings.Join(keys, " or "), resource, keys[0])
	}
	return wanted, nil
}

func matchesSelection[T any](item T, wanted map[string]string, field func(T, string) string) bool {
	for key, value := range wanted {
		if field(item, key) != value {
			return false
		}
	}
	return true
}

func describeSelection(wanted map[string]string) string {
	keys := make([]string, 0, len(wanted))
	for key := range wanted {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s %q", key, wanted[key]))
	}
	return strings.Join(parts, " and ")
}

// -----------------------------------------------------------------------------
// memoized collections
// -----------------------------------------------------------------------------

func cachedAccounts(runtime *plugin.Runtime) ([]apiAccount, error) {
	return memoized(runtime, "accounts", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiAccount, error) {
		return fetchAccounts(ctx, conn.Client())
	})
}

func cachedOrganization(runtime *plugin.Runtime) (*apiOrganization, error) {
	return memoized(runtime, "organization", func(ctx context.Context, conn *connection.NewrelicConnection) (*apiOrganization, error) {
		return fetchOrganization(ctx, conn.Client())
	})
}

func cachedAuthDomains(runtime *plugin.Runtime) ([]apiAuthDomain, error) {
	return memoized(runtime, "authDomains", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiAuthDomain, error) {
		return fetchAuthDomainsWithUsers(ctx, conn.Client())
	})
}

// cachedAuthTypes maps an authentication domain ID onto the login method the
// domain accepts. It is read separately from the domains themselves because the
// login method is only exposed through the customer administration view, which
// needs a broader permission than the rest of this provider.
func cachedAuthTypes(runtime *plugin.Runtime) (map[string]apiAdminAuthDomain, error) {
	return memoized(runtime, "authTypes", func(ctx context.Context, conn *connection.NewrelicConnection) (map[string]apiAdminAuthDomain, error) {
		items, err := fetchAdminAuthDomains(ctx, conn.Client())
		if err != nil {
			return nil, err
		}
		byID := make(map[string]apiAdminAuthDomain, len(items))
		for _, item := range items {
			byID[item.ID] = item
		}
		return byID, nil
	})
}

func cachedGroups(runtime *plugin.Runtime) ([]apiGroup, error) {
	return memoized(runtime, "groups", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiGroup, error) {
		return fetchGroupsWithGrants(ctx, conn.Client())
	})
}

func cachedRoles(runtime *plugin.Runtime) ([]apiRole, error) {
	return memoized(runtime, "roles", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiRole, error) {
		return fetchRoles(ctx, conn.Client())
	})
}

func cachedAPIKeys(runtime *plugin.Runtime) ([]apiKey, error) {
	return memoized(runtime, "apiKeys", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiKey, error) {
		return fetchAPIKeys(ctx, conn.Client(), conn.AccountID())
	})
}

func cachedAlertPolicies(runtime *plugin.Runtime) ([]apiAlertPolicy, error) {
	return memoized(runtime, "alertPolicies", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiAlertPolicy, error) {
		return fetchAlertPolicies(ctx, conn.Client(), conn.AccountID())
	})
}

func cachedAlertConditions(runtime *plugin.Runtime) ([]apiAlertCondition, error) {
	return memoized(runtime, "alertConditions", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiAlertCondition, error) {
		return fetchAlertConditions(ctx, conn.Client(), conn.AccountID())
	})
}

func cachedNotificationDestinations(runtime *plugin.Runtime) ([]apiNotificationDestination, error) {
	return memoized(runtime, "notificationDestinations", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiNotificationDestination, error) {
		return fetchNotificationDestinations(ctx, conn.Client(), conn.AccountID())
	})
}

func cachedNotificationChannels(runtime *plugin.Runtime) ([]apiNotificationChannel, error) {
	return memoized(runtime, "notificationChannels", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiNotificationChannel, error) {
		return fetchNotificationChannels(ctx, conn.Client(), conn.AccountID())
	})
}

func cachedDropRules(runtime *plugin.Runtime) ([]apiDropRule, error) {
	return memoized(runtime, "dropRules", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiDropRule, error) {
		return fetchDropRules(ctx, conn.Client(), conn.AccountID())
	})
}

func cachedRetentionRules(runtime *plugin.Runtime) ([]apiRetentionRule, error) {
	return memoized(runtime, "retentionRules", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiRetentionRule, error) {
		return fetchRetentionRules(ctx, conn.Client(), conn.AccountID())
	})
}

// cachedUsers flattens the users of every authentication domain into one list,
// once per connection.
func cachedUsers(runtime *plugin.Runtime) ([]apiUser, error) {
	return memoized(runtime, "users", func(context.Context, *connection.NewrelicConnection) ([]apiUser, error) {
		domains, err := cachedAuthDomains(runtime)
		if err != nil {
			return nil, err
		}
		return flattenDomainUsers(domains), nil
	})
}

func flattenDomainUsers(domains []apiAuthDomain) []apiUser {
	n := 0
	for i := range domains {
		n += len(domains[i].Users.Users)
	}
	users := make([]apiUser, 0, n)
	for i := range domains {
		users = append(users, domains[i].Users.Users...)
	}
	return users
}

// -----------------------------------------------------------------------------
// indexes over the memoized collections
// -----------------------------------------------------------------------------

func accountsByID(runtime *plugin.Runtime) (map[int]*apiAccount, error) {
	return memoizedIndex(runtime, "accounts", cachedAccounts, func(a *apiAccount) int { return a.ID })
}

func authDomainsByID(runtime *plugin.Runtime) (map[string]*apiAuthDomain, error) {
	return memoizedIndex(runtime, "authDomains", cachedAuthDomains, func(d *apiAuthDomain) string { return d.ID })
}

func usersByID(runtime *plugin.Runtime) (map[string]*apiUser, error) {
	return memoizedIndex(runtime, "users", cachedUsers, func(u *apiUser) string { return u.ID })
}

// usersByGroupID reads group membership off the users, which carry it, so a
// group's members cost no request per group.
func usersByGroupID(runtime *plugin.Runtime) (map[string][]*apiUser, error) {
	return memoizedGroupBy(runtime, "users", cachedUsers, func(u *apiUser) []string {
		ids := make([]string, 0, len(u.Groups.Groups))
		seen := make(map[string]struct{}, len(u.Groups.Groups))
		for _, g := range u.Groups.Groups {
			if _, dup := seen[g.ID]; dup {
				continue
			}
			seen[g.ID] = struct{}{}
			ids = append(ids, g.ID)
		}
		return ids
	})
}

func groupsByID(runtime *plugin.Runtime) (map[string]*apiGroup, error) {
	return memoizedIndex(runtime, "groups", cachedGroups, func(g *apiGroup) string { return g.ID })
}

func groupsByDomainID(runtime *plugin.Runtime) (map[string][]*apiGroup, error) {
	return memoizedGroupBy(runtime, "groups", cachedGroups, func(g *apiGroup) []string { return one(g.domainID) })
}

func rolesByID(runtime *plugin.Runtime) (map[string]*apiRole, error) {
	return memoizedIndex(runtime, "roles", cachedRoles, func(r *apiRole) string { return r.ID })
}

// grantRef is one access grant with the group it was listed under.
type grantRef struct {
	group *apiGroup
	grant *apiGrantedRole
}

// grantsByRoleID lists every access grant by the role it confers, so a role's
// grants cost no scan of every group.
func grantsByRoleID(runtime *plugin.Runtime) (map[string][]grantRef, error) {
	return memoized(runtime, "grants#byRole", func(context.Context, *connection.NewrelicConnection) (map[string][]grantRef, error) {
		groups, err := cachedGroups(runtime)
		if err != nil {
			return nil, err
		}
		return indexGrantsByRole(groups), nil
	})
}

func indexGrantsByRole(groups []apiGroup) map[string][]grantRef {
	byRole := map[string][]grantRef{}
	for i := range groups {
		for j := range groups[i].Roles.Roles {
			grant := &groups[i].Roles.Roles[j]
			id := strconv.Itoa(grant.RoleId)
			byRole[id] = append(byRole[id], grantRef{group: &groups[i], grant: grant})
		}
	}
	return byRole
}

// apiKeysByUserID lists the user keys by the person they act as. Ingest keys
// act as no person and are left out.
func apiKeysByUserID(runtime *plugin.Runtime) (map[string][]*apiKey, error) {
	return memoizedGroupBy(runtime, "apiKeys", cachedAPIKeys, func(k *apiKey) []string {
		if k.UserID <= 0 {
			return nil
		}
		return one(strconv.Itoa(k.UserID))
	})
}

func alertPoliciesByID(runtime *plugin.Runtime) (map[string]*apiAlertPolicy, error) {
	return memoizedIndex(runtime, "alertPolicies", cachedAlertPolicies, func(p *apiAlertPolicy) string { return p.ID })
}

func alertConditionsByPolicyID(runtime *plugin.Runtime) (map[string][]*apiAlertCondition, error) {
	return memoizedGroupBy(runtime, "alertConditions", cachedAlertConditions, func(c *apiAlertCondition) []string { return one(c.PolicyID) })
}

func notificationDestinationsByID(runtime *plugin.Runtime) (map[string]*apiNotificationDestination, error) {
	return memoizedIndex(runtime, "notificationDestinations", cachedNotificationDestinations, func(d *apiNotificationDestination) string { return d.ID })
}

func notificationChannelsByID(runtime *plugin.Runtime) (map[string]*apiNotificationChannel, error) {
	return memoizedIndex(runtime, "notificationChannels", cachedNotificationChannels, func(c *apiNotificationChannel) string { return c.ID })
}

func notificationChannelsByDestinationID(runtime *plugin.Runtime) (map[string][]*apiNotificationChannel, error) {
	return memoizedGroupBy(runtime, "notificationChannels", cachedNotificationChannels, func(c *apiNotificationChannel) []string { return one(c.DestinationID) })
}

// -----------------------------------------------------------------------------
// root resource fields
// -----------------------------------------------------------------------------

func (r *mqlNewrelic) currentAccount() (*mqlNewrelicAccount, error) {
	conn, err := newrelicConn(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	accounts, err := cachedAccounts(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	for _, account := range accounts {
		if account.ID == conn.AccountID() {
			return newAccountResource(r.MqlRuntime, account)
		}
	}

	// The connection names an account the supplied key cannot see. That is a
	// misconfiguration worth reporting: every account-scoped list below would
	// otherwise come back empty and read as a clean account.
	return nil, fmt.Errorf("the supplied New Relic key cannot read account %d", conn.AccountID())
}

func (r *mqlNewrelic) accounts() ([]any, error) {
	accounts, err := cachedAccounts(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(accounts))
	for _, account := range accounts {
		mqlAccount, err := newAccountResource(r.MqlRuntime, account)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlAccount)
	}
	return res, nil
}

func (r *mqlNewrelic) currentOrganization() (*mqlNewrelicOrganization, error) {
	org, err := cachedOrganization(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	return newOrganizationResource(r.MqlRuntime, org)
}

func newOrganizationResource(runtime *plugin.Runtime, org *apiOrganization) (*mqlNewrelicOrganization, error) {
	res, err := CreateResource(runtime, "newrelic.organization", map[string]*llx.RawData{
		"__id": llx.StringData("organization/" + org.ID),
		"id":   llx.StringData(org.ID),
		"name": llx.StringData(org.Name),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlNewrelicOrganization), nil
}

// initNewrelicOrganization resolves the organization the connected account
// belongs to. An id naming any other organization is not found, since the key
// can only see its own.
func initNewrelicOrganization(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	org, err := cachedOrganization(runtime)
	if err != nil {
		return nil, nil, err
	}
	if raw, ok := args["id"]; ok && raw != nil && raw.Value != nil {
		if wanted, _ := raw.Value.(string); wanted != org.ID {
			return nil, nil, fmt.Errorf("newrelic.organization with id %q not found", wanted)
		}
	}

	res, err := newOrganizationResource(runtime, org)
	if err != nil {
		return nil, nil, err
	}
	return args, res, nil
}

func (r *mqlNewrelic) authenticationDomains() ([]any, error) {
	domains, err := cachedAuthDomains(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(domains))
	for _, domain := range domains {
		mqlDomain, err := newAuthDomainResource(r.MqlRuntime, domain)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlDomain)
	}
	return res, nil
}

func (r *mqlNewrelic) users() ([]any, error) {
	users, err := cachedUsers(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(users))
	for _, user := range users {
		mqlUser, err := newUserResource(r.MqlRuntime, user)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlUser)
	}
	return res, nil
}

func (r *mqlNewrelic) groups() ([]any, error) {
	groups, err := cachedGroups(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(groups))
	for _, group := range groups {
		mqlGroup, err := newGroupResource(r.MqlRuntime, group)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlGroup)
	}
	return res, nil
}

func (r *mqlNewrelic) roles() ([]any, error) {
	roles, err := cachedRoles(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(roles))
	for _, role := range roles {
		mqlRole, err := newRoleResource(r.MqlRuntime, role)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlRole)
	}
	return res, nil
}

func (r *mqlNewrelic) accessGrants() ([]any, error) {
	groups, err := cachedGroups(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	var res []any
	for _, group := range groups {
		for _, grant := range group.Roles.Roles {
			mqlGrant, err := newAccessGrantResource(r.MqlRuntime, group, grant)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlGrant)
		}
	}
	return res, nil
}

func (r *mqlNewrelic) apiKeys() ([]any, error) {
	keys, err := cachedAPIKeys(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(keys))
	for _, key := range keys {
		mqlKey, err := newAPIKeyResource(r.MqlRuntime, key)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlKey)
	}
	return res, nil
}

func (r *mqlNewrelic) alertPolicies() ([]any, error) {
	policies, err := cachedAlertPolicies(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(policies))
	for _, policy := range policies {
		mqlPolicy, err := newAlertPolicyResource(r.MqlRuntime, policy)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlPolicy)
	}
	return res, nil
}

func (r *mqlNewrelic) nrqlAlertConditions() ([]any, error) {
	conditions, err := cachedAlertConditions(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(conditions))
	for _, condition := range conditions {
		mqlCondition, err := newNrqlAlertConditionResource(r.MqlRuntime, condition)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlCondition)
	}
	return res, nil
}

func (r *mqlNewrelic) notificationDestinations() ([]any, error) {
	destinations, err := cachedNotificationDestinations(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(destinations))
	for _, destination := range destinations {
		mqlDestination, err := newNotificationDestinationResource(r.MqlRuntime, destination)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlDestination)
	}
	return res, nil
}

func (r *mqlNewrelic) notificationChannels() ([]any, error) {
	channels, err := cachedNotificationChannels(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(channels))
	for _, channel := range channels {
		mqlChannel, err := newNotificationChannelResource(r.MqlRuntime, channel)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlChannel)
	}
	return res, nil
}

func (r *mqlNewrelic) nrqlDropRules() ([]any, error) {
	rules, err := cachedDropRules(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(rules))
	for _, rule := range rules {
		mqlRule, err := newNrqlDropRuleResource(r.MqlRuntime, rule)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlRule)
	}
	return res, nil
}

func (r *mqlNewrelic) dataRetentionRules() ([]any, error) {
	rules, err := cachedRetentionRules(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(rules))
	for _, rule := range rules {
		mqlRule, err := newRetentionRuleResource(r.MqlRuntime, rule)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlRule)
	}
	return res, nil
}
