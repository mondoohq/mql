// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Subscription ids of the fixtures. The same id is used in two families on
// purpose (see TestLogFamiliesDoNotShareCacheEntries).
const (
	logSubA = "00000000-0000-4000-8000-0000000000a1"
	logSubB = "00000000-0000-4000-8000-0000000000b2"
	logSubC = "00000000-0000-4000-8000-0000000000c3"
)

const refusedBody = `{"class":"Client::Forbidden","message":"This call has not been granted"}`

// logRoutes answers the log routes of the three families.
// Synthetic: dbaas.logs.LogKind and dbaas.logs.LogSubscription of me.json
// (/me/logs/audit/log, /me/api/log) and iam.json (/iam/log, v2 with cursor
// pagination); no target showed this. Kind names are invented: the schema
// types them as free strings.
func logRoutes() map[string]apiRoute {
	return map[string]apiRoute{
		"/me/logs/audit/log/kind": ok(`["default","extended"]`),
		"/me/logs/audit/log/kind/default": ok(`{"kindId":"00000000-0000-4000-8000-00000000d001","name":"default",
			"displayName":"Audit logs","additionalReturnedFields":["identity","action"],
			"createdAt":"2024-05-01T08:00:00+02:00","updatedAt":"2024-06-01T08:00:00+02:00"}`),
		"/me/logs/audit/log/kind/extended": ok(`{"kindId":"00000000-0000-4000-8000-00000000d002","name":"extended",
			"displayName":"Extended audit logs","additionalReturnedFields":[],"createdAt":null,"updatedAt":null}`),
		"/me/logs/audit/log/subscription": ok(`["` + logSubA + `","` + logSubB + `"]`),
		"/me/logs/audit/log/subscription/" + logSubA: ok(`{"subscriptionId":"` + logSubA + `","kind":"default",
			"resource":{"name":"xx1111-ovh","type":"account"},
			"serviceName":"ldp-xx-11111","streamId":"00000000-0000-4000-8000-0000000005a1",
			"createdAt":"2024-07-01T10:00:00+02:00","updatedAt":"2024-07-02T10:00:00+02:00"}`),
		"/me/logs/audit/log/subscription/" + logSubB: ok(`{"subscriptionId":"` + logSubB + `","kind":"default",
			"resource":null,"serviceName":"ldp-xx-22222","streamId":"00000000-0000-4000-8000-0000000005b2",
			"createdAt":"2024-08-01T10:00:00+02:00","updatedAt":null}`),

		"/me/api/log/kind":         ok(`["default"]`),
		"/me/api/log/kind/default": ok(`{"kindId":"00000000-0000-4000-8000-00000000d003","name":"default","displayName":"API logs"}`),
		"/me/api/log/subscription": ok(`["` + logSubA + `"]`),
		"/me/api/log/subscription/" + logSubA: ok(`{"subscriptionId":"` + logSubA + `","kind":"retired",
			"resource":{"name":"xx1111-ovh","type":"account"},
			"serviceName":"ldp-xx-33333","streamId":"00000000-0000-4000-8000-0000000005c3",
			"createdAt":"2024-09-01T10:00:00Z","updatedAt":"2024-09-01T10:00:00Z"}`),

		"/v2/iam/log/kind":                  ok(`["default"]`),
		"/v2/iam/log/kind/default":          ok(`{"kindId":"00000000-0000-4000-8000-00000000d004","name":"default","displayName":"IAM logs"}`),
		"/v2/iam/log/subscription":          {status: 200, next: "cursor-2", body: `["` + logSubB + `"]`},
		"/v2/iam/log/subscription#cursor-2": ok(`["` + logSubC + `"]`),
		"/v2/iam/log/subscription/" + logSubB: ok(`{"subscriptionId":"` + logSubB + `","kind":"default",
			"resource":{"name":"xx1111-ovh","type":"account"},"serviceName":"ldp-xx-11111",
			"streamId":"00000000-0000-4000-8000-0000000005a1","createdAt":"2024-10-01T10:00:00Z","updatedAt":null}`),
		"/v2/iam/log/subscription/" + logSubC: ok(`{"subscriptionId":"` + logSubC + `","kind":"default",
			"resource":{"name":"xx1111-ovh","type":"account"},"serviceName":"ldp-xx-11111",
			"streamId":"00000000-0000-4000-8000-0000000005a1","createdAt":"2024-10-02T10:00:00Z","updatedAt":null}`),
	}
}

func requireForbidden(t *testing.T, err error, action string) {
	t.Helper()
	var lerr *llx.Error
	require.ErrorAs(t, err, &lerr)
	assert.True(t, errors.Is(err, llx.ErrForbidden))
	assert.Equal(t, []string{action}, lerr.Permissions)
}

func TestAuditLogSubscriptionsDecode(t *testing.T) {
	// Synthetic: every property of dbaas.logs.LogSubscription (me.json), and a
	// subscription without the nullable resource block and update time.
	runtime, _ := newTestRuntime(t, meRoutesWith(logRoutes()))
	subs := newMe(t, runtime).GetAuditLogSubscriptions()
	require.NoError(t, subs.Error)
	require.Len(t, subs.Data, 2)

	a := subs.Data[0].(*mqlOvhcloudLogSubscription)
	assert.Equal(t, logSubA, a.Id.Data)
	assert.Equal(t, "audit", a.Source.Data)
	assert.Equal(t, "default", a.Kind.Data)
	assert.Equal(t, "xx1111-ovh", a.ResourceName.Data)
	assert.Equal(t, "account", a.ResourceType.Data)
	assert.Equal(t, "ldp-xx-11111", a.ServiceName.Data)
	assert.Equal(t, "00000000-0000-4000-8000-0000000005a1", a.StreamId.Data)
	require.NotNil(t, a.CreatedAt.Data)
	assert.True(t, a.CreatedAt.Data.Equal(time.Date(2024, 7, 1, 8, 0, 0, 0, time.UTC)))
	require.NotNil(t, a.UpdatedAt.Data)
	assert.True(t, a.UpdatedAt.Data.Equal(time.Date(2024, 7, 2, 8, 0, 0, 0, time.UTC)))

	b := subs.Data[1].(*mqlOvhcloudLogSubscription)
	assert.Equal(t, logSubB, b.Id.Data)
	assert.True(t, b.ResourceName.IsNull(), "no resource block is null, not an empty name")
	assert.True(t, b.ResourceType.IsNull())
	assert.Nil(t, b.UpdatedAt.Data, "an absent time is null, not year 1")
}

func TestAuditLogKindsDecode(t *testing.T) {
	// Synthetic: every property of dbaas.logs.LogKind (me.json), and a kind
	// with no additional field and no times.
	runtime, _ := newTestRuntime(t, meRoutesWith(logRoutes()))
	kinds := newMe(t, runtime).GetAuditLogKinds()
	require.NoError(t, kinds.Error)
	require.Len(t, kinds.Data, 2)

	k := kinds.Data[0].(*mqlOvhcloudLogKind)
	assert.Equal(t, "00000000-0000-4000-8000-00000000d001", k.Id.Data)
	assert.Equal(t, "audit", k.Source.Data)
	assert.Equal(t, "default", k.Name.Data)
	assert.Equal(t, "Audit logs", k.DisplayName.Data)
	assert.Equal(t, []any{"identity", "action"}, k.AdditionalReturnedFields.Data)
	require.NotNil(t, k.CreatedAt.Data)
	assert.True(t, k.CreatedAt.Data.Equal(time.Date(2024, 5, 1, 6, 0, 0, 0, time.UTC)))
	require.NotNil(t, k.UpdatedAt.Data)
	assert.True(t, k.UpdatedAt.Data.Equal(time.Date(2024, 6, 1, 6, 0, 0, 0, time.UTC)))

	ext := kinds.Data[1].(*mqlOvhcloudLogKind)
	assert.Equal(t, "extended", ext.Name.Data)
	assert.Empty(t, ext.AdditionalReturnedFields.Data)
	assert.Nil(t, ext.CreatedAt.Data)
}

func TestLogForwardingEnabledReadsTheIDListOnce(t *testing.T) {
	// Synthetic: the subscription list route returns ids only (me.json); the
	// predicate needs no detail read, and the list is read once for both
	// fields.
	runtime, api := newTestRuntime(t, meRoutesWith(logRoutes()))
	me := newMe(t, runtime)
	enabled := me.GetAuditLogForwardingEnabled()
	require.NoError(t, enabled.Error)
	assert.True(t, enabled.Data)
	assert.Equal(t, 0, api.hitCount("/me/logs/audit/log/subscription/"+logSubA), "the predicate reads no detail")

	require.NoError(t, me.GetAuditLogSubscriptions().Error)
	assert.Equal(t, 1, api.hitCount("/me/logs/audit/log/subscription"))
	assert.Equal(t, 1, api.hitCount("/me/logs/audit/log/subscription/"+logSubA))

	apiEnabled := me.GetApiLogForwardingEnabled()
	require.NoError(t, apiEnabled.Error)
	assert.True(t, apiEnabled.Data)
}

func TestLogForwardingEnabledWithoutSubscriptionIsFalse(t *testing.T) {
	// Synthetic: an account with no subscription answers an empty list, which
	// is a measured "nothing is forwarded": false, not null.
	routes := meRoutesWith(logRoutes())
	routes["/me/logs/audit/log/subscription"] = ok(`[]`)
	routes["/v2/iam/log/subscription"] = ok(`[]`)
	runtime, _ := newTestRuntime(t, routes)
	me := newMe(t, runtime)

	enabled := me.GetAuditLogForwardingEnabled()
	require.NoError(t, enabled.Error)
	assert.False(t, enabled.Data)
	assert.False(t, me.AuditLogForwardingEnabled.IsNull())
	subs := me.GetAuditLogSubscriptions()
	require.NoError(t, subs.Error)
	assert.Empty(t, subs.Data)

	// The API logs of the same account still have their subscription.
	apiEnabled := me.GetApiLogForwardingEnabled()
	require.NoError(t, apiEnabled.Error)
	assert.True(t, apiEnabled.Data)

	iamEnabled := newIam(t, runtime).GetLogForwardingEnabled()
	require.NoError(t, iamEnabled.Error)
	assert.False(t, iamEnabled.Data)
}

func TestLogReadsRefused(t *testing.T) {
	// Synthetic: a credential without the route answers 403 (error model and
	// x-iam-actions of me.json and iam.json). The refusal is an error naming
	// the action, never "forwarding is off" and never an empty list.
	routes := meRoutesWith(logRoutes())
	for _, path := range []string{
		"/me/logs/audit/log/subscription", "/me/logs/audit/log/kind",
		"/me/api/log/subscription", "/me/api/log/kind",
		"/v2/iam/log/subscription", "/v2/iam/log/kind",
	} {
		routes[path] = status(403, refusedBody)
	}
	runtime, _ := newTestRuntime(t, routes)
	me := newMe(t, runtime)
	iam := newIam(t, runtime)

	requireForbidden(t, me.GetAuditLogForwardingEnabled().Error, "account:apiovh:me/logs/audit/log/subscription/get")
	requireForbidden(t, me.GetAuditLogSubscriptions().Error, "account:apiovh:me/logs/audit/log/subscription/get")
	requireForbidden(t, me.GetAuditLogKinds().Error, "account:apiovh:me/logs/audit/log/kind/get")
	requireForbidden(t, me.GetApiLogForwardingEnabled().Error, "account:apiovh:me/api/log/subscription/get")
	requireForbidden(t, me.GetApiLogSubscriptions().Error, "account:apiovh:me/api/log/subscription/get")
	requireForbidden(t, me.GetApiLogKinds().Error, "account:apiovh:me/api/log/kind/get")
	requireForbidden(t, iam.GetLogForwardingEnabled().Error, "account:apiovh:iam/log/subscription/get")
	requireForbidden(t, iam.GetLogSubscriptions().Error, "account:apiovh:iam/log/subscription/get")
	requireForbidden(t, iam.GetLogKinds().Error, "account:apiovh:iam/log/kind/get")
}

func TestLogSubscriptionDetailRefusedFailsTheList(t *testing.T) {
	// Synthetic: the list answers but one detail read is refused. A shorter
	// list would pass every assertion made about it, so the list fails.
	routes := meRoutesWith(logRoutes())
	routes["/me/logs/audit/log/subscription/"+logSubB] = status(403, refusedBody)
	runtime, _ := newTestRuntime(t, routes)
	requireForbidden(t, newMe(t, runtime).GetAuditLogSubscriptions().Error, "account:apiovh:me/logs/audit/log/subscription/get")
}

func TestLogListRouteNotFoundIsAnError(t *testing.T) {
	// Synthetic: a 404 on the list route itself. The schema names no case in
	// which the route is absent, so it must not read as "nothing forwarded".
	routes := meRoutesWith(logRoutes())
	delete(routes, "/me/logs/audit/log/subscription")
	runtime, _ := newTestRuntime(t, routes)
	me := newMe(t, runtime)
	assert.Error(t, me.GetAuditLogForwardingEnabled().Error)
	assert.Error(t, me.GetAuditLogSubscriptions().Error)
}

func TestLogSubscriptionDeletedBetweenListAndDetailIsSkipped(t *testing.T) {
	// Synthetic: a subscription removed after the id list was read answers
	// 404 on its detail route; the rest of the list is kept.
	routes := meRoutesWith(logRoutes())
	delete(routes, "/me/logs/audit/log/subscription/"+logSubA)
	runtime, _ := newTestRuntime(t, routes)
	subs := newMe(t, runtime).GetAuditLogSubscriptions()
	require.NoError(t, subs.Error)
	require.Len(t, subs.Data, 1)
	assert.Equal(t, logSubB, subs.Data[0].(*mqlOvhcloudLogSubscription).Id.Data)
}

func TestLogFamiliesDoNotShareCacheEntries(t *testing.T) {
	// Synthetic: the audit logs and the API logs each have a subscription
	// with the same id, and each family a kind named "default". A cache key
	// without the family would hand the first record out for both.
	runtime, _ := newTestRuntime(t, meRoutesWith(logRoutes()))
	me := newMe(t, runtime)
	audit := me.GetAuditLogSubscriptions()
	require.NoError(t, audit.Error)
	api := me.GetApiLogSubscriptions()
	require.NoError(t, api.Error)
	require.Len(t, api.Data, 1)

	a := audit.Data[0].(*mqlOvhcloudLogSubscription)
	b := api.Data[0].(*mqlOvhcloudLogSubscription)
	assert.Equal(t, a.Id.Data, b.Id.Data)
	assert.Equal(t, "ldp-xx-11111", a.ServiceName.Data)
	assert.Equal(t, "api", b.Source.Data)
	assert.Equal(t, "ldp-xx-33333", b.ServiceName.Data)

	auditKinds := me.GetAuditLogKinds()
	require.NoError(t, auditKinds.Error)
	apiKinds := me.GetApiLogKinds()
	require.NoError(t, apiKinds.Error)
	require.Len(t, apiKinds.Data, 1)
	assert.Equal(t, "Audit logs", auditKinds.Data[0].(*mqlOvhcloudLogKind).DisplayName.Data)
	assert.Equal(t, "API logs", apiKinds.Data[0].(*mqlOvhcloudLogKind).DisplayName.Data)
}

func TestIamLogSubscriptionsWalkPages(t *testing.T) {
	// Synthetic: /iam/log/subscription of the v2 API (iam.json) takes the
	// X-Pagination-Cursor header; the second page must be read.
	runtime, api := newTestRuntime(t, logRoutes())
	iam := newIam(t, runtime)

	enabled := iam.GetLogForwardingEnabled()
	require.NoError(t, enabled.Error)
	assert.True(t, enabled.Data)

	subs := iam.GetLogSubscriptions()
	require.NoError(t, subs.Error)
	require.Len(t, subs.Data, 2)
	assert.Equal(t, 1, api.hitCount("/v2/iam/log/subscription#cursor-2"))
	first := subs.Data[0].(*mqlOvhcloudLogSubscription)
	assert.Equal(t, logSubB, first.Id.Data)
	assert.Equal(t, "iam", first.Source.Data)
	require.NotNil(t, first.CreatedAt.Data)
	assert.True(t, first.CreatedAt.Data.Equal(time.Date(2024, 10, 1, 10, 0, 0, 0, time.UTC)))
	assert.Equal(t, logSubC, subs.Data[1].(*mqlOvhcloudLogSubscription).Id.Data)

	kinds := iam.GetLogKinds()
	require.NoError(t, kinds.Error)
	require.Len(t, kinds.Data, 1)
	assert.Equal(t, "IAM logs", kinds.Data[0].(*mqlOvhcloudLogKind).DisplayName.Data)
}

func TestLogKindSubscriptions(t *testing.T) {
	// Synthetic: both audit subscriptions name the kind "default", none names
	// "extended". The API log subscription names a kind of its own family
	// only, so it never counts for an audit kind.
	runtime, _ := newTestRuntime(t, meRoutesWith(logRoutes()))
	me := newMe(t, runtime)
	kinds := me.GetAuditLogKinds()
	require.NoError(t, kinds.Error)
	require.Len(t, kinds.Data, 2)

	def := kinds.Data[0].(*mqlOvhcloudLogKind).GetSubscriptions()
	require.NoError(t, def.Error)
	require.Len(t, def.Data, 2)
	assert.Equal(t, logSubA, def.Data[0].(*mqlOvhcloudLogSubscription).Id.Data)
	assert.Equal(t, "audit", def.Data[0].(*mqlOvhcloudLogSubscription).Source.Data)

	ext := kinds.Data[1].(*mqlOvhcloudLogKind).GetSubscriptions()
	require.NoError(t, ext.Error)
	assert.Empty(t, ext.Data)

	// The API kind "default" has no subscription: the only API subscription
	// names the kind "retired", and the audit ones belong to another family.
	apiKinds := me.GetApiLogKinds()
	require.NoError(t, apiKinds.Error)
	apiDef := apiKinds.Data[0].(*mqlOvhcloudLogKind).GetSubscriptions()
	require.NoError(t, apiDef.Error)
	assert.Empty(t, apiDef.Data)
}

func TestLogSubscriptionLogKind(t *testing.T) {
	// Synthetic: a subscription resolves its kind within its own family; a
	// subscription naming a kind the family no longer lists has no kind.
	runtime, _ := newTestRuntime(t, meRoutesWith(logRoutes()))
	me := newMe(t, runtime)
	subs := me.GetAuditLogSubscriptions()
	require.NoError(t, subs.Error)
	kind := subs.Data[0].(*mqlOvhcloudLogSubscription).GetLogKind()
	require.NoError(t, kind.Error)
	require.NotNil(t, kind.Data)
	assert.Equal(t, "Audit logs", kind.Data.DisplayName.Data)

	apiSubs := me.GetApiLogSubscriptions()
	require.NoError(t, apiSubs.Error)
	retired := apiSubs.Data[0].(*mqlOvhcloudLogSubscription)
	missing := retired.GetLogKind()
	require.NoError(t, missing.Error)
	assert.Nil(t, missing.Data)
	assert.True(t, retired.LogKind.IsNull())

	iamSubs := newIam(t, runtime).GetLogSubscriptions()
	require.NoError(t, iamSubs.Error)
	iamKind := iamSubs.Data[0].(*mqlOvhcloudLogSubscription).GetLogKind()
	require.NoError(t, iamKind.Error)
	require.NotNil(t, iamKind.Data)
	assert.Equal(t, "IAM logs", iamKind.Data.DisplayName.Data)
}

func TestLogSubscriptionLogKindRefused(t *testing.T) {
	// Synthetic: the kinds of the family cannot be read (403). The kind of a
	// subscription is then an error, not a null that reads as "no such kind".
	routes := meRoutesWith(logRoutes())
	routes["/me/logs/audit/log/kind"] = status(403, refusedBody)
	runtime, _ := newTestRuntime(t, routes)
	subs := newMe(t, runtime).GetAuditLogSubscriptions()
	require.NoError(t, subs.Error)
	requireForbidden(t, subs.Data[0].(*mqlOvhcloudLogSubscription).GetLogKind().Error, "account:apiovh:me/logs/audit/log/kind/get")
}

func TestLogListsOfUnknownSource(t *testing.T) {
	// Synthetic: a source value no family has.
	runtime, _ := newTestRuntime(t, meRoutesWith(logRoutes()))
	_, _, err := logListsOf(runtime, "billing")
	assert.Error(t, err)
}

func TestLazyIDsLoadsOnceAndRetriesFailure(t *testing.T) {
	// Synthetic: a failed read is not kept, a successful one (an empty list
	// included) is read once.
	var l lazyIDs
	calls := 0
	_, err := l.get(func() ([]string, error) { calls++; return nil, errors.New("boom") })
	require.Error(t, err)
	ids, err := l.get(func() ([]string, error) { calls++; return []string{}, nil })
	require.NoError(t, err)
	assert.Empty(t, ids)
	ids, err = l.get(func() ([]string, error) { calls++; return []string{"x"}, nil })
	require.NoError(t, err)
	assert.Empty(t, ids, "the empty list of the first successful read is kept")
	assert.Equal(t, 2, calls)
}

// meRoutesWith adds routes to the account routes newMe needs.
func meRoutesWith(extra map[string]apiRoute) map[string]apiRoute {
	routes := meRoutes()
	for k, v := range extra {
		routes[k] = v
	}
	return routes
}
