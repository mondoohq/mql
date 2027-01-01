// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// logFamily is one set of account logs with the same log routes: the kinds
// it offers under base + "/kind" and the subscriptions that send them to a
// log stream under base + "/subscription". All three families answer with
// the same models (dbaas.logs.LogKind and dbaas.logs.LogSubscription).
type logFamily struct {
	// source is the value of the `source` field and part of every __id, so
	// records of two families never share a cache entry.
	source string
	// base is the route the kind and subscription routes hang off. A base
	// under /v2/ is a v2 route, whose lists are paginated by cursor.
	base string
	// kindAction and subscriptionAction are the IAM actions the routes name
	// in x-iam-actions.
	kindAction         string
	subscriptionAction string
}

var (
	// auditLogFamily is /me/logs/audit/log (me.json).
	auditLogFamily = logFamily{
		source:             "audit",
		base:               "/me/logs/audit/log",
		kindAction:         "account:apiovh:me/logs/audit/log/kind/get",
		subscriptionAction: "account:apiovh:me/logs/audit/log/subscription/get",
	}
	// apiLogFamily is /me/api/log (me.json).
	apiLogFamily = logFamily{
		source:             "api",
		base:               "/me/api/log",
		kindAction:         "account:apiovh:me/api/log/kind/get",
		subscriptionAction: "account:apiovh:me/api/log/subscription/get",
	}
	// iamLogFamily is /iam/log of the v2 API (iam.json).
	iamLogFamily = logFamily{
		source:             "iam",
		base:               "/v2/iam/log",
		kindAction:         "account:apiovh:iam/log/kind/get",
		subscriptionAction: "account:apiovh:iam/log/subscription/get",
	}
)

// list reads the identifiers a list route of the family returns: kind names
// from "kind", subscription ids from "subscription". A 404 is returned as an
// error like every other failure: the schema names no case in which these
// account routes are absent, so it is not read as "nothing is forwarded".
func (f logFamily) list(runtime *plugin.Runtime, what, action string) ([]string, error) {
	path := f.base + "/" + what
	if strings.HasPrefix(f.base, "/v2/") {
		return apiGetV2List[string](runtime, path, action)
	}
	var ids []string
	if err := apiGet(runtime, path, action, &ids); err != nil {
		return nil, err
	}
	return ids, nil
}

// lazyIDs is an identifier list read once. A failed read is not kept: the
// next call reads again.
type lazyIDs struct {
	mu     sync.Mutex
	ids    []string
	loaded bool
}

func (l *lazyIDs) get(load func() ([]string, error)) ([]string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.loaded {
		return l.ids, nil
	}
	ids, err := load()
	if err != nil {
		return nil, err
	}
	l.ids, l.loaded = ids, true
	return ids, nil
}

// subscriptionIDs reads the subscription ids of the family once per cache.
func (f logFamily) subscriptionIDs(runtime *plugin.Runtime, cache *lazyIDs) ([]string, error) {
	return cache.get(func() ([]string, error) {
		return f.list(runtime, "subscription", f.subscriptionAction)
	})
}

// forwardingEnabled reports whether the family has at least one
// subscription. It needs the id list only, one call.
func (f logFamily) forwardingEnabled(runtime *plugin.Runtime, cache *lazyIDs) (bool, error) {
	ids, err := f.subscriptionIDs(runtime, cache)
	if err != nil {
		return false, err
	}
	return len(ids) > 0, nil
}

// logSubscriptionRecord is dbaas.logs.LogSubscription, the answer of
// GET {base}/subscription/{subscriptionId}.
type logSubscriptionRecord struct {
	SubscriptionID string                 `json:"subscriptionId"`
	Kind           string                 `json:"kind"`
	Resource       *logSubscribedResource `json:"resource"`
	ServiceName    string                 `json:"serviceName"`
	StreamID       string                 `json:"streamId"`
	CreatedAt      ovhTime                `json:"createdAt"`
	UpdatedAt      ovhTime                `json:"updatedAt"`
}

// logSubscribedResource is the resource block of a subscription, where the
// logs come from.
type logSubscribedResource struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

func (r *logSubscribedResource) name() *llx.RawData {
	if r == nil {
		return llx.NilData
	}
	return llx.StringData(r.Name)
}

func (r *logSubscribedResource) kind() *llx.RawData {
	if r == nil {
		return llx.NilData
	}
	return llx.StringData(r.Type)
}

// subscriptions reads the subscription ids, then each subscription's detail:
// the list route returns ids only, so N subscriptions cost N+1 calls (8 in
// flight at a time). The id list is shared with forwardingEnabled.
func (f logFamily) subscriptions(runtime *plugin.Runtime, cache *lazyIDs) ([]any, error) {
	ids, err := f.subscriptionIDs(runtime, cache)
	if err != nil {
		return nil, err
	}
	return fetchEach(runtime, ids, func(runtime *plugin.Runtime, id string) (plugin.Resource, error) {
		var rec logSubscriptionRecord
		if err := apiGet(runtime, f.base+"/subscription/"+esc(id), f.subscriptionAction, &rec); err != nil {
			return nil, err
		}
		return CreateResource(runtime, ResourceOvhcloudLogSubscription, map[string]*llx.RawData{
			"__id":         llx.StringData("logSubscription/" + f.source + "/" + id),
			"id":           llx.StringData(rec.SubscriptionID),
			"source":       llx.StringData(f.source),
			"kind":         llx.StringData(rec.Kind),
			"resourceName": rec.Resource.name(),
			"resourceType": rec.Resource.kind(),
			"serviceName":  llx.StringData(rec.ServiceName),
			"streamId":     llx.StringData(rec.StreamID),
			"createdAt":    rec.CreatedAt.data(),
			"updatedAt":    rec.UpdatedAt.data(),
		})
	})
}

// logKindRecord is dbaas.logs.LogKind, the answer of GET {base}/kind/{name}.
type logKindRecord struct {
	KindID                   string   `json:"kindId"`
	Name                     string   `json:"name"`
	DisplayName              string   `json:"displayName"`
	AdditionalReturnedFields []string `json:"additionalReturnedFields"`
	CreatedAt                ovhTime  `json:"createdAt"`
	UpdatedAt                ovhTime  `json:"updatedAt"`
}

// kinds reads the kind names, then each kind's detail: N kinds cost N+1
// calls (8 in flight at a time).
func (f logFamily) kinds(runtime *plugin.Runtime) ([]any, error) {
	names, err := f.list(runtime, "kind", f.kindAction)
	if err != nil {
		return nil, err
	}
	return fetchEach(runtime, names, func(runtime *plugin.Runtime, name string) (plugin.Resource, error) {
		var rec logKindRecord
		if err := apiGet(runtime, f.base+"/kind/"+esc(name), f.kindAction, &rec); err != nil {
			return nil, err
		}
		return CreateResource(runtime, ResourceOvhcloudLogKind, map[string]*llx.RawData{
			"__id":                     llx.StringData("logKind/" + f.source + "/" + name),
			"id":                       llx.StringData(rec.KindID),
			"source":                   llx.StringData(f.source),
			"name":                     llx.StringData(rec.Name),
			"displayName":              llx.StringData(rec.DisplayName),
			"additionalReturnedFields": llx.ArrayData(strSlice(rec.AdditionalReturnedFields), types.String),
			"createdAt":                rec.CreatedAt.data(),
			"updatedAt":                rec.UpdatedAt.data(),
		})
	})
}

func (r *mqlOvhcloudMe) auditLogKinds() ([]any, error) {
	return auditLogFamily.kinds(r.MqlRuntime)
}

func (r *mqlOvhcloudMe) auditLogSubscriptions() ([]any, error) {
	return auditLogFamily.subscriptions(r.MqlRuntime, &r.auditLogSubscriptionIDs)
}

func (r *mqlOvhcloudMe) auditLogForwardingEnabled() (bool, error) {
	return auditLogFamily.forwardingEnabled(r.MqlRuntime, &r.auditLogSubscriptionIDs)
}

func (r *mqlOvhcloudMe) apiLogKinds() ([]any, error) {
	return apiLogFamily.kinds(r.MqlRuntime)
}

func (r *mqlOvhcloudMe) apiLogSubscriptions() ([]any, error) {
	return apiLogFamily.subscriptions(r.MqlRuntime, &r.apiLogSubscriptionIDs)
}

func (r *mqlOvhcloudMe) apiLogForwardingEnabled() (bool, error) {
	return apiLogFamily.forwardingEnabled(r.MqlRuntime, &r.apiLogSubscriptionIDs)
}

func (r *mqlOvhcloudIam) logKinds() ([]any, error) {
	return iamLogFamily.kinds(r.MqlRuntime)
}

func (r *mqlOvhcloudIam) logSubscriptions() ([]any, error) {
	return iamLogFamily.subscriptions(r.MqlRuntime, &r.logSubscriptionIDs)
}

func (r *mqlOvhcloudIam) logForwardingEnabled() (bool, error) {
	return iamLogFamily.forwardingEnabled(r.MqlRuntime, &r.logSubscriptionIDs)
}

// logListsOf returns the cached kinds and subscriptions of the family a
// `source` value names, read through the resource that owns them.
func logListsOf(runtime *plugin.Runtime, source string) (kinds, subscriptions *plugin.TValue[[]any], err error) {
	switch source {
	case auditLogFamily.source:
		me, err := accountMe(runtime)
		if err != nil {
			return nil, nil, err
		}
		return me.GetAuditLogKinds(), me.GetAuditLogSubscriptions(), nil
	case apiLogFamily.source:
		me, err := accountMe(runtime)
		if err != nil {
			return nil, nil, err
		}
		return me.GetApiLogKinds(), me.GetApiLogSubscriptions(), nil
	case iamLogFamily.source:
		iam, err := accountIam(runtime)
		if err != nil {
			return nil, nil, err
		}
		return iam.GetLogKinds(), iam.GetLogSubscriptions(), nil
	}
	return nil, nil, fmt.Errorf("ovhcloud: unknown log source %q", source)
}

// subscriptions are the subscriptions of the kind's family that name it.
func (r *mqlOvhcloudLogKind) subscriptions() ([]any, error) {
	_, subs, err := logListsOf(r.MqlRuntime, r.Source.Data)
	if err != nil {
		return nil, err
	}
	if subs.Error != nil {
		return nil, subs.Error
	}
	res := []any{}
	for _, x := range subs.Data {
		if x.(*mqlOvhcloudLogSubscription).Kind.Data == r.Name.Data {
			res = append(res, x)
		}
	}
	return res, nil
}

// logKind is the kind of the subscription's family with the name the
// subscription carries, or null when the family lists none.
func (r *mqlOvhcloudLogSubscription) logKind() (*mqlOvhcloudLogKind, error) {
	kinds, _, err := logListsOf(r.MqlRuntime, r.Source.Data)
	if err != nil {
		return nil, err
	}
	if kinds.Error != nil {
		return nil, kinds.Error
	}
	for _, x := range kinds.Data {
		if k := x.(*mqlOvhcloudLogKind); k.Name.Data == r.Kind.Data {
			return k, nil
		}
	}
	setNull(&r.LogKind)
	return nil, nil
}
