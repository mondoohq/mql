// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// regionLists keeps the answer of a list route that covers a whole region, so
// every load balancer, listener and pool of the region shares one read. A
// failed read is not kept: the next call reads again.
type regionLists[T any] struct {
	mu       sync.Mutex
	byRegion map[string][]T
}

func (c *regionLists[T]) get(region string, fetch func() ([]T, error)) ([]T, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if recs, ok := c.byRegion[region]; ok {
		return recs, nil
	}
	recs, err := fetch()
	if err != nil {
		return nil, err
	}
	if c.byRegion == nil {
		c.byRegion = map[string][]T{}
	}
	c.byRegion[region] = recs
	return recs, nil
}

// loadBalancingList reads GET
// /cloud/project/{serviceName}/region/{regionName}/loadbalancing/{kind} once
// per region. cache picks the project's list for the kind.
func loadBalancingList[T any](runtime *plugin.Runtime, projectID, region, kind string, cache func(*mqlOvhcloudCloudProject) *regionLists[T]) ([]T, error) {
	p, err := projectByID(runtime, projectID)
	if err != nil {
		return nil, err
	}
	return cache(p).get(region, func() ([]T, error) {
		var recs []T
		path := p.basePath() + "/region/" + esc(region) + "/loadbalancing/" + kind
		err := apiGet(runtime, path, "publicCloudProject:apiovh:region/loadbalancing/"+kind+"/get", &recs)
		return recs, err
	})
}

// optString is the string, or null when it is absent or empty.
func optString(s *string) *llx.RawData {
	if s == nil || *s == "" {
		return llx.NilData
	}
	return llx.StringData(*s)
}

// poolRecord is one element of GET
// /cloud/project/{serviceName}/region/{regionName}/loadbalancing/pool
// (cloud.loadbalancing.Pool).
type poolRecord struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Protocol           string `json:"protocol"`
	Algorithm          string `json:"algorithm"`
	LoadBalancerID     string `json:"loadbalancerId"`
	ListenerID         string `json:"listenerId"`
	OperatingStatus    string `json:"operatingStatus"`
	ProvisioningStatus string `json:"provisioningStatus"`
	SessionPersistence *struct {
		Type       string `json:"type"`
		CookieName string `json:"cookieName"`
	} `json:"sessionPersistence"`
}

func (rec poolRecord) sessionPersistenceType() *llx.RawData {
	if rec.SessionPersistence == nil {
		return llx.NilData
	}
	return optString(&rec.SessionPersistence.Type)
}

func (rec poolRecord) sessionPersistenceCookieName() *llx.RawData {
	if rec.SessionPersistence == nil {
		return llx.NilData
	}
	return optString(&rec.SessionPersistence.CookieName)
}

type mqlOvhcloudCloudProjectLoadBalancerPoolInternal struct {
	projectID      string
	loadBalancerID string
	listenerID     string
}

func regionPools(runtime *plugin.Runtime, projectID, region string) ([]poolRecord, error) {
	return loadBalancingList(runtime, projectID, region, "pool", func(p *mqlOvhcloudCloudProject) *regionLists[poolRecord] {
		return &p.poolsByRegion
	})
}

func newPool(runtime *plugin.Runtime, projectID, region string, rec poolRecord) (*mqlOvhcloudCloudProjectLoadBalancerPool, error) {
	pool, err := newResource[*mqlOvhcloudCloudProjectLoadBalancerPool](runtime, ResourceOvhcloudCloudProjectLoadBalancerPool, map[string]*llx.RawData{
		"__id":                         llx.StringData("loadBalancerPool/" + projectID + "/" + region + "/" + rec.ID),
		"id":                           llx.StringData(rec.ID),
		"name":                         llx.StringData(rec.Name),
		"region":                       llx.StringData(region),
		"protocol":                     llx.StringData(rec.Protocol),
		"algorithm":                    llx.StringData(rec.Algorithm),
		"sessionPersistenceType":       rec.sessionPersistenceType(),
		"sessionPersistenceCookieName": rec.sessionPersistenceCookieName(),
		"operatingStatus":              llx.StringData(rec.OperatingStatus),
		"provisioningStatus":           llx.StringData(rec.ProvisioningStatus),
	})
	if err != nil {
		return nil, err
	}
	pool.projectID = projectID
	pool.loadBalancerID = rec.LoadBalancerID
	pool.listenerID = rec.ListenerID
	return pool, nil
}

// poolByID resolves a pool id through the region's pool list. It returns nil
// for an empty id and for an id the list does not have.
func poolByID(runtime *plugin.Runtime, projectID, region, id string) (*mqlOvhcloudCloudProjectLoadBalancerPool, error) {
	if id == "" {
		return nil, nil
	}
	recs, err := regionPools(runtime, projectID, region)
	if err != nil {
		return nil, err
	}
	for _, rec := range recs {
		if rec.ID == id {
			return newPool(runtime, projectID, region, rec)
		}
	}
	return nil, nil
}

// listenerByID resolves a listener id through the region's listener list. It
// returns nil for an empty id and for an id the list does not have.
func listenerByID(runtime *plugin.Runtime, projectID, region, id string) (*mqlOvhcloudCloudProjectLoadBalancerListener, error) {
	if id == "" {
		return nil, nil
	}
	recs, err := regionListeners(runtime, projectID, region)
	if err != nil {
		return nil, err
	}
	for _, rec := range recs {
		if rec.ID == id {
			return newListener(runtime, projectID, region, rec)
		}
	}
	return nil, nil
}

func (r *mqlOvhcloudCloudProjectLoadBalancer) pools() ([]any, error) {
	recs, err := regionPools(r.MqlRuntime, r.projectID, r.Region.Data)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, rec := range recs {
		if rec.LoadBalancerID != r.Id.Data {
			continue
		}
		pool, err := newPool(r.MqlRuntime, r.projectID, r.Region.Data, rec)
		if err != nil {
			return nil, err
		}
		res = append(res, pool)
	}
	return res, nil
}

func (r *mqlOvhcloudCloudProjectLoadBalancerListener) defaultPool() (*mqlOvhcloudCloudProjectLoadBalancerPool, error) {
	pool, err := poolByID(r.MqlRuntime, r.projectID, r.region, r.defaultPoolID)
	if err != nil {
		return nil, err
	}
	if pool == nil {
		setNull(&r.DefaultPool)
	}
	return pool, nil
}

func (r *mqlOvhcloudCloudProjectLoadBalancerPool) loadBalancer() (*mqlOvhcloudCloudProjectLoadBalancer, error) {
	p, err := projectByID(r.MqlRuntime, r.projectID)
	if err != nil {
		return nil, err
	}
	lbs := p.GetLoadBalancers()
	if lbs.Error != nil {
		return nil, lbs.Error
	}
	for _, x := range lbs.Data {
		lb := x.(*mqlOvhcloudCloudProjectLoadBalancer)
		if lb.Region.Data == r.Region.Data && lb.Id.Data == r.loadBalancerID {
			return lb, nil
		}
	}
	setNull(&r.LoadBalancer)
	return nil, nil
}

func (r *mqlOvhcloudCloudProjectLoadBalancerPool) listener() (*mqlOvhcloudCloudProjectLoadBalancerListener, error) {
	l, err := listenerByID(r.MqlRuntime, r.projectID, r.Region.Data, r.listenerID)
	if err != nil {
		return nil, err
	}
	if l == nil {
		setNull(&r.Listener)
	}
	return l, nil
}

// poolMemberRecord is one element of GET
// /cloud/project/{serviceName}/region/{regionName}/loadbalancing/pool/{poolId}/member
// (cloud.loadbalancing.pool.Member).
type poolMemberRecord struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Address            string `json:"address"`
	ProtocolPort       int64  `json:"protocolPort"`
	Weight             *int64 `json:"weight"`
	OperatingStatus    string `json:"operatingStatus"`
	ProvisioningStatus string `json:"provisioningStatus"`
}

func (r *mqlOvhcloudCloudProjectLoadBalancerPool) members() ([]any, error) {
	p, err := projectByID(r.MqlRuntime, r.projectID)
	if err != nil {
		return nil, err
	}
	var recs []poolMemberRecord
	path := p.basePath() + "/region/" + esc(r.Region.Data) + "/loadbalancing/pool/" + esc(r.Id.Data) + "/member"
	if err := apiGet(r.MqlRuntime, path, "publicCloudProject:apiovh:region/loadbalancing/pool/member/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		m, err := CreateResource(r.MqlRuntime, ResourceOvhcloudCloudProjectLoadBalancerPoolMember, map[string]*llx.RawData{
			"__id":               llx.StringData("loadBalancerPoolMember/" + r.projectID + "/" + r.Region.Data + "/" + r.Id.Data + "/" + rec.ID),
			"id":                 llx.StringData(rec.ID),
			"name":               llx.StringData(rec.Name),
			"address":            llx.StringData(rec.Address),
			"protocolPort":       llx.IntData(rec.ProtocolPort),
			"weight":             llx.IntDataPtr(rec.Weight),
			"operatingStatus":    llx.StringData(rec.OperatingStatus),
			"provisioningStatus": llx.StringData(rec.ProvisioningStatus),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, m)
	}
	return res, nil
}

// healthMonitorRecord is one element of GET
// /cloud/project/{serviceName}/region/{regionName}/loadbalancing/healthMonitor
// (cloud.loadbalancing.HealthMonitor).
type healthMonitorRecord struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	MonitorType        string `json:"monitorType"`
	PoolID             string `json:"poolId"`
	Delay              int64  `json:"delay"`
	Timeout            int64  `json:"timeout"`
	MaxRetries         int64  `json:"maxRetries"`
	MaxRetriesDown     *int64 `json:"maxRetriesDown"`
	OperatingStatus    string `json:"operatingStatus"`
	ProvisioningStatus string `json:"provisioningStatus"`
	HTTPConfiguration  *struct {
		HTTPMethod    string `json:"httpMethod"`
		HTTPVersion   string `json:"httpVersion"`
		URLPath       string `json:"urlPath"`
		ExpectedCodes string `json:"expectedCodes"`
		DomainName    string `json:"domainName"`
	} `json:"httpConfiguration"`
}

// httpField reads one field of the HTTP configuration, or null when the
// monitor has none.
func (rec healthMonitorRecord) httpField(field func() *string) *llx.RawData {
	if rec.HTTPConfiguration == nil {
		return llx.NilData
	}
	return optString(field())
}

type mqlOvhcloudCloudProjectLoadBalancerHealthMonitorInternal struct {
	projectID string
	poolID    string
}

// healthMonitorOf returns the monitor of a pool, or nil when it has none.
func healthMonitorOf(recs []healthMonitorRecord, poolID string) *healthMonitorRecord {
	if poolID == "" {
		return nil
	}
	for i := range recs {
		if recs[i].PoolID == poolID {
			return &recs[i]
		}
	}
	return nil
}

func (r *mqlOvhcloudCloudProjectLoadBalancerPool) healthMonitor() (*mqlOvhcloudCloudProjectLoadBalancerHealthMonitor, error) {
	recs, err := loadBalancingList(r.MqlRuntime, r.projectID, r.Region.Data, "healthMonitor", func(p *mqlOvhcloudCloudProject) *regionLists[healthMonitorRecord] {
		return &p.healthMonitorsByRegion
	})
	if err != nil {
		return nil, err
	}
	rec := healthMonitorOf(recs, r.Id.Data)
	if rec == nil {
		setNull(&r.HealthMonitor)
		return nil, nil
	}
	hm, err := newResource[*mqlOvhcloudCloudProjectLoadBalancerHealthMonitor](r.MqlRuntime, ResourceOvhcloudCloudProjectLoadBalancerHealthMonitor, map[string]*llx.RawData{
		"__id":               llx.StringData("loadBalancerHealthMonitor/" + r.projectID + "/" + r.Region.Data + "/" + rec.ID),
		"id":                 llx.StringData(rec.ID),
		"name":               llx.StringData(rec.Name),
		"region":             llx.StringData(r.Region.Data),
		"type":               llx.StringData(rec.MonitorType),
		"delaySeconds":       llx.IntData(rec.Delay),
		"timeoutSeconds":     llx.IntData(rec.Timeout),
		"maxRetries":         llx.IntData(rec.MaxRetries),
		"maxRetriesDown":     llx.IntDataPtr(rec.MaxRetriesDown),
		"httpMethod":         rec.httpField(func() *string { return &rec.HTTPConfiguration.HTTPMethod }),
		"httpVersion":        rec.httpField(func() *string { return &rec.HTTPConfiguration.HTTPVersion }),
		"httpUrlPath":        rec.httpField(func() *string { return &rec.HTTPConfiguration.URLPath }),
		"httpExpectedCodes":  rec.httpField(func() *string { return &rec.HTTPConfiguration.ExpectedCodes }),
		"httpDomainName":     rec.httpField(func() *string { return &rec.HTTPConfiguration.DomainName }),
		"operatingStatus":    llx.StringData(rec.OperatingStatus),
		"provisioningStatus": llx.StringData(rec.ProvisioningStatus),
	})
	if err != nil {
		return nil, err
	}
	hm.projectID = r.projectID
	hm.poolID = rec.PoolID
	return hm, nil
}

func (r *mqlOvhcloudCloudProjectLoadBalancerHealthMonitor) pool() (*mqlOvhcloudCloudProjectLoadBalancerPool, error) {
	pool, err := poolByID(r.MqlRuntime, r.projectID, r.Region.Data, r.poolID)
	if err != nil {
		return nil, err
	}
	if pool == nil {
		setNull(&r.Pool)
	}
	return pool, nil
}

// l7PolicyRecord is one element of GET
// /cloud/project/{serviceName}/region/{regionName}/loadbalancing/l7Policy
// (cloud.loadbalancing.L7Policy).
type l7PolicyRecord struct {
	ID                 string  `json:"id"`
	Name               string  `json:"name"`
	Description        string  `json:"description"`
	Action             string  `json:"action"`
	Position           int64   `json:"position"`
	ListenerID         string  `json:"listenerId"`
	RedirectURL        *string `json:"redirectUrl"`
	RedirectPrefix     *string `json:"redirectPrefix"`
	RedirectHTTPCode   *int64  `json:"redirectHttpCode"`
	RedirectPoolID     string  `json:"redirectPoolId"`
	OperatingStatus    string  `json:"operatingStatus"`
	ProvisioningStatus string  `json:"provisioningStatus"`
}

// redirectsToHTTPS reports whether a layer 7 policy redirects to an https
// address. It is nil, which reads as null, when that is not known: an action
// outside cloud.loadbalancing.L7PolicyActionEnum, or a redirect without a
// target.
func redirectsToHTTPS(action string, redirectURL, redirectPrefix *string) *bool {
	var target *string
	switch strings.ToLower(action) {
	case "reject", "redirecttopool":
		no := false
		return &no
	case "redirecttourl":
		target = redirectURL
	case "redirectprefix":
		target = redirectPrefix
	default:
		return nil
	}
	if target == nil || strings.TrimSpace(*target) == "" {
		return nil
	}
	https := strings.HasPrefix(strings.ToLower(strings.TrimSpace(*target)), "https://")
	return &https
}

// l7PoliciesFor keeps the policies of the listener id.
func l7PoliciesFor(recs []l7PolicyRecord, listenerID string) []l7PolicyRecord {
	var res []l7PolicyRecord
	for _, rec := range recs {
		if rec.ListenerID == listenerID {
			res = append(res, rec)
		}
	}
	return res
}

type mqlOvhcloudCloudProjectLoadBalancerL7PolicyInternal struct {
	projectID      string
	listenerID     string
	redirectPoolID string
}

func (r *mqlOvhcloudCloudProjectLoadBalancerListener) l7Policies() ([]any, error) {
	all, err := loadBalancingList(r.MqlRuntime, r.projectID, r.region, "l7Policy", func(p *mqlOvhcloudCloudProject) *regionLists[l7PolicyRecord] {
		return &p.l7PoliciesByRegion
	})
	if err != nil {
		return nil, err
	}
	mine := l7PoliciesFor(all, r.Id.Data)
	res := make([]any, 0, len(mine))
	for _, rec := range mine {
		pol, err := newResource[*mqlOvhcloudCloudProjectLoadBalancerL7Policy](r.MqlRuntime, ResourceOvhcloudCloudProjectLoadBalancerL7Policy, map[string]*llx.RawData{
			"__id":               llx.StringData("loadBalancerL7Policy/" + r.projectID + "/" + r.region + "/" + rec.ID),
			"id":                 llx.StringData(rec.ID),
			"name":               llx.StringData(rec.Name),
			"description":        llx.StringData(rec.Description),
			"region":             llx.StringData(r.region),
			"action":             llx.StringData(rec.Action),
			"position":           llx.IntData(rec.Position),
			"redirectUrl":        optString(rec.RedirectURL),
			"redirectPrefix":     optString(rec.RedirectPrefix),
			"redirectHttpCode":   llx.IntDataPtr(rec.RedirectHTTPCode),
			"redirectsToHttps":   llx.BoolDataPtr(redirectsToHTTPS(rec.Action, rec.RedirectURL, rec.RedirectPrefix)),
			"operatingStatus":    llx.StringData(rec.OperatingStatus),
			"provisioningStatus": llx.StringData(rec.ProvisioningStatus),
		})
		if err != nil {
			return nil, err
		}
		pol.projectID = r.projectID
		pol.listenerID = rec.ListenerID
		pol.redirectPoolID = rec.RedirectPoolID
		res = append(res, pol)
	}
	return res, nil
}

func (r *mqlOvhcloudCloudProjectLoadBalancerL7Policy) listener() (*mqlOvhcloudCloudProjectLoadBalancerListener, error) {
	l, err := listenerByID(r.MqlRuntime, r.projectID, r.Region.Data, r.listenerID)
	if err != nil {
		return nil, err
	}
	if l == nil {
		setNull(&r.Listener)
	}
	return l, nil
}

func (r *mqlOvhcloudCloudProjectLoadBalancerL7Policy) redirectPool() (*mqlOvhcloudCloudProjectLoadBalancerPool, error) {
	pool, err := poolByID(r.MqlRuntime, r.projectID, r.Region.Data, r.redirectPoolID)
	if err != nil {
		return nil, err
	}
	if pool == nil {
		setNull(&r.RedirectPool)
	}
	return pool, nil
}

// l7RuleRecord is one element of GET
// /cloud/project/{serviceName}/region/{regionName}/loadbalancing/l7Policy/{l7PolicyId}/l7Rule
// (cloud.loadbalancing.L7Rule).
type l7RuleRecord struct {
	ID                 string `json:"id"`
	RuleType           string `json:"ruleType"`
	CompareType        string `json:"compareType"`
	Key                string `json:"key"`
	Value              string `json:"value"`
	Invert             bool   `json:"invert"`
	OperatingStatus    string `json:"operatingStatus"`
	ProvisioningStatus string `json:"provisioningStatus"`
}

func (r *mqlOvhcloudCloudProjectLoadBalancerL7Policy) rules() ([]any, error) {
	p, err := projectByID(r.MqlRuntime, r.projectID)
	if err != nil {
		return nil, err
	}
	var recs []l7RuleRecord
	path := p.basePath() + "/region/" + esc(r.Region.Data) + "/loadbalancing/l7Policy/" + esc(r.Id.Data) + "/l7Rule"
	if err := apiGet(r.MqlRuntime, path, "publicCloudProject:apiovh:region/loadbalancing/l7Policy/l7Rule/get", &recs); err != nil {
		return nil, err
	}
	return toDictList(recs)
}
