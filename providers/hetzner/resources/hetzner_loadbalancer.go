// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/hetzner/connection"
)

type mqlHetznerLoadBalancerInternal struct {
	cacheLocation         *hcloud.Location
	cacheLoadBalancerType *hcloud.LoadBalancerType
	cacheServices         []hcloud.LoadBalancerService
	cacheTargets          []hcloud.LoadBalancerTarget
	cachePrivateNet       []hcloud.LoadBalancerPrivateNet
	cachePublicNet        hcloud.LoadBalancerPublicNet
}

func (r *mqlHetznerLoadBalancer) id() (string, error) {
	return fmt.Sprintf("hetzner.loadBalancer/%d", r.Id.Data), nil
}

func (h *mqlHetzner) loadBalancers() ([]any, error) {
	items, err := h.selectedLoadBalancers()
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(items))
	for _, lb := range items {
		res, err := newMqlHetznerLoadBalancer(h.MqlRuntime, lb)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func newMqlHetznerLoadBalancer(runtime *plugin.Runtime, lb *hcloud.LoadBalancer) (*mqlHetznerLoadBalancer, error) {
	publicNet := map[string]any{
		"enabled": lb.PublicNet.Enabled,
		"ipv4":    ipString(lb.PublicNet.IPv4.IP),
		"ipv6":    ipString(lb.PublicNet.IPv6.IP),
	}

	res, err := CreateResource(runtime, "hetzner.loadBalancer", map[string]*llx.RawData{
		"__id":      llx.StringData(fmt.Sprintf("hetzner.loadBalancer/%d", lb.ID)),
		"id":        llx.IntData(lb.ID),
		"name":      llx.StringData(lb.Name),
		"publicNet": llx.DictData(publicNet),
		// Hetzner returns one PTR per public address on a load balancer, not
		// the per-address map a server's IPv6 /64 carries, so both are plain
		// strings here.
		"publicIpv4DnsPtr":  llx.StringData(lb.PublicNet.IPv4.DNSPtr),
		"publicIpv6DnsPtr":  llx.StringData(lb.PublicNet.IPv6.DNSPtr),
		"publicIpv4Blocked": llx.BoolDataPtr(publicIPBlocked(lb.PublicNet.IPv4.IP, lb.PublicNet.IPv4.Blocked)),
		"publicIpv6Blocked": llx.BoolDataPtr(publicIPBlocked(lb.PublicNet.IPv6.IP, lb.PublicNet.IPv6.Blocked)),
		"algorithm":         llx.StringData(string(lb.Algorithm.Type)),
		"protection":        llx.DictData(protectionDict(lb.Protection.Delete)),
		"labels":            labelData(lb.Labels),
		"created":           llx.TimeDataPtr(timePtr(lb.Created)),
		"includedTraffic":   llx.IntData(int64(lb.IncludedTraffic)),
		"outgoingTraffic":   llx.IntData(int64(lb.OutgoingTraffic)),
		"ingoingTraffic":    llx.IntData(int64(lb.IngoingTraffic)),
	})
	if err != nil {
		return nil, err
	}
	m := res.(*mqlHetznerLoadBalancer)
	m.cacheLocation = lb.Location
	m.cacheLoadBalancerType = lb.LoadBalancerType
	m.cacheServices = lb.Services
	m.cacheTargets = lb.Targets
	m.cachePrivateNet = lb.PrivateNet
	m.cachePublicNet = lb.PublicNet
	return m, nil
}

func initHetznerLoadBalancer(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	id, err := assetIDArg(runtime, args, connection.OptionLoadBalancer, "loadBalancer")
	if err != nil {
		return nil, nil, err
	}
	lb, _, err := conn(runtime).Client().LoadBalancer.GetByID(ctx(), id)
	if err != nil {
		return nil, nil, err
	}
	if lb == nil {
		return nil, nil, notFoundErr("loadBalancer", id)
	}
	res, err := newMqlHetznerLoadBalancer(runtime, lb)
	return args, res, err
}

// publicIPBlocked reports a public address's abuse-block flag, or nil when the
// load balancer holds no address of that family.
func publicIPBlocked(ip net.IP, blocked bool) *bool {
	if len(ip) == 0 || ip.IsUnspecified() {
		return nil
	}
	return &blocked
}

func (m *mqlHetznerLoadBalancer) primaryIpv4() (*mqlHetznerPrimaryIp, error) {
	return primaryIpRefByID(m.MqlRuntime, &m.PrimaryIpv4, m.cachePublicNet.IPv4.ID)
}

func (m *mqlHetznerLoadBalancer) primaryIpv6() (*mqlHetznerPrimaryIp, error) {
	return primaryIpRefByID(m.MqlRuntime, &m.PrimaryIpv6, m.cachePublicNet.IPv6.ID)
}

func (m *mqlHetznerLoadBalancer) location() (*mqlHetznerLocation, error) {
	return resolveTypedResource(&m.Location, m.cacheLocation, func(loc *hcloud.Location) (*mqlHetznerLocation, error) {
		return newMqlHetznerLocation(m.MqlRuntime, loc)
	})
}

func (m *mqlHetznerLoadBalancer) loadBalancerType() (*mqlHetznerLoadBalancerType, error) {
	return resolveTypedResource(&m.LoadBalancerType, m.cacheLoadBalancerType, func(t *hcloud.LoadBalancerType) (*mqlHetznerLoadBalancerType, error) {
		return newMqlHetznerLoadBalancerType(m.MqlRuntime, t)
	})
}

func (m *mqlHetznerLoadBalancer) privateNet() ([]any, error) {
	out := make([]any, 0, len(m.cachePrivateNet))
	for _, p := range m.cachePrivateNet {
		res, err := newMqlHetznerLoadBalancerPrivateNet(m.MqlRuntime, m.Id.Data, p)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// --- loadBalancer.privateNet sub-resource ---

// mqlHetznerLoadBalancerPrivateNetInternal holds the load balancer and network
// the attachment joins, which the loadBalancer and network accessors resolve.
type mqlHetznerLoadBalancerPrivateNetInternal struct {
	cacheLoadBalancerID int64
	cacheNetworkID      int64
}

func (r *mqlHetznerLoadBalancerPrivateNet) id() (string, error) {
	return fmt.Sprintf("hetzner.loadBalancer.privateNet/%d/%d", r.cacheLoadBalancerID, r.cacheNetworkID), nil
}

func newMqlHetznerLoadBalancerPrivateNet(runtime *plugin.Runtime, lbID int64, p hcloud.LoadBalancerPrivateNet) (*mqlHetznerLoadBalancerPrivateNet, error) {
	var networkID int64
	if p.Network != nil {
		networkID = p.Network.ID
	}
	res, err := CreateResource(runtime, "hetzner.loadBalancer.privateNet", map[string]*llx.RawData{
		"__id": llx.StringData(fmt.Sprintf("hetzner.loadBalancer.privateNet/%d/%d", lbID, networkID)),
		"ip":   llx.StringData(ipString(p.IP)),
	})
	if err != nil {
		return nil, err
	}
	m := res.(*mqlHetznerLoadBalancerPrivateNet)
	m.cacheLoadBalancerID = lbID
	m.cacheNetworkID = networkID
	return m, nil
}

// loadBalancerRef builds a lazy hetzner.loadBalancer reference from its id,
// used by the sub-resources that point back at their parent.
func loadBalancerRef(runtime *plugin.Runtime, field *plugin.TValue[*mqlHetznerLoadBalancer], id int64) (*mqlHetznerLoadBalancer, error) {
	if id == 0 {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	ref, err := NewResource(runtime, "hetzner.loadBalancer", map[string]*llx.RawData{
		"id": llx.IntData(id),
	})
	if err != nil {
		return nil, err
	}
	return ref.(*mqlHetznerLoadBalancer), nil
}

func (m *mqlHetznerLoadBalancerPrivateNet) loadBalancer() (*mqlHetznerLoadBalancer, error) {
	return loadBalancerRef(m.MqlRuntime, &m.LoadBalancer, m.cacheLoadBalancerID)
}

func (m *mqlHetznerLoadBalancerPrivateNet) network() (*mqlHetznerNetwork, error) {
	if m.cacheNetworkID == 0 {
		m.Network.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	ref, err := NewResource(m.MqlRuntime, "hetzner.network", map[string]*llx.RawData{
		"id": llx.IntData(m.cacheNetworkID),
	})
	if err != nil {
		return nil, err
	}
	return ref.(*mqlHetznerNetwork), nil
}

func (m *mqlHetznerLoadBalancer) services() ([]any, error) {
	out := make([]any, 0, len(m.cacheServices))
	for _, s := range m.cacheServices {
		res, err := newMqlHetznerLoadBalancerService(m.MqlRuntime, m.Id.Data, s)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (m *mqlHetznerLoadBalancer) targets() ([]any, error) {
	out := make([]any, 0, len(m.cacheTargets))
	for i, t := range m.cacheTargets {
		res, err := newMqlHetznerLoadBalancerTarget(m.MqlRuntime, m.Id.Data, i, t)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// --- service sub-resource ---

type mqlHetznerLoadBalancerServiceInternal struct {
	cacheCertificates   []*hcloud.Certificate
	cacheLoadBalancerID int64
	cacheService        hcloud.LoadBalancerService
}

type mqlHetznerLoadBalancerServiceHealthProbeInternal struct {
	cacheHTTP *hcloud.LoadBalancerServiceHealthCheckHTTP
}

func (r *mqlHetznerLoadBalancerService) id() (string, error) {
	return fmt.Sprintf("hetzner.loadBalancer/%d/service/%d", r.cacheLoadBalancerID, r.ListenPort.Data), nil
}

// loadBalancerHealthCheckDict renders a service health check as a dict. Port and
// Retries are hcloud `int` fields, so they are widened to int64: the dict-to-
// primitive converter only accepts int64 (a raw int fails serialization when the
// healthCheck field is queried).
func loadBalancerHealthCheckDict(hc hcloud.LoadBalancerServiceHealthCheck) map[string]any {
	out := map[string]any{
		"protocol": string(hc.Protocol),
		"port":     int64(hc.Port),
		"interval": hc.Interval.Seconds(),
		"timeout":  hc.Timeout.Seconds(),
		"retries":  int64(hc.Retries),
	}
	if hc.HTTP != nil {
		out["http"] = map[string]any{
			"domain":      hc.HTTP.Domain,
			"path":        hc.HTTP.Path,
			"response":    hc.HTTP.Response,
			"statusCodes": stringSlice(hc.HTTP.StatusCodes),
			"tls":         hc.HTTP.TLS,
		}
	}
	return out
}

func newMqlHetznerLoadBalancerService(runtime *plugin.Runtime, lbID int64, s hcloud.LoadBalancerService) (*mqlHetznerLoadBalancerService, error) {
	hc := loadBalancerHealthCheckDict(s.HealthCheck)

	http := map[string]any{
		"cookieName":     s.HTTP.CookieName,
		"cookieLifetime": s.HTTP.CookieLifetime.Seconds(),
		"redirectHttp":   s.HTTP.RedirectHTTP,
		"stickySessions": s.HTTP.StickySessions,
		"timeoutIdle":    s.HTTP.TimeoutIdle.Seconds(),
	}

	res, err := CreateResource(runtime, "hetzner.loadBalancer.service", map[string]*llx.RawData{
		"__id":            llx.StringData(fmt.Sprintf("hetzner.loadBalancer/%d/service/%d", lbID, s.ListenPort)),
		"protocol":        llx.StringData(string(s.Protocol)),
		"listenPort":      llx.IntData(int64(s.ListenPort)),
		"destinationPort": llx.IntData(int64(s.DestinationPort)),
		"proxyProtocol":   llx.BoolData(s.Proxyprotocol),
		"healthCheck":     llx.DictData(hc),
		"http":            llx.DictData(http),
	})
	if err != nil {
		return nil, err
	}
	m := res.(*mqlHetznerLoadBalancerService)
	m.cacheCertificates = s.HTTP.Certificates
	m.cacheLoadBalancerID = lbID
	m.cacheService = s
	return m, nil
}

func (m *mqlHetznerLoadBalancerService) loadBalancer() (*mqlHetznerLoadBalancer, error) {
	return loadBalancerRef(m.MqlRuntime, &m.LoadBalancer, m.cacheLoadBalancerID)
}

func (m *mqlHetznerLoadBalancerService) certificates() ([]any, error) {
	out := make([]any, 0, len(m.cacheCertificates))
	for _, c := range m.cacheCertificates {
		ref, err := NewResource(m.MqlRuntime, "hetzner.certificate", map[string]*llx.RawData{
			"id": llx.IntData(c.ID),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, ref)
	}
	return out, nil
}

// --- target sub-resource ---

type mqlHetznerLoadBalancerTargetInternal struct {
	cacheLoadBalancerID int64
	cacheServerID       int64
	// cacheLabelSelectorServerIDs holds the servers a label_selector target
	// currently resolves to (from the target's nested Targets), so
	// labelSelectorTargets() can surface the effective backend set without a
	// refetch.
	cacheLabelSelectorServerIDs []int64
}

func (r *mqlHetznerLoadBalancerTarget) id() (string, error) {
	key := r.Type.Data
	switch r.Type.Data {
	case "server":
		key = fmt.Sprintf("server/%d", r.cacheServerID)
	case "label_selector":
		key = fmt.Sprintf("label/%s", r.LabelSelector.Data)
	case "ip":
		key = fmt.Sprintf("ip/%s", r.Ip.Data)
	}
	return fmt.Sprintf("hetzner.loadBalancer/%d/target/%s", r.cacheLoadBalancerID, key), nil
}

// loadBalancerHealthStatusDicts renders a target's per-listener health status as
// dicts. ListenPort and HTTPStatusCode are hcloud `int`s, widened to int64 so the
// healthStatus []dict field serializes (a raw int fails the dict-to-primitive
// converter). Detail and HTTPStatusCode stay nil when the API omits them (a
// healthy target, or a failure with no HTTP response), never "" or 0.
func loadBalancerHealthStatusDicts(statuses []hcloud.LoadBalancerTargetHealthStatus) []any {
	out := make([]any, 0, len(statuses))
	for _, hs := range statuses {
		var detail any
		if hs.Detail != nil {
			detail = string(*hs.Detail)
		}
		var httpStatusCode any
		if hs.HTTPStatusCode != nil {
			httpStatusCode = int64(*hs.HTTPStatusCode)
		}
		out = append(out, map[string]any{
			"listenPort":     int64(hs.ListenPort),
			"status":         string(hs.Status),
			"detail":         detail,
			"httpStatusCode": httpStatusCode,
		})
	}
	return out
}

func newMqlHetznerLoadBalancerTarget(runtime *plugin.Runtime, lbID int64, idx int, t hcloud.LoadBalancerTarget) (*mqlHetznerLoadBalancerTarget, error) {
	healthStatus := loadBalancerHealthStatusDicts(t.HealthStatus)

	labelSelector := ""
	if t.LabelSelector != nil {
		labelSelector = t.LabelSelector.Selector
	}
	ip := ""
	if t.IP != nil {
		ip = t.IP.IP
	}

	var keyForId string
	var serverID int64
	var labelSelectorServerIDs []int64
	switch t.Type {
	case hcloud.LoadBalancerTargetTypeServer:
		if t.Server != nil && t.Server.Server != nil {
			serverID = t.Server.Server.ID
			keyForId = fmt.Sprintf("server/%d", serverID)
		} else {
			keyForId = fmt.Sprintf("server/%d", idx)
		}
	case hcloud.LoadBalancerTargetTypeLabelSelector:
		keyForId = fmt.Sprintf("label/%s", labelSelector)
		labelSelectorServerIDs = targetServerIDs(t.Targets)
	case hcloud.LoadBalancerTargetTypeIP:
		keyForId = fmt.Sprintf("ip/%s", ip)
	default:
		keyForId = fmt.Sprintf("idx/%d", idx)
	}

	res, err := CreateResource(runtime, "hetzner.loadBalancer.target", map[string]*llx.RawData{
		"__id":          llx.StringData(fmt.Sprintf("hetzner.loadBalancer/%d/target/%s", lbID, keyForId)),
		"type":          llx.StringData(string(t.Type)),
		"healthStatus":  dictArrayData(healthStatus),
		"usePrivateIp":  llx.BoolData(t.UsePrivateIP),
		"labelSelector": llx.StringData(labelSelector),
		"ip":            llx.StringData(ip),
	})
	if err != nil {
		return nil, err
	}
	m := res.(*mqlHetznerLoadBalancerTarget)
	m.cacheLoadBalancerID = lbID
	m.cacheServerID = serverID
	m.cacheLabelSelectorServerIDs = labelSelectorServerIDs
	return m, nil
}

func (m *mqlHetznerLoadBalancerTarget) loadBalancer() (*mqlHetznerLoadBalancer, error) {
	return loadBalancerRef(m.MqlRuntime, &m.LoadBalancer, m.cacheLoadBalancerID)
}

func (m *mqlHetznerLoadBalancerTarget) server() (*mqlHetznerServer, error) {
	if m.cacheServerID == 0 {
		m.Server.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	ref, err := NewResource(m.MqlRuntime, "hetzner.server", map[string]*llx.RawData{
		"id": llx.IntData(m.cacheServerID),
	})
	if err != nil {
		return nil, err
	}
	return ref.(*mqlHetznerServer), nil
}

func (m *mqlHetznerLoadBalancerTarget) labelSelectorTargets() ([]any, error) {
	return serverRefs(m.MqlRuntime, m.cacheLabelSelectorServerIDs)
}

// targetServerIDs extracts the deduplicated server IDs a label_selector
// target resolves to. Hetzner nests the resolved server targets under the
// label_selector target's Targets field.
func targetServerIDs(targets []hcloud.LoadBalancerTarget) []int64 {
	var ids []int64
	seen := map[int64]struct{}{}
	for _, t := range targets {
		if t.Server == nil || t.Server.Server == nil {
			continue
		}
		id := t.Server.Server.ID
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	return ids
}

// servers returns the deduplicated backend servers behind the load balancer,
// combining direct server targets with the servers matched by any
// label_selector targets.
func (m *mqlHetznerLoadBalancer) servers() ([]any, error) {
	var ids []int64
	seen := map[int64]struct{}{}
	add := func(id int64) {
		if id == 0 {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	for _, t := range m.cacheTargets {
		switch t.Type {
		case hcloud.LoadBalancerTargetTypeServer:
			if t.Server != nil && t.Server.Server != nil {
				add(t.Server.Server.ID)
			}
		case hcloud.LoadBalancerTargetTypeLabelSelector:
			for _, id := range targetServerIDs(t.Targets) {
				add(id)
			}
		}
	}
	return serverRefs(m.MqlRuntime, ids)
}

// loadBalancerCertificateIDs returns the deduplicated certificate IDs the load
// balancer's services terminate TLS with, in first-seen order.
//
// Only HTTPS services carry certificates, so a plain TCP or HTTP listener
// contributes nothing. One certificate attached to several listeners is
// reported once.
func loadBalancerCertificateIDs(services []hcloud.LoadBalancerService) []int64 {
	var ids []int64
	seen := map[int64]struct{}{}
	for _, s := range services {
		for _, c := range s.HTTP.Certificates {
			if c == nil || c.ID == 0 {
				continue
			}
			if _, ok := seen[c.ID]; ok {
				continue
			}
			seen[c.ID] = struct{}{}
			ids = append(ids, c.ID)
		}
	}
	return ids
}

// certificates returns the certificates the load balancer as a whole serves,
// the reverse of certificate.loadBalancers.
//
// The IDs are resolved against the once-cached project certificate list, so a
// project-wide sweep costs a single Certificate.List no matter how many load
// balancers and listeners share a certificate. A certificate missing from that
// list falls back to a by-id lookup rather than being dropped, which would
// under-report what the load balancer serves.
func (m *mqlHetznerLoadBalancer) certificates() ([]any, error) {
	ids := loadBalancerCertificateIDs(m.cacheServices)
	if len(ids) == 0 {
		return []any{}, nil
	}
	h, err := hetznerNamespace(m.MqlRuntime)
	if err != nil {
		return nil, err
	}
	certs, err := h.allCertificates()
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		if cert := certificateByID(certs, id); cert != nil {
			res, err := newMqlHetznerCertificate(m.MqlRuntime, cert)
			if err != nil {
				return nil, err
			}
			out = append(out, res)
			continue
		}
		ref, err := NewResource(m.MqlRuntime, "hetzner.certificate", map[string]*llx.RawData{
			"id": llx.IntData(id),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, ref)
	}
	return out, nil
}

// certificateByID picks a certificate out of the project list, or nil when the
// list does not hold it.
func certificateByID(certs []*hcloud.Certificate, id int64) *hcloud.Certificate {
	for _, c := range certs {
		if c != nil && c.ID == id {
			return c
		}
	}
	return nil
}

func loadBalancerPublicNetworkArgs(lbID int64, pn hcloud.LoadBalancerPublicNet) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":    llx.StringData(fmt.Sprintf("hetzner.loadBalancer/%d/publicNetwork", lbID)),
		"enabled": llx.BoolData(pn.Enabled),
		"ipv4":    llx.StringData(ipString(pn.IPv4.IP)),
		"ipv6":    llx.StringData(ipString(pn.IPv6.IP)),
	}
}

func (m *mqlHetznerLoadBalancer) publicNetwork() (*mqlHetznerLoadBalancerPublicNetwork, error) {
	res, err := CreateResource(m.MqlRuntime, "hetzner.loadBalancer.publicNetwork",
		loadBalancerPublicNetworkArgs(m.Id.Data, m.cachePublicNet))
	if err != nil {
		return nil, err
	}
	return res.(*mqlHetznerLoadBalancerPublicNetwork), nil
}

func loadBalancerServiceID(lbID int64, listenPort int) string {
	return fmt.Sprintf("hetzner.loadBalancer/%d/service/%d", lbID, listenPort)
}

func loadBalancerHealthProbeArgs(serviceID string, hc hcloud.LoadBalancerServiceHealthCheck) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":     llx.StringData(serviceID + "/healthProbe"),
		"protocol": llx.StringData(string(hc.Protocol)),
		"port":     llx.IntData(int64(hc.Port)),
		"interval": llx.IntData(int64(hc.Interval.Seconds())),
		"timeout":  llx.IntData(int64(hc.Timeout.Seconds())),
		"retries":  llx.IntData(int64(hc.Retries)),
	}
}

func (m *mqlHetznerLoadBalancerService) healthProbe() (*mqlHetznerLoadBalancerServiceHealthProbe, error) {
	hc := m.cacheService.HealthCheck
	res, err := CreateResource(m.MqlRuntime, "hetzner.loadBalancer.service.healthProbe",
		loadBalancerHealthProbeArgs(loadBalancerServiceID(m.cacheLoadBalancerID, m.cacheService.ListenPort), hc))
	if err != nil {
		return nil, err
	}
	probe := res.(*mqlHetznerLoadBalancerServiceHealthProbe)
	probe.cacheHTTP = hc.HTTP
	return probe, nil
}

func loadBalancerHealthProbeHTTPArgs(probeID string, h *hcloud.LoadBalancerServiceHealthCheckHTTP) map[string]*llx.RawData {
	if h == nil {
		return nil
	}
	return map[string]*llx.RawData{
		"__id":        llx.StringData(probeID + "/http"),
		"domain":      llx.StringData(h.Domain),
		"path":        llx.StringData(h.Path),
		"response":    llx.StringData(h.Response),
		"statusCodes": stringArrayData(h.StatusCodes),
		"tls":         llx.BoolData(h.TLS),
	}
}

func (m *mqlHetznerLoadBalancerServiceHealthProbe) http() (*mqlHetznerLoadBalancerServiceHealthProbeHttp, error) {
	args := loadBalancerHealthProbeHTTPArgs(m.__id, m.cacheHTTP)
	if args == nil {
		m.Http.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(m.MqlRuntime, "hetzner.loadBalancer.service.healthProbe.http", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlHetznerLoadBalancerServiceHealthProbeHttp), nil
}

// loadBalancerHTTPSettingsArgs maps the HTTP options of a service. The SDK
// turns the API's absent http object into a zero struct, so a tcp service is
// recognized by its protocol and gets nil.
func loadBalancerHTTPSettingsArgs(serviceID string, s hcloud.LoadBalancerService) map[string]*llx.RawData {
	if s.Protocol == hcloud.LoadBalancerServiceProtocolTCP {
		return nil
	}
	h := s.HTTP
	return map[string]*llx.RawData{
		"__id":           llx.StringData(serviceID + "/httpSettings"),
		"redirectHttp":   llx.BoolData(h.RedirectHTTP),
		"stickySessions": llx.BoolData(h.StickySessions),
		"cookieName":     llx.StringData(h.CookieName),
		"cookieLifetime": llx.IntData(int64(h.CookieLifetime.Seconds())),
		"timeoutIdle":    llx.IntData(int64(h.TimeoutIdle.Seconds())),
	}
}

func (m *mqlHetznerLoadBalancerService) httpSettings() (*mqlHetznerLoadBalancerServiceHttpSettings, error) {
	args := loadBalancerHTTPSettingsArgs(loadBalancerServiceID(m.cacheLoadBalancerID, m.cacheService.ListenPort), m.cacheService)
	if args == nil {
		m.HttpSettings.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(m.MqlRuntime, "hetzner.loadBalancer.service.httpSettings", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlHetznerLoadBalancerServiceHttpSettings), nil
}
