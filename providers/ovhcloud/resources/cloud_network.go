// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/url"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// regionNames returns the project's activated regions.
func (r *mqlOvhcloudCloudProject) regionNames() ([]string, error) {
	regions := r.GetRegions()
	if regions.Error != nil {
		return nil, regions.Error
	}
	names := make([]string, 0, len(regions.Data))
	for _, x := range regions.Data {
		names = append(names, x.(string))
	}
	return names, nil
}

// loadBalancerRecord is one element of GET
// /cloud/project/{serviceName}/region/{regionName}/loadbalancing/loadbalancer.
type loadBalancerRecord struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Region             string `json:"region"`
	OperatingStatus    string `json:"operatingStatus"`
	ProvisioningStatus string `json:"provisioningStatus"`
	VIPAddress         string `json:"vipAddress"`
	VIPNetworkID       string `json:"vipNetworkId"`
	VIPSubnetID        string `json:"vipSubnetId"`
	FlavorID           string `json:"flavorId"`
	FloatingIP         *struct {
		ID string `json:"id"`
		IP string `json:"ip"`
	} `json:"floatingIp"`
	CreatedAt ovhTime `json:"createdAt"`
	UpdatedAt ovhTime `json:"updatedAt"`
}

func (rec loadBalancerRecord) floatingIP() string {
	if rec.FloatingIP == nil {
		return ""
	}
	return rec.FloatingIP.IP
}

func (rec loadBalancerRecord) floatingIPID() string {
	if rec.FloatingIP == nil {
		return ""
	}
	return rec.FloatingIP.ID
}

type mqlOvhcloudCloudProjectLoadBalancerInternal struct {
	projectID    string
	vipNetworkID string
	floatingIPID string
}

func (r *mqlOvhcloudCloudProject) loadBalancers() ([]any, error) {
	names, err := r.regionNames()
	if err != nil {
		return nil, err
	}
	perRegion := forEachConcurrent(names, regionFetchConcurrency, func(region string) ([]loadBalancerRecord, error) {
		var recs []loadBalancerRecord
		err := apiGet(r.MqlRuntime, r.basePath()+"/region/"+esc(region)+"/loadbalancing/loadbalancer", "publicCloudProject:apiovh:region/loadbalancing/loadbalancer/get", &recs)
		return recs, err
	})

	res := []any{}
	for i, region := range names {
		if err := perRegion[i].err; err != nil {
			// A region without load balancers answers 400 or 404; any other
			// failure in one region is a partial result (ADR 046 §8).
			logSkippedPartition("load balancer region", r.Id.Data, region, err)
			continue
		}
		for _, rec := range perRegion[i].value {
			if rec.Region == "" {
				rec.Region = region
			}
			fip := rec.floatingIP()
			lb, err := newResource[*mqlOvhcloudCloudProjectLoadBalancer](r.MqlRuntime, ResourceOvhcloudCloudProjectLoadBalancer, map[string]*llx.RawData{
				"__id":               llx.StringData("loadBalancer/" + r.Id.Data + "/" + rec.Region + "/" + rec.ID),
				"id":                 llx.StringData(rec.ID),
				"name":               llx.StringData(rec.Name),
				"region":             llx.StringData(rec.Region),
				"operatingStatus":    llx.StringData(rec.OperatingStatus),
				"provisioningStatus": llx.StringData(rec.ProvisioningStatus),
				"vipAddress":         llx.StringData(rec.VIPAddress),
				"floatingIp":         llx.StringData(fip),
				"isPublic":           llx.BoolData(fip != ""),
				"vipSubnetId":        llx.StringData(rec.VIPSubnetID),
				"flavorId":           llx.StringData(rec.FlavorID),
				"createdAt":          rec.CreatedAt.data(),
				"updatedAt":          rec.UpdatedAt.data(),
			})
			if err != nil {
				return nil, err
			}
			lb.projectID = r.Id.Data
			lb.vipNetworkID = rec.VIPNetworkID
			lb.floatingIPID = rec.floatingIPID()
			res = append(res, lb)
		}
	}
	return res, nil
}

func (r *mqlOvhcloudCloudProjectLoadBalancer) privateNetwork() (*mqlOvhcloudCloudProjectPrivateNetwork, error) {
	n, err := privateNetworkByID(r.MqlRuntime, r.projectID, r.vipNetworkID)
	if err != nil {
		return nil, err
	}
	if n == nil {
		setNull(&r.PrivateNetwork)
	}
	return n, nil
}

// listenerRecord is one element of GET
// /cloud/project/{serviceName}/region/{regionName}/loadbalancing/listener.
type listenerRecord struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Description        string   `json:"description"`
	Protocol           string   `json:"protocol"`
	Port               int64    `json:"port"`
	AllowedCidrs       []string `json:"allowedCidrs"`
	TLSVersions        []string `json:"tlsVersions"`
	CertificateID      string   `json:"certificateId"`
	DefaultPoolID      string   `json:"defaultPoolId"`
	LoadBalancerIDs    []string `json:"loadBalancerIds"`
	OperatingStatus    string   `json:"operatingStatus"`
	ProvisioningStatus string   `json:"provisioningStatus"`
}

// isPlainHTTPListener reports whether a listener protocol serves HTTP without
// TLS. `https` passes TLS through to the members and `terminatedHTTPS`
// terminates it on the load balancer; both are encrypted to the client.
func isPlainHTTPListener(protocol string) bool {
	return strings.EqualFold(protocol, "http")
}

// regionListeners returns the listeners of a region, read once per region for
// every load balancer of the project: the listener route lists a whole
// region, and filtering it per load balancer would cost one call per load
// balancer.
func regionListeners(runtime *plugin.Runtime, projectID, region string) ([]listenerRecord, error) {
	p, err := projectByID(runtime, projectID)
	if err != nil {
		return nil, err
	}
	p.listenersMu.Lock()
	defer p.listenersMu.Unlock()
	if recs, ok := p.listenersByRegion[region]; ok {
		return recs, nil
	}
	var recs []listenerRecord
	path := p.basePath() + "/region/" + esc(region) + "/loadbalancing/listener"
	if err := apiGet(runtime, path, "publicCloudProject:apiovh:region/loadbalancing/listener/get", &recs); err != nil {
		return nil, err
	}
	if p.listenersByRegion == nil {
		p.listenersByRegion = map[string][]listenerRecord{}
	}
	p.listenersByRegion[region] = recs
	return recs, nil
}

// listenersFor keeps the listeners attached to the load balancer id.
func listenersFor(recs []listenerRecord, loadBalancerID string) []listenerRecord {
	var res []listenerRecord
	for _, rec := range recs {
		for _, id := range rec.LoadBalancerIDs {
			if id == loadBalancerID {
				res = append(res, rec)
				break
			}
		}
	}
	return res
}

type mqlOvhcloudCloudProjectLoadBalancerListenerInternal struct {
	projectID     string
	region        string
	defaultPoolID string
}

func newListener(runtime *plugin.Runtime, projectID, region string, rec listenerRecord) (*mqlOvhcloudCloudProjectLoadBalancerListener, error) {
	l, err := newResource[*mqlOvhcloudCloudProjectLoadBalancerListener](runtime, ResourceOvhcloudCloudProjectLoadBalancerListener, map[string]*llx.RawData{
		"__id":               llx.StringData("loadBalancerListener/" + projectID + "/" + region + "/" + rec.ID),
		"id":                 llx.StringData(rec.ID),
		"name":               llx.StringData(rec.Name),
		"description":        llx.StringData(rec.Description),
		"protocol":           llx.StringData(rec.Protocol),
		"port":               llx.IntData(rec.Port),
		"allowedCidrs":       llx.ArrayData(strSlice(rec.AllowedCidrs), types.String),
		"tlsVersions":        llx.ArrayData(strSlice(rec.TLSVersions), types.String),
		"hasCertificate":     llx.BoolData(rec.CertificateID != ""),
		"isPlainHttp":        llx.BoolData(isPlainHTTPListener(rec.Protocol)),
		"operatingStatus":    llx.StringData(rec.OperatingStatus),
		"provisioningStatus": llx.StringData(rec.ProvisioningStatus),
		"certificateId":      optString(&rec.CertificateID),
	})
	if err != nil {
		return nil, err
	}
	l.projectID = projectID
	l.region = region
	l.defaultPoolID = rec.DefaultPoolID
	return l, nil
}

func (r *mqlOvhcloudCloudProjectLoadBalancer) listeners() ([]any, error) {
	all, err := regionListeners(r.MqlRuntime, r.projectID, r.Region.Data)
	if err != nil {
		return nil, err
	}
	mine := listenersFor(all, r.Id.Data)
	res := make([]any, 0, len(mine))
	for _, rec := range mine {
		l, err := newListener(r.MqlRuntime, r.projectID, r.Region.Data, rec)
		if err != nil {
			return nil, err
		}
		res = append(res, l)
	}
	return res, nil
}

// gatewayRecord is one element of GET
// /cloud/project/{serviceName}/region/{regionName}/gateway.
type gatewayRecord struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	Region              string `json:"region"`
	Model               string `json:"model"`
	Status              string `json:"status"`
	ExternalInformation *struct {
		IPs []struct {
			IP       string `json:"ip"`
			SubnetID string `json:"subnetId"`
		} `json:"ips"`
		NetworkID   string `json:"networkId"`
		SNATEnabled bool   `json:"snatEnabled"`
	} `json:"externalInformation"`
	Interfaces []gatewayInterface `json:"interfaces"`
}

type gatewayInterface struct {
	ID        string `json:"id"`
	IP        string `json:"ip"`
	NetworkID string `json:"networkId"`
	SubnetID  string `json:"subnetId"`
}

func (rec gatewayRecord) externalIPs() []string {
	if rec.ExternalInformation == nil {
		return nil
	}
	res := make([]string, 0, len(rec.ExternalInformation.IPs))
	for _, ip := range rec.ExternalInformation.IPs {
		if ip.IP != "" {
			res = append(res, ip.IP)
		}
	}
	return res
}

func (rec gatewayRecord) snatEnabled() bool {
	return rec.ExternalInformation != nil && rec.ExternalInformation.SNATEnabled
}

type mqlOvhcloudCloudProjectGatewayInternal struct {
	projectID  string
	networkIDs []string
}

// gatewayPageSize is the page size of the gateway route, which is also the
// most it returns when no limit is given.
const gatewayPageSize = 50

// regionGateways walks the pages of a region's gateways. The marker of a page
// is the id of the last gateway before it. The walk ends at a page that brings
// no new gateway, so a marker the API ignores cannot loop, and a page shorter
// than asked for does not end the list early.
func (r *mqlOvhcloudCloudProject) regionGateways(region string) ([]gatewayRecord, error) {
	path := r.basePath() + "/region/" + esc(region) + "/gateway?limit=" + itoa(gatewayPageSize)
	var res []gatewayRecord
	seen := map[string]bool{}
	marker := ""
	for {
		page := path
		if marker != "" {
			page += "&marker=" + url.QueryEscape(marker)
		}
		var recs []gatewayRecord
		if err := apiGet(r.MqlRuntime, page, "publicCloudProject:apiovh:region/gateway/get", &recs); err != nil {
			return nil, err
		}
		added := false
		for _, rec := range recs {
			if rec.ID == "" || seen[rec.ID] {
				continue
			}
			seen[rec.ID] = true
			added = true
			marker = rec.ID
			res = append(res, rec)
		}
		if !added {
			return res, nil
		}
	}
}

func (r *mqlOvhcloudCloudProject) gateways() ([]any, error) {
	names, err := r.regionNames()
	if err != nil {
		return nil, err
	}
	perRegion := forEachConcurrent(names, regionFetchConcurrency, func(region string) ([]gatewayRecord, error) {
		return r.regionGateways(region)
	})

	res := []any{}
	for i, region := range names {
		if err := perRegion[i].err; err != nil {
			logSkippedPartition("gateway region", r.Id.Data, region, err)
			continue
		}
		for _, rec := range perRegion[i].value {
			if rec.Region == "" {
				rec.Region = region
			}
			ifaces, err := toDictList(rec.Interfaces)
			if err != nil {
				return nil, err
			}
			g, err := newResource[*mqlOvhcloudCloudProjectGateway](r.MqlRuntime, ResourceOvhcloudCloudProjectGateway, map[string]*llx.RawData{
				"__id":        llx.StringData("gateway/" + r.Id.Data + "/" + rec.Region + "/" + rec.ID),
				"id":          llx.StringData(rec.ID),
				"name":        llx.StringData(rec.Name),
				"region":      llx.StringData(rec.Region),
				"model":       llx.StringData(rec.Model),
				"status":      llx.StringData(rec.Status),
				"externalIps": llx.ArrayData(strSlice(rec.externalIPs()), types.String),
				"snatEnabled": llx.BoolData(rec.snatEnabled()),
				"interfaces":  llx.ArrayData(ifaces, types.Dict),
			})
			if err != nil {
				return nil, err
			}
			g.projectID = r.Id.Data
			for _, iface := range rec.Interfaces {
				g.networkIDs = append(g.networkIDs, iface.NetworkID)
			}
			res = append(res, g)
		}
	}
	return res, nil
}

func (r *mqlOvhcloudCloudProjectGateway) privateNetworks() ([]any, error) {
	res := []any{}
	seen := map[string]bool{}
	for _, id := range r.networkIDs {
		n, err := privateNetworkByID(r.MqlRuntime, r.projectID, id)
		if err != nil {
			return nil, err
		}
		if n == nil || seen[n.Id.Data] {
			continue
		}
		seen[n.Id.Data] = true
		res = append(res, n)
	}
	return res, nil
}

// floatingIPRecord is one element of GET
// /cloud/project/{serviceName}/region/{regionName}/floatingip.
type floatingIPRecord struct {
	ID               string            `json:"id"`
	IP               string            `json:"ip"`
	Region           string            `json:"region"`
	Status           string            `json:"status"`
	AssociatedEntity *floatingIPEntity `json:"associatedEntity"`
}

// floatingIPEntity is what a floating IP is attached to. The API model calls
// ID the id of the port; OVHcloud's own CLI reads it as the id of the instance
// or of the load balancer. Both readings are resolved, see
// floatingIPInstanceIDs and loadBalancer.
type floatingIPEntity struct {
	ID        string `json:"id"`
	IP        string `json:"ip"`
	Type      string `json:"type"`
	GatewayID string `json:"gatewayId"`
}

func (e *floatingIPEntity) kind() *llx.RawData {
	if e == nil || e.Type == "" {
		return llx.NilData
	}
	return llx.StringData(e.Type)
}

func (e *floatingIPEntity) ip() *llx.RawData {
	if e == nil || e.IP == "" {
		return llx.NilData
	}
	return llx.StringData(e.IP)
}

func (e *floatingIPEntity) isKind(kind string) bool {
	return e != nil && strings.EqualFold(e.Type, kind)
}

type mqlOvhcloudCloudProjectFloatingIpInternal struct {
	projectID string
	entity    *floatingIPEntity
}

func (r *mqlOvhcloudCloudProject) floatingIps() ([]any, error) {
	names, err := r.regionNames()
	if err != nil {
		return nil, err
	}
	perRegion := forEachConcurrent(names, regionFetchConcurrency, func(region string) ([]floatingIPRecord, error) {
		var recs []floatingIPRecord
		err := apiGet(r.MqlRuntime, r.basePath()+"/region/"+esc(region)+"/floatingip", "publicCloudProject:apiovh:region/floatingip/get", &recs)
		return recs, err
	})

	res := []any{}
	for i, region := range names {
		if err := perRegion[i].err; err != nil {
			// A region without the network service answers 400 or 404; any
			// other failure in one region is a partial result (ADR 046 §8).
			logSkippedPartition("floating IP region", r.Id.Data, region, err)
			continue
		}
		for _, rec := range perRegion[i].value {
			if rec.Region == "" {
				rec.Region = region
			}
			fip, err := newResource[*mqlOvhcloudCloudProjectFloatingIp](r.MqlRuntime, ResourceOvhcloudCloudProjectFloatingIp, map[string]*llx.RawData{
				"__id":           llx.StringData("floatingIp/" + r.Id.Data + "/" + rec.Region + "/" + rec.ID),
				"id":             llx.StringData(rec.ID),
				"ip":             llx.StringData(rec.IP),
				"region":         llx.StringData(rec.Region),
				"status":         llx.StringData(rec.Status),
				"associated":     llx.BoolData(rec.AssociatedEntity != nil),
				"associatedType": rec.AssociatedEntity.kind(),
				"associatedIp":   rec.AssociatedEntity.ip(),
			})
			if err != nil {
				return nil, err
			}
			fip.projectID = r.Id.Data
			fip.entity = rec.AssociatedEntity
			res = append(res, fip)
		}
	}
	return res, nil
}

// instanceAddrs is what resolving a floating IP needs to know of an instance.
type instanceAddrs struct {
	id     string
	region string
	ips    []string
}

// floatingIPInstanceIDs maps each floating IP attached to an instance, keyed
// by regionalKey, to the id of that instance. The entity id is tried as the
// instance id first. When it names no instance it is a port id, and the
// instance is the one of the floating IP's region that holds the port's
// address; private networks can reuse a range, so an address two instances of
// the region hold names neither.
func floatingIPInstanceIDs(fips []floatingIPRecord, instances []instanceAddrs) map[string]string {
	byID := make(map[string]bool, len(instances))
	byAddr := map[string][]string{}
	for _, inst := range instances {
		byID[inst.id] = true
		for _, ip := range inst.ips {
			if ip != "" {
				k := regionalKey(inst.region, ip)
				byAddr[k] = append(byAddr[k], inst.id)
			}
		}
	}
	res := map[string]string{}
	for _, fip := range fips {
		e := fip.AssociatedEntity
		if !e.isKind("instance") {
			continue
		}
		key := regionalKey(fip.Region, fip.ID)
		if e.ID != "" && byID[e.ID] {
			res[key] = e.ID
			continue
		}
		if e.IP == "" {
			continue
		}
		if ids := byAddr[regionalKey(fip.Region, e.IP)]; len(ids) == 1 {
			res[key] = ids[0]
		}
	}
	return res
}

// floatingIPInstanceIndex resolves the project's floating IPs to instance ids
// once, from the cached floating IP and instance lists.
func (r *mqlOvhcloudCloudProject) floatingIPInstanceIndex() (map[string]string, error) {
	return r.floatingIPInstances.get(func() (map[string]string, error) {
		fips := r.GetFloatingIps()
		if fips.Error != nil {
			return nil, fips.Error
		}
		instances := r.GetInstances()
		if instances.Error != nil {
			return nil, instances.Error
		}
		recs := make([]floatingIPRecord, 0, len(fips.Data))
		for _, x := range fips.Data {
			f := x.(*mqlOvhcloudCloudProjectFloatingIp)
			recs = append(recs, floatingIPRecord{ID: f.Id.Data, Region: f.Region.Data, AssociatedEntity: f.entity})
		}
		addrs := make([]instanceAddrs, 0, len(instances.Data))
		for _, x := range instances.Data {
			inst := x.(*mqlOvhcloudCloudProjectInstance)
			a := instanceAddrs{id: inst.Id.Data, region: inst.Region.Data}
			for _, addr := range inst.addrs {
				a.ips = append(a.ips, addr.IP)
			}
			addrs = append(addrs, a)
		}
		return floatingIPInstanceIDs(recs, addrs), nil
	})
}

func (r *mqlOvhcloudCloudProjectFloatingIp) instance() (*mqlOvhcloudCloudProjectInstance, error) {
	if !r.entity.isKind("instance") {
		setNull(&r.Instance)
		return nil, nil
	}
	p, err := projectByID(r.MqlRuntime, r.projectID)
	if err != nil {
		return nil, err
	}
	ids, err := p.floatingIPInstanceIndex()
	if err != nil {
		return nil, err
	}
	index, err := p.instanceIndex.get(func() (map[string]any, error) {
		list := p.GetInstances()
		if list.Error != nil {
			return nil, list.Error
		}
		return indexBy(list.Data, func(x any) string { return x.(*mqlOvhcloudCloudProjectInstance).Id.Data }), nil
	})
	if err != nil {
		return nil, err
	}
	if inst, ok := index[ids[regionalKey(r.Region.Data, r.Id.Data)]]; ok {
		return inst.(*mqlOvhcloudCloudProjectInstance), nil
	}
	setNull(&r.Instance)
	return nil, nil
}

func (r *mqlOvhcloudCloudProjectInstance) floatingIps() ([]any, error) {
	p, err := r.project()
	if err != nil {
		return nil, err
	}
	byInstance, err := p.floatingIPsByInst.get(func() (map[string][]any, error) {
		ids, err := p.floatingIPInstanceIndex()
		if err != nil {
			return nil, err
		}
		// The index is built from this list, which is cached by now.
		fips := p.GetFloatingIps()
		if fips.Error != nil {
			return nil, fips.Error
		}
		m := map[string][]any{}
		for _, x := range fips.Data {
			f := x.(*mqlOvhcloudCloudProjectFloatingIp)
			if id, ok := ids[regionalKey(f.Region.Data, f.Id.Data)]; ok {
				m[id] = append(m[id], f)
			}
		}
		return m, nil
	})
	if err != nil {
		return nil, err
	}
	if fips := byInstance[r.Id.Data]; fips != nil {
		return fips, nil
	}
	return []any{}, nil
}

// floatingIPLoadBalancer reports whether the load balancer lb of a region is
// the one a floating IP of that region is attached to: the load balancer names
// the floating IP, or the floating IP names the load balancer.
func floatingIPLoadBalancer(fipID string, e *floatingIPEntity, lbID, lbFloatingIPID string) bool {
	if fipID != "" && lbFloatingIPID == fipID {
		return true
	}
	return e.isKind("loadbalancer") && e.ID != "" && e.ID == lbID
}

func (r *mqlOvhcloudCloudProjectFloatingIp) loadBalancer() (*mqlOvhcloudCloudProjectLoadBalancer, error) {
	if r.entity == nil {
		setNull(&r.LoadBalancer)
		return nil, nil
	}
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
		if lb.Region.Data == r.Region.Data && floatingIPLoadBalancer(r.Id.Data, r.entity, lb.Id.Data, lb.floatingIPID) {
			return lb, nil
		}
	}
	setNull(&r.LoadBalancer)
	return nil, nil
}

func (r *mqlOvhcloudCloudProjectFloatingIp) gateway() (*mqlOvhcloudCloudProjectGateway, error) {
	if r.entity == nil || r.entity.GatewayID == "" {
		setNull(&r.Gateway)
		return nil, nil
	}
	p, err := projectByID(r.MqlRuntime, r.projectID)
	if err != nil {
		return nil, err
	}
	gws := p.GetGateways()
	if gws.Error != nil {
		return nil, gws.Error
	}
	for _, x := range gws.Data {
		g := x.(*mqlOvhcloudCloudProjectGateway)
		if g.Region.Data == r.Region.Data && g.Id.Data == r.entity.GatewayID {
			return g, nil
		}
	}
	setNull(&r.Gateway)
	return nil, nil
}
