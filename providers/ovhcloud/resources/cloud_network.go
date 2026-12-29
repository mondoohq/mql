// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/url"
	"strings"

	"go.mondoo.com/mql/llx"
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

type mqlOvhcloudCloudProjectLoadBalancerInternal struct {
	projectID    string
	vipNetworkID string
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

// listenersOf returns the listeners of the load balancer's region, read once
// per region for every load balancer of the project: the listener route lists
// a whole region, and filtering it per load balancer would cost one call per
// load balancer.
func listenersOf(r *mqlOvhcloudCloudProjectLoadBalancer) ([]listenerRecord, error) {
	p, err := projectByID(r.MqlRuntime, r.projectID)
	if err != nil {
		return nil, err
	}
	p.listenersMu.Lock()
	defer p.listenersMu.Unlock()
	region := r.Region.Data
	if recs, ok := p.listenersByRegion[region]; ok {
		return recs, nil
	}
	var recs []listenerRecord
	path := p.basePath() + "/region/" + esc(region) + "/loadbalancing/listener"
	if err := apiGet(r.MqlRuntime, path, "publicCloudProject:apiovh:region/loadbalancing/listener/get", &recs); err != nil {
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

func (r *mqlOvhcloudCloudProjectLoadBalancer) listeners() ([]any, error) {
	all, err := listenersOf(r)
	if err != nil {
		return nil, err
	}
	mine := listenersFor(all, r.Id.Data)
	res := make([]any, 0, len(mine))
	for _, rec := range mine {
		l, err := CreateResource(r.MqlRuntime, ResourceOvhcloudCloudProjectLoadBalancerListener, map[string]*llx.RawData{
			"__id":               llx.StringData("loadBalancerListener/" + r.projectID + "/" + r.Region.Data + "/" + rec.ID),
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
		})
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
