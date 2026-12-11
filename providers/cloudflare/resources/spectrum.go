// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/spectrum"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/cloudflare/connection"
)

// spectrumAppRecord is a Spectrum application, decoded from the raw JSON of
// the SDK's list entry. The SDK models the entry as a union of the TCP/UDP
// and HTTP application shapes and types several fields as interface{}, so the
// raw payload is decoded into one flat shape. Pointers keep a setting the API
// omits null.
type spectrumAppRecord struct {
	ID  string `json:"id"`
	DNS struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"dns"`
	Protocol          string   `json:"protocol"`
	TLS               *string  `json:"tls"`
	IPFirewall        *bool    `json:"ip_firewall"`
	ProxyProtocol     *string  `json:"proxy_protocol"`
	TrafficType       string   `json:"traffic_type"`
	ArgoSmartRouting  *bool    `json:"argo_smart_routing"`
	EdgeAlpnProtocols []string `json:"edge_alpn_protocols"`
	EdgeIPs           *struct {
		Type         *string  `json:"type"`
		Connectivity *string  `json:"connectivity"`
		IPs          []string `json:"ips"`
	} `json:"edge_ips"`
	OriginDirect []string `json:"origin_direct"`
	OriginDNS    *struct {
		Name string `json:"name"`
	} `json:"origin_dns"`
	// OriginPort is a number for a single port or a string for a range.
	OriginPort       json.RawMessage `json:"origin_port"`
	OriginWorkerID   string          `json:"origin_worker_id"`
	VirtualNetworkID string          `json:"virtual_network_id"`
	CreatedOn        time.Time       `json:"created_on"`
	ModifiedOn       time.Time       `json:"modified_on"`
}

func decodeSpectrumApp(raw string) (spectrumAppRecord, error) {
	var rec spectrumAppRecord
	err := json.Unmarshal([]byte(raw), &rec)
	return rec, err
}

// originPort renders the origin port, a JSON number or a range string, as
// text. Null when absent.
func (r spectrumAppRecord) originPort() *llx.RawData {
	raw := strings.TrimSpace(string(r.OriginPort))
	if raw == "" || raw == "null" {
		return llx.NilData
	}
	var n float64
	if err := json.Unmarshal(r.OriginPort, &n); err == nil {
		return llx.StringData(strconv.FormatInt(int64(n), 10))
	}
	var s string
	if err := json.Unmarshal(r.OriginPort, &s); err == nil && s != "" {
		return llx.StringData(s)
	}
	return llx.NilData
}

func (r spectrumAppRecord) args(zoneID string) map[string]*llx.RawData {
	edgeIPs, edgeIPType, edgeIPConnectivity := llx.NilData, llx.NilData, llx.NilData
	if r.EdgeIPs != nil {
		if len(r.EdgeIPs.IPs) > 0 {
			edgeIPs = stringSliceOrNil(r.EdgeIPs.IPs)
		}
		edgeIPType = stringPtrOrNil(r.EdgeIPs.Type)
		edgeIPConnectivity = stringPtrOrNil(r.EdgeIPs.Connectivity)
	}
	originDNS := llx.NilData
	if r.OriginDNS != nil && r.OriginDNS.Name != "" {
		originDNS = llx.StringData(r.OriginDNS.Name)
	}
	return map[string]*llx.RawData{
		"__id":               llx.StringData("cloudflare.zone.spectrumApp@" + zoneID + "/" + r.ID),
		"id":                 llx.StringData(r.ID),
		"dnsName":            llx.StringData(r.DNS.Name),
		"dnsType":            llx.StringData(r.DNS.Type),
		"protocol":           llx.StringData(r.Protocol),
		"tlsMode":            stringPtrOrNil(r.TLS),
		"ipFirewall":         llx.BoolDataPtr(r.IPFirewall),
		"proxyProtocol":      stringPtrOrNil(r.ProxyProtocol),
		"trafficType":        llx.StringData(r.TrafficType),
		"argoSmartRouting":   llx.BoolDataPtr(r.ArgoSmartRouting),
		"edgeAlpnProtocols":  stringSliceOrNil(r.EdgeAlpnProtocols),
		"edgeIps":            edgeIPs,
		"edgeIpType":         edgeIPType,
		"edgeIpConnectivity": edgeIPConnectivity,
		"originDirect":       stringSliceOrNil(r.OriginDirect),
		"originDnsName":      originDNS,
		"originPort":         r.originPort(),
		"createdOn":          timeOrNil(r.CreatedOn),
		"modifiedOn":         timeOrNil(r.ModifiedOn),
	}
}

type mqlCloudflareZoneSpectrumAppInternal struct {
	accountID             string
	cacheOriginWorkerTag  string
	cacheVirtualNetworkID string
}

// spectrumAppPageSize is the page size requested from the Spectrum list.
const spectrumAppPageSize = 100

func (c *mqlCloudflareZone) spectrumApps() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	accountID := ""
	if acc := c.GetAccount(); acc.Error == nil && acc.Data != nil {
		accountID = acc.Data.Id.Data
	}

	result := []any{}
	seen := map[string]struct{}{}
	// Without an explicit page the endpoint returns no result_info, so the
	// walk starts at page 1 and follows the pager until an empty page.
	iter := conn.Cf.Spectrum.Apps.ListAutoPaging(context.TODO(), spectrum.AppListParams{
		ZoneID:  cloudflare.F(c.Id.Data),
		Page:    cloudflare.F(float64(1)),
		PerPage: cloudflare.F(float64(spectrumAppPageSize)),
	})
	for iter.Next() {
		rec, err := decodeSpectrumApp(iter.Current().JSON.RawJSON())
		if err != nil {
			return nil, err
		}
		if _, dup := seen[rec.ID]; dup {
			break
		}
		seen[rec.ID] = struct{}{}

		res, err := CreateResource(c.MqlRuntime, ResourceCloudflareZoneSpectrumApp, rec.args(c.Id.Data))
		if err != nil {
			return nil, err
		}
		app := res.(*mqlCloudflareZoneSpectrumApp)
		app.accountID = accountID
		app.cacheOriginWorkerTag = rec.OriginWorkerID
		app.cacheVirtualNetworkID = rec.VirtualNetworkID
		result = append(result, app)
	}
	if err := iter.Err(); err != nil {
		return degradedList(err)
	}
	return result, nil
}

// originWorker resolves the Worker origin against the account's already listed
// Workers, matching the script tag the application names.
func (c *mqlCloudflareZoneSpectrumApp) originWorker() (*mqlCloudflareWorkersWorker, error) {
	if c.cacheOriginWorkerTag == "" || c.accountID == "" {
		c.OriginWorker.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	acctWorkers, err := newWorkers(c.MqlRuntime, c.accountID)
	if err != nil {
		return nil, err
	}
	list := acctWorkers.GetWorkers()
	if list.Error != nil {
		return nil, list.Error
	}
	for _, w := range list.Data {
		worker, ok := w.(*mqlCloudflareWorkersWorker)
		if ok && (worker.cacheTag == c.cacheOriginWorkerTag || worker.Id.Data == c.cacheOriginWorkerTag) {
			return worker, nil
		}
	}
	c.OriginWorker.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// virtualNetwork resolves the application's virtual network against the
// account's already listed tunnel virtual networks.
func (c *mqlCloudflareZoneSpectrumApp) virtualNetwork() (*mqlCloudflareTunnelVirtualNetwork, error) {
	if c.cacheVirtualNetworkID == "" || c.accountID == "" {
		c.VirtualNetwork.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	byID, err := listedAccountsByID(c.MqlRuntime)
	if err != nil {
		return nil, err
	}
	acc, err := accountOrStub(c.MqlRuntime, byID, c.accountID)
	if err != nil {
		return nil, err
	}
	list := acc.(*mqlCloudflareAccount).GetTunnelVirtualNetworks()
	if list.Error != nil {
		return nil, list.Error
	}
	for _, item := range list.Data {
		vnet, ok := item.(*mqlCloudflareTunnelVirtualNetwork)
		if ok && vnet.Id.Data == c.cacheVirtualNetworkID {
			return vnet, nil
		}
	}
	c.VirtualNetwork.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
