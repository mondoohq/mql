// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"sort"
	"time"

	lb "github.com/scaleway/scaleway-sdk-go/api/lb/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

const permLBReadOnly = "LoadBalancersReadOnly"

func lbAPI(runtime *plugin.Runtime) *lb.ZonedAPI {
	return lb.NewZonedAPI(conn(runtime).Client())
}

type mqlScalewayLbInternal struct {
	cacheProjectID           string
	cachePrivateNetworkCount int32
}

func (r *mqlScaleway) loadBalancers() ([]any, error) {
	api := lbAPI(r.MqlRuntime)
	org := conn(r.MqlRuntime).OrganizationID()
	lbs, err := listAllZones(r.MqlRuntime, api.Zones(), permLBReadOnly, func(z scw.Zone) ([]*lb.LB, error) {
		resp, err := api.ListLBs(&lb.ZonedAPIListLBsRequest{Zone: z, OrganizationID: &org}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.LBs, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(lbs))
	for _, l := range lbs {
		if l == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.lb", lbArgs(l))
		if err != nil {
			return nil, err
		}
		ml := res.(*mqlScalewayLb)
		ml.cacheProjectID = l.ProjectID
		ml.cachePrivateNetworkCount = l.PrivateNetworkCount
		out = append(out, res)
	}
	return out, nil
}

func lbArgs(l *lb.LB) map[string]*llx.RawData {
	ips := make([]any, 0, len(l.IP))
	for _, ip := range l.IP {
		if ip != nil && ip.IPAddress != "" {
			ips = append(ips, ip.IPAddress)
		}
	}
	return map[string]*llx.RawData{
		"__id":                  llx.StringData("scaleway.lb/" + string(l.Zone) + "/" + l.ID),
		"id":                    llx.StringData(l.ID),
		"name":                  llx.StringData(l.Name),
		"description":           llx.StringData(l.Description),
		"zone":                  llx.StringData(string(l.Zone)),
		"type":                  llx.StringData(l.Type),
		"status":                llx.StringData(enumString(l.Status)),
		"tags":                  llx.ArrayData(tagsToAny(l.Tags), types.String),
		"ipAddresses":           llx.ArrayData(ips, types.String),
		"sslCompatibilityLevel": llx.StringData(sslLevel(l.SslCompatibilityLevel)),
		"createdAt":             llx.TimeDataPtr(l.CreatedAt),
		"updatedAt":             llx.TimeDataPtr(l.UpdatedAt),
	}
}

func sslLevel(l lb.SSLCompatibilityLevel) string {
	if l == lb.SSLCompatibilityLevelSslCompatibilityLevelUnknown {
		return ""
	}
	return string(l)
}

func (r *mqlScalewayLb) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

// privateNetworks lists the Private Networks the load balancer is attached
// to. The load balancer listing counts its attachments, so one without any
// costs no request.
func (r *mqlScalewayLb) privateNetworks() ([]any, error) {
	if r.cachePrivateNetworkCount == 0 {
		return []any{}, nil
	}
	resp, err := lbAPI(r.MqlRuntime).ListLBPrivateNetworks(&lb.ZonedAPIListLBPrivateNetworksRequest{
		Zone: scw.Zone(r.Zone.Data),
		LBID: r.Id.Data,
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permLBReadOnly)
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	pns := rt.GetPrivateNetworks()
	if pns.Error != nil {
		return nil, pns.Error
	}
	return pickIndexed(r.MqlRuntime, pns.Data, lbPrivateNetworkIDs(resp.PrivateNetwork), func(pn *mqlScalewayVpcPrivateNetwork) string { return pn.Id.Data })
}

// lbPrivateNetworkIDs returns the Private Network ids of a load balancer's
// attachments, in listing order.
func lbPrivateNetworkIDs(attachments []*lb.PrivateNetwork) []string {
	ids := make([]string, 0, len(attachments))
	for _, a := range attachments {
		if a != nil && a.PrivateNetworkID != "" {
			ids = append(ids, a.PrivateNetworkID)
		}
	}
	return ids
}

// loadBalancers lists the load balancers attached to the Private Network.
func (r *mqlScalewayVpcPrivateNetwork) loadBalancers() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	lbs := rt.GetLoadBalancers()
	if lbs.Error != nil {
		return nil, lbs.Error
	}
	out := []any{}
	for _, e := range lbs.Data {
		l := e.(*mqlScalewayLb)
		if l.cachePrivateNetworkCount == 0 {
			continue
		}
		pns := l.GetPrivateNetworks()
		if pns.Error != nil {
			return nil, pns.Error
		}
		for _, pn := range pns.Data {
			if pn.(*mqlScalewayVpcPrivateNetwork).Id.Data == r.Id.Data {
				out = append(out, l)
				break
			}
		}
	}
	return out, nil
}

// ---- frontends ----

type mqlScalewayLbFrontendInternal struct {
	cacheLB             *mqlScalewayLb
	cacheZone           string
	cacheBackendID      string
	cacheCertificateIDs []string
}

func (r *mqlScalewayLb) frontends() ([]any, error) {
	resp, err := lbAPI(r.MqlRuntime).ListFrontends(&lb.ZonedAPIListFrontendsRequest{
		Zone: scw.Zone(r.Zone.Data),
		LBID: r.Id.Data,
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permLBReadOnly)
	}
	out := make([]any, 0, len(resp.Frontends))
	for _, f := range resp.Frontends {
		if f == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.lb.frontend", frontendArgs(f))
		if err != nil {
			return nil, err
		}
		mf := res.(*mqlScalewayLbFrontend)
		mf.cacheLB = r
		mf.cacheZone = r.Zone.Data
		if f.Backend != nil {
			mf.cacheBackendID = f.Backend.ID
		}
		mf.cacheCertificateIDs = f.CertificateIDs
		out = append(out, res)
	}
	return out, nil
}

func frontendArgs(f *lb.Frontend) map[string]*llx.RawData {
	timeout := llx.NilData
	if f.TimeoutClient != nil {
		timeout = llx.IntData(int64(*f.TimeoutClient / time.Second))
	}
	rateLimit := llx.NilData
	if f.ConnectionRateLimit != nil {
		rateLimit = llx.IntData(int64(*f.ConnectionRateLimit))
	}
	return map[string]*llx.RawData{
		"__id":                 llx.StringData("scaleway.lb.frontend/" + string(f.Zone) + "/" + f.ID),
		"id":                   llx.StringData(f.ID),
		"name":                 llx.StringData(f.Name),
		"inboundPort":          llx.IntData(int64(f.InboundPort)),
		"clientTimeoutSeconds": timeout,
		"tlsEnabled":           llx.BoolData(len(f.CertificateIDs) > 0),
		"http3Enabled":         llx.BoolData(f.EnableHTTP3),
		"accessLogsEnabled":    llx.BoolData(f.EnableAccessLogs),
		"connectionRateLimit":  rateLimit,
		"createdAt":            llx.TimeDataPtr(f.CreatedAt),
		"updatedAt":            llx.TimeDataPtr(f.UpdatedAt),
	}
}

func (r *mqlScalewayLbFrontend) lb() (*mqlScalewayLb, error) {
	if r.cacheLB == nil {
		r.Lb.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return r.cacheLB, nil
}

func (r *mqlScalewayLbFrontend) backend() (*mqlScalewayLbBackend, error) {
	if r.cacheLB == nil {
		r.Backend.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	backends := r.cacheLB.GetBackends()
	if backends.Error != nil {
		return nil, backends.Error
	}
	b, ok, err := lookupByID(r.MqlRuntime, backends.Data, r.cacheBackendID, func(b *mqlScalewayLbBackend) string { return b.Id.Data })
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Backend.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return b, nil
}

func (r *mqlScalewayLbFrontend) certificates() ([]any, error) {
	if r.cacheLB == nil {
		return []any{}, nil
	}
	certs := r.cacheLB.GetCertificates()
	if certs.Error != nil {
		return nil, certs.Error
	}
	return pickIndexed(r.MqlRuntime, certs.Data, r.cacheCertificateIDs, func(c *mqlScalewayLbCertificate) string { return c.Id.Data })
}

func (r *mqlScalewayLbFrontend) aclRules() ([]any, error) {
	// An empty zone makes the SDK fall back to the client's default zone,
	// which would list the ACLs of the wrong zone (usually none) and read
	// as "no ACL rules".
	if r.cacheZone == "" {
		return nil, fmt.Errorf("scaleway.lb.frontend %q has no zone to list its ACL rules in", r.Id.Data)
	}
	resp, err := lbAPI(r.MqlRuntime).ListACLs(&lb.ZonedAPIListACLsRequest{
		Zone:       scw.Zone(r.cacheZone),
		FrontendID: r.Id.Data,
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permLBReadOnly)
	}
	return aclsToDicts(resp.ACLs), nil
}

// aclsToDicts maps a frontend's ACL rules in evaluation order. The API
// can only order by creation date or name, while the load balancer
// evaluates rules by ascending index, so they are sorted here.
func aclsToDicts(acls []*lb.ACL) []any {
	sorted := make([]*lb.ACL, 0, len(acls))
	for _, a := range acls {
		if a != nil {
			sorted = append(sorted, a)
		}
	}
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Index < sorted[j].Index })
	out := make([]any, 0, len(sorted))
	for _, a := range sorted {
		rule := map[string]any{
			"name":  a.Name,
			"index": int64(a.Index),
		}
		if a.Action != nil {
			rule["action"] = string(a.Action.Type)
		}
		if m := a.Match; m != nil {
			subnets := []any{}
			for _, sn := range m.IPSubnet {
				if sn != nil {
					subnets = append(subnets, *sn)
				}
			}
			values := []any{}
			for _, v := range m.HTTPFilterValue {
				if v != nil {
					values = append(values, *v)
				}
			}
			rule["ipSubnets"] = subnets
			rule["httpFilter"] = string(m.HTTPFilter)
			rule["httpFilterValues"] = values
			rule["invert"] = m.Invert
		}
		out = append(out, rule)
	}
	return out
}

// ---- backends ----

type mqlScalewayLbBackendInternal struct {
	cacheLB *mqlScalewayLb
}

func (r *mqlScalewayLb) backends() ([]any, error) {
	resp, err := lbAPI(r.MqlRuntime).ListBackends(&lb.ZonedAPIListBackendsRequest{
		Zone: scw.Zone(r.Zone.Data),
		LBID: r.Id.Data,
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permLBReadOnly)
	}
	out := make([]any, 0, len(resp.Backends))
	for _, b := range resp.Backends {
		if b == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.lb.backend", backendArgs(b))
		if err != nil {
			return nil, err
		}
		res.(*mqlScalewayLbBackend).cacheLB = r
		out = append(out, res)
	}
	return out, nil
}

func backendArgs(b *lb.Backend) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                  llx.StringData("scaleway.lb.backend/" + string(b.Zone) + "/" + b.ID),
		"id":                    llx.StringData(b.ID),
		"name":                  llx.StringData(b.Name),
		"forwardProtocol":       llx.StringData(string(b.ForwardProtocol)),
		"forwardPort":           llx.IntData(int64(b.ForwardPort)),
		"proxyProtocol":         llx.StringData(enumString(b.ProxyProtocol)),
		"sslBridging":           llx.BoolData(b.SslBridging != nil && *b.SslBridging),
		"ignoreSslServerVerify": llx.BoolData(b.IgnoreSslServerVerify != nil && *b.IgnoreSslServerVerify),
		"serverIps":             llx.ArrayData(strsToAny(b.Pool), types.String),
		"createdAt":             llx.TimeDataPtr(b.CreatedAt),
		"updatedAt":             llx.TimeDataPtr(b.UpdatedAt),
	}
}

func (r *mqlScalewayLbBackend) lb() (*mqlScalewayLb, error) {
	if r.cacheLB == nil {
		r.Lb.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return r.cacheLB, nil
}

// ---- certificates ----

func (r *mqlScalewayLb) certificates() ([]any, error) {
	resp, err := lbAPI(r.MqlRuntime).ListCertificates(&lb.ZonedAPIListCertificatesRequest{
		Zone: scw.Zone(r.Zone.Data),
		LBID: r.Id.Data,
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permLBReadOnly)
	}
	out := make([]any, 0, len(resp.Certificates))
	for _, c := range resp.Certificates {
		if c == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.lb.certificate", certificateArgs(c))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// certificateArgs maps a certificate's metadata. The certificate chain and
// private key of a custom certificate are never read.
func certificateArgs(c *lb.Certificate) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                    llx.StringData("scaleway.lb.certificate/" + string(c.Zone) + "/" + c.ID),
		"id":                      llx.StringData(c.ID),
		"name":                    llx.StringData(c.Name),
		"type":                    llx.StringData(string(c.Type)),
		"status":                  llx.StringData(string(c.Status)),
		"statusDetails":           llx.StringData(strPtr(c.StatusDetails)),
		"commonName":              llx.StringData(c.CommonName),
		"subjectAlternativeNames": llx.ArrayData(strsToAny(c.SubjectAlternativeName), types.String),
		"fingerprint":             llx.StringData(c.Fingerprint),
		"notBefore":               llx.TimeDataPtr(c.NotValidBefore),
		"notAfter":                llx.TimeDataPtr(c.NotValidAfter),
		"createdAt":               llx.TimeDataPtr(c.CreatedAt),
		"updatedAt":               llx.TimeDataPtr(c.UpdatedAt),
	}
}
