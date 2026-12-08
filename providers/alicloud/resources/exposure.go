// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/netip"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/netx"
)

// publicNetworkAccess reports whether the ECS instance carries a
// directly-assigned public IP address or an associated elastic IP address.
// Security-group rules are not considered.
func (i *mqlAlicloudEcsInstance) publicNetworkAccess() (bool, error) {
	if len(i.PublicIpAddresses.Data) > 0 {
		return true, nil
	}
	if strings.TrimSpace(i.EipAddress.Data) != "" {
		return true, nil
	}
	return false, nil
}

// internetExposed is the deprecated name of publicNetworkAccess.
func (i *mqlAlicloudEcsInstance) internetExposed() (bool, error) {
	return i.publicNetworkAccess()
}

// isInternetFacing reports whether a load balancer address type designates a
// public (internet-facing) endpoint. Shared by the CLB, ALB, and NLB accessors.
func isInternetFacing(addressType string) bool {
	return strings.EqualFold(strings.TrimSpace(addressType), "internet")
}

// publicNetworkAccess reports whether the CLB instance has a public address,
// which is the case when its address type is internet.
func (l *mqlAlicloudSlbLoadBalancer) publicNetworkAccess() (bool, error) {
	return isInternetFacing(l.AddressType.Data), nil
}

// internetFacing is the deprecated name of publicNetworkAccess.
func (l *mqlAlicloudSlbLoadBalancer) internetFacing() (bool, error) {
	return l.publicNetworkAccess()
}

// publicNetworkAccess reports whether the ALB has a public address, which is
// the case when its address type is Internet.
func (l *mqlAlicloudAlbLoadBalancer) publicNetworkAccess() (bool, error) {
	return isInternetFacing(l.AddressType.Data), nil
}

// internetFacing is the deprecated name of publicNetworkAccess.
func (l *mqlAlicloudAlbLoadBalancer) internetFacing() (bool, error) {
	return l.publicNetworkAccess()
}

// publicNetworkAccess reports whether the NLB has a public address, which is
// the case when its address type is Internet.
func (l *mqlAlicloudNlbLoadBalancer) publicNetworkAccess() (bool, error) {
	return isInternetFacing(l.AddressType.Data), nil
}

// internetFacing is the deprecated name of publicNetworkAccess.
func (l *mqlAlicloudNlbLoadBalancer) internetFacing() (bool, error) {
	return l.publicNetworkAccess()
}

// ---------------------------------------------------------------------------
// alicloud.slb.loadBalancer.internetReachable
// ---------------------------------------------------------------------------

// clbListenerAccess is what decides whether a CLB listener admits the
// internet: whether it runs, its access control settings, and the address
// entries of every access control list bound to it.
type clbListenerAccess struct {
	status    string
	aclStatus string
	aclType   string
	// entries is the union of the entries of the listener's lists.
	entries []string
	// entriesKnown is false when a bound list, or its entries, could not be
	// read.
	entriesKnown bool
}

// strictAddressSet reads deny-list entries never wider than written: a CIDR
// with host bits set, an IPv4-mapped IPv6 address or prefix, an address with
// a zone, and anything that is neither a CIDR nor a single address (a range,
// a hostname) are dropped. A deny list read this way blocks at most what it
// names.
func strictAddressSet(entries []string) netx.AddressSet {
	kept := make([]string, 0, len(entries))
	for _, e := range entries {
		s := strings.TrimSpace(e)
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil || p != p.Masked() || p.Addr().Is4In6() {
				continue
			}
			kept = append(kept, p.String())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" || a.Is4In6() {
			continue
		}
		kept = append(kept, a.String())
	}
	set, _ := netx.ParseAddressSet(kept, netx.ParseOptions{})
	return set
}

// allAddresses is every IPv4 and IPv6 address, the set a deny list is
// subtracted from.
var allAddresses, _ = netx.ParseAddressSet([]string{"0.0.0.0/0", "::/0"}, netx.ParseOptions{})

// familyAdmitsInternet judges a set in the address family a load balancer
// serves: ipv4 or ipv6, and either one when the family is not reported.
func familyAdmitsInternet(set netx.AddressSet, ipVersion string) bool {
	switch strings.ToLower(strings.TrimSpace(ipVersion)) {
	case "ipv4":
		return set.AdmitsInternetIPv4()
	case "ipv6":
		return set.AdmitsInternetIPv6()
	default:
		return set.AdmitsInternet()
	}
}

// clbListenerAdmitsInternet reports whether one listener forwards requests
// from the internet. A stopped listener forwards nothing. With access control
// off it forwards every request. A white list forwards only requests from its
// entries, judged together; a black list drops requests from its entries,
// read strictly, and forwards the rest. known is false when access control is
// on but the lists could not be read, or the list type is not one of the two.
func clbListenerAdmitsInternet(l clbListenerAccess, ipVersion string) (open, known bool) {
	if strings.EqualFold(strings.TrimSpace(l.status), "stopped") {
		return false, true
	}
	if !strings.EqualFold(strings.TrimSpace(l.aclStatus), "on") {
		return true, true
	}
	if !l.entriesKnown {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(l.aclType)) {
	case "white":
		set, _ := netx.ParseAddressSet(l.entries, netx.ParseOptions{})
		return familyAdmitsInternet(set, ipVersion), true
	case "black":
		return familyAdmitsInternet(allAddresses.Subtract(strictAddressSet(l.entries)), ipVersion), true
	default:
		return false, false
	}
}

// clbInternetReachable reports whether an internet-facing CLB has a listener
// that admits the internet. One such listener is enough; when none does but
// one could not be judged, the answer is not known.
func clbInternetReachable(addressType, ipVersion string, listeners []clbListenerAccess) (reachable, known bool) {
	if !isInternetFacing(addressType) {
		return false, true
	}
	unknown := false
	for _, l := range listeners {
		open, ok := clbListenerAdmitsInternet(l, ipVersion)
		if !ok {
			unknown = true
			continue
		}
		if open {
			return true, true
		}
	}
	return false, !unknown
}

// listenerAccess reads a listener's access control lists. The lists come from
// alicloud.slb.acls, fetched once for the scan; a list the listener names that
// is not there, or whose entries cannot be read, leaves the entries unknown.
func (r *mqlAlicloudSlbListener) listenerAccess(acls *plugin.TValue[[]any]) clbListenerAccess {
	l := clbListenerAccess{
		status:       r.Status.Data,
		aclStatus:    r.AclStatus.Data,
		aclType:      r.AclType.Data,
		entriesKnown: true,
	}
	if !strings.EqualFold(strings.TrimSpace(l.aclStatus), "on") || strings.EqualFold(strings.TrimSpace(l.status), "stopped") {
		return l
	}
	wanted := map[string]bool{}
	if id := r.AclId.Data; id != "" {
		wanted[id] = false
	}
	for _, entry := range r.AclIds.Data {
		if id, ok := entry.(string); ok && id != "" {
			wanted[id] = false
		}
	}
	if len(wanted) == 0 || acls == nil || acls.Error != nil {
		l.entriesKnown = false
		return l
	}
	for _, entry := range acls.Data {
		acl, ok := entry.(*mqlAlicloudSlbAcl)
		if !ok {
			continue
		}
		if _, match := wanted[acl.AclId.Data]; !match {
			continue
		}
		entries, err := acl.aclEntries()
		if err != nil {
			l.entriesKnown = false
			return l
		}
		wanted[acl.AclId.Data] = true
		l.entries = append(l.entries, whitelistEntries(entries)...)
	}
	for _, found := range wanted {
		if !found {
			l.entriesKnown = false
		}
	}
	return l
}

func (r *mqlAlicloudSlbLoadBalancer) internetReachable() (bool, error) {
	if !isInternetFacing(r.AddressType.Data) {
		return false, nil
	}
	listeners := r.GetListeners()
	if listeners.Error != nil {
		return false, listeners.Error
	}

	var acls *plugin.TValue[[]any]
	access := make([]clbListenerAccess, 0, len(listeners.Data))
	for _, entry := range listeners.Data {
		listener, ok := entry.(*mqlAlicloudSlbListener)
		if !ok {
			continue
		}
		if acls == nil && strings.EqualFold(strings.TrimSpace(listener.AclStatus.Data), "on") {
			slb, err := CreateResource(r.MqlRuntime, "alicloud.slb", map[string]*llx.RawData{})
			if err != nil {
				return false, err
			}
			list := slb.(*mqlAlicloudSlb).GetAcls()
			acls = list
		}
		access = append(access, listener.listenerAccess(acls))
	}

	reachable, known := clbInternetReachable(r.AddressType.Data, r.AddressIPVersion.Data, access)
	if !known {
		r.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return reachable, nil
}

// ---------------------------------------------------------------------------
// alicloud.polardb.cluster
// ---------------------------------------------------------------------------

// polardbHasPublicEndpoint reports whether any endpoint address of a cluster
// is public.
func polardbHasPublicEndpoint(endpoints []any) bool {
	for _, e := range endpoints {
		d, ok := e.(map[string]any)
		if !ok {
			continue
		}
		if t, ok := d["addressType"].(string); ok && strings.EqualFold(strings.TrimSpace(t), "Public") {
			return true
		}
	}
	return false
}

func (r *mqlAlicloudPolardbCluster) publicNetworkAccess() (bool, error) {
	endpoints := r.GetEndpoints()
	if endpoints.Error != nil {
		return false, endpoints.Error
	}
	return polardbHasPublicEndpoint(endpoints.Data), nil
}

// internetReachable combines the public endpoint with the cluster and project
// whitelists, judged together. The whitelists are read only when the cluster
// has a public endpoint.
func (r *mqlAlicloudPolardbCluster) internetReachable() (bool, error) {
	public := r.GetPublicNetworkAccess()
	if public.Error != nil {
		return false, public.Error
	}
	if !public.Data {
		return false, nil
	}
	cluster, project, err := r.fetchAccessWhitelists()
	if err != nil {
		return false, err
	}
	entries := append(whitelistEntries(cluster), whitelistEntries(project)...)
	return whitelistAdmitsInternet(entries), nil
}

// ---------------------------------------------------------------------------
// alicloud.es.instance
// ---------------------------------------------------------------------------

// esInternetReachable reports whether the cluster endpoint or the Kibana
// console admits the internet: each is judged on its own whitelist, and only
// when it answers publicly. An empty whitelist admits no client.
func esInternetReachable(publicEnabled bool, publicWhitelist []string, kibanaPublicEnabled bool, kibanaWhitelist []string) bool {
	if publicEnabled && whitelistAdmitsInternet(publicWhitelist) {
		return true
	}
	return kibanaPublicEnabled && whitelistAdmitsInternet(kibanaWhitelist)
}

func (r *mqlAlicloudEsInstance) publicNetworkAccess() (bool, error) {
	d, err := r.detailFor()
	if err != nil {
		return false, err
	}
	if d == nil {
		r.PublicNetworkAccess.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return esInternetExposed(d.EnablePublic != nil && *d.EnablePublic, d.EnableKibanaPublicNetwork != nil && *d.EnableKibanaPublicNetwork), nil
}

func (r *mqlAlicloudEsInstance) internetReachable() (bool, error) {
	d, err := r.detailFor()
	if err != nil {
		return false, err
	}
	if d == nil {
		r.InternetReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return esInternetReachable(
		d.EnablePublic != nil && *d.EnablePublic, whitelistEntries(esStrings(d.PublicIpWhitelist)),
		d.EnableKibanaPublicNetwork != nil && *d.EnableKibanaPublicNetwork, whitelistEntries(esStrings(d.KibanaIPWhitelist)),
	), nil
}
