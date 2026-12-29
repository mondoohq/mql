// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"github.com/linode/linodego"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

type mqlLinodeInstanceInternal struct {
	cacheLkeClusterID int
}

// mqlLinodeInstanceInterfaceInternal marks a Linode interface, the only kind
// a firewall attaches to directly, and keeps the ids of the VPC and subnet a
// VPC interface is in, zero for any other interface.
type mqlLinodeInstanceInterfaceInternal struct {
	cacheLinodeInterface bool
	cacheVpcId           int
	cacheSubnetId        int
}

// cgnat is the shared address space of RFC 6598, which is not routable on
// the internet and which net/netip does not count as private.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// isPublicAddr reports whether an address is routable on the internet: a
// global unicast address outside the private (RFC 1918, RFC 4193) and shared
// (RFC 6598) ranges.
func isPublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a)
}

// splitIPv4 sorts IPv4 addresses into those routable on the internet and the
// rest, keeping their order. Entries that are not IPv4 addresses are in
// neither list.
func splitIPv4(addrs []string) (public, private []string) {
	public, private = []string{}, []string{}
	for _, s := range addrs {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Unmap().Is4() {
			continue
		}
		if isPublicAddr(a) {
			public = append(public, s)
		} else {
			private = append(private, s)
		}
	}
	return public, private
}

// isPublicIPv6 reports whether the instance's SLAAC address, which the API
// renders with its prefix length (`2600:3c01::f03c:91ff:fe24:3a2f/128`), is
// routable on the internet.
func isPublicIPv6(s string) bool {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().Is6() && !p.Addr().Is4In6() && isPublicAddr(p.Addr())
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is6() && !a.Is4In6() && isPublicAddr(a)
}

func (r *mqlLinode) instances() ([]any, error) {
	instances, err := conn(r.MqlRuntime).Client().ListInstances(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeLinodes)
	}
	out := make([]any, 0, len(instances))
	for i := range instances {
		res, err := newMqlLinodeInstance(r.MqlRuntime, &instances[i])
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// ipStrings renders the instance addresses, skipping nil entries.
func ipStrings(ips []*net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		out = append(out, ip.String())
	}
	return out
}

func newMqlLinodeInstance(runtime *plugin.Runtime, in *linodego.Instance) (*mqlLinodeInstance, error) {
	backupsEnabled, backupsAvailable := false, false
	backupsLast, backupsDay, backupsWindow := llx.NilData, llx.NilData, llx.NilData
	if b := in.Backups; b != nil {
		backupsEnabled = b.Enabled
		backupsAvailable = b.Available
		backupsLast = llx.TimeDataPtr(b.LastSuccessful)
		backupsDay = optString(b.Schedule.Day)
		backupsWindow = optString(b.Schedule.Window)
	}
	ipv4 := ipStrings(in.IPv4)
	publicIPv4, privateIPv4 := splitIPv4(ipv4)
	res, err := CreateResource(runtime, "linode.instance", map[string]*llx.RawData{
		"__id":                  llx.StringData(fmt.Sprintf("linode.instance/%d", in.ID)),
		"id":                    llx.IntData(in.ID),
		"label":                 llx.StringData(in.Label),
		"region":                llx.StringData(in.Region),
		"image":                 optString(in.Image),
		"type":                  llx.StringData(in.Type),
		"status":                llx.StringData(string(in.Status)),
		"hypervisor":            optString(in.Hypervisor),
		"ipv4":                  strArrayData(ipv4),
		"ipv6":                  optString(in.IPv6),
		"publicIpv4":            strArrayData(publicIPv4),
		"privateIpv4":           strArrayData(privateIPv4),
		"hasPublicIp":           llx.BoolData(len(publicIPv4) > 0 || isPublicIPv6(in.IPv6)),
		"interfaceGeneration":   optString(string(in.InterfaceGeneration)),
		"tags":                  strArrayData(in.Tags),
		"createdAt":             llx.TimeDataPtr(in.Created),
		"updatedAt":             llx.TimeDataPtr(in.Updated),
		"backupsEnabled":        llx.BoolData(backupsEnabled),
		"backupsAvailable":      llx.BoolData(backupsAvailable),
		"lastBackupAt":          backupsLast,
		"backupsScheduleDay":    backupsDay,
		"backupsScheduleWindow": backupsWindow,
		"watchdogEnabled":       llx.BoolData(in.WatchdogEnabled),
		"diskEncrypted":         enabledFlag(string(in.DiskEncryption)),
		"hasUserData":           llx.BoolData(in.HasUserData),
		"maintenancePolicy":     optString(in.MaintenancePolicy),
	})
	if err != nil {
		return nil, err
	}
	m := res.(*mqlLinodeInstance)
	m.cacheLkeClusterID = in.LKEClusterID
	return m, nil
}

func (r *mqlLinodeInstance) id() (string, error) {
	return fmt.Sprintf("linode.instance/%d", r.Id.Data), nil
}

func (r *mqlLinodeInstance) lkeCluster() (*mqlLinodeLkeCluster, error) {
	if r.cacheLkeClusterID == 0 {
		r.LkeCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := rt.lkeClusterIndex()
	if err != nil {
		return nil, err
	}
	if cl, ok := idx[int64(r.cacheLkeClusterID)]; ok {
		return cl, nil
	}
	r.LkeCluster.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// firewalls reads the instance's firewalls from the reverse index over the
// account's firewall list, so it costs no call beyond that list.
func (r *mqlLinodeInstance) firewalls() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return rt.firewallsOfInstance(r.Id.Data)
}

func (r *mqlLinodeInstance) volumes() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return rt.volumesOfInstance(r.Id.Data)
}

// internetReachable combines the public addresses of the instance with the
// firewall list, so it costs no call beyond that list.
func (r *mqlLinodeInstance) internetReachable() (bool, error) {
	if !r.HasPublicIp.Data {
		return false, nil
	}
	fws := r.GetFirewalls()
	if fws.Error != nil {
		return false, fws.Error
	}
	return reachableThrough(fws.Data), nil
}

// reachableThrough reports whether the firewalls attached to an instance
// leave it open to the internet: none of them is enabled, or an enabled one
// admits inbound traffic from every address.
func reachableThrough(firewalls []any) bool {
	enabled := 0
	for _, x := range firewalls {
		fw := x.(*mqlLinodeFirewall)
		if fw.Status.Data != string(linodego.FirewallEnabled) {
			continue
		}
		enabled++
		if admitsAnyInbound(fw.cacheRules) {
			return true
		}
	}
	return enabled == 0
}

// interfaces reads the Linode interfaces of an instance of that generation,
// and otherwise the interfaces of its configuration profiles.
func (r *mqlLinodeInstance) interfaces() ([]any, error) {
	client := conn(r.MqlRuntime).Client()
	linodeID := int(r.Id.Data)
	out := []any{}
	if r.InterfaceGeneration.Data == string(linodego.GenerationLinode) {
		ifaces, err := listLinodeInterfaces(client, linodeID)
		if err != nil {
			return nil, classifyError(err, scopeLinodes)
		}
		for i := range ifaces {
			in := &ifaces[i]
			res, err := r.newInterface(linodeInterfaceArgs(linodeID, in), true)
			if err != nil {
				return nil, err
			}
			if in.VPC != nil {
				res.cacheVpcId, res.cacheSubnetId = in.VPC.VPCID, in.VPC.SubnetID
			}
			out = append(out, res)
		}
		return out, nil
	}
	configs, err := client.ListInstanceConfigs(ctx(), linodeID, allPages())
	if err != nil {
		return nil, classifyError(err, scopeLinodes)
	}
	for i := range configs {
		for j := range configs[i].Interfaces {
			in := &configs[i].Interfaces[j]
			res, err := r.newInterface(configInterfaceArgs(linodeID, configs[i].ID, in), false)
			if err != nil {
				return nil, err
			}
			res.cacheVpcId, res.cacheSubnetId = derefInt(in.VPCID), derefInt(in.SubnetID)
			out = append(out, res)
		}
	}
	return out, nil
}

// maxInterfacePages bounds the walk over the interface list, so a server
// that keeps announcing another page cannot hold a scan forever.
const maxInterfacePages = 100

// listLinodeInterfaces reads the Linode interfaces of an instance. The API
// reference documents the list under an `interfaces` key without paging,
// while linodego v1.69.1 decodes the paged `data` envelope of every other
// list and would read the documented answer as an empty list. An answer
// with the `interfaces` key is the whole list; otherwise every page of the
// `data` envelope is read.
func listLinodeInterfaces(client *linodego.Client, linodeID int) ([]linodego.LinodeInterface, error) {
	var out []linodego.LinodeInterface
	for page := 1; page <= maxInterfacePages; page++ {
		// Interfaces is a pointer to tell an absent key from an empty list.
		var body struct {
			Interfaces *[]linodego.LinodeInterface `json:"interfaces"`
			Data       []linodego.LinodeInterface  `json:"data"`
			Pages      int                         `json:"pages"`
		}
		resp, err := client.R(ctx()).
			SetResult(&body).
			SetQueryParam("page", strconv.Itoa(page)).
			SetQueryParam("page_size", strconv.Itoa(pageSize)).
			Get(fmt.Sprintf("linode/instances/%d/interfaces", linodeID))
		if err != nil {
			return nil, linodego.NewError(err)
		}
		if resp.IsError() {
			return nil, linodego.NewError(resp)
		}
		// The documented shape holds the whole list in one answer.
		if page == 1 && body.Interfaces != nil {
			return *body.Interfaces, nil
		}
		out = append(out, body.Data...)
		// A paged answer ends at its last page, or, when it does not say how
		// many pages there are, at the first page without items.
		if len(body.Data) == 0 || (body.Pages > 0 && page >= body.Pages) {
			break
		}
	}
	return out, nil
}

func (r *mqlLinodeInstance) newInterface(args map[string]*llx.RawData, linodeInterface bool) (*mqlLinodeInstanceInterface, error) {
	res, err := CreateResource(r.MqlRuntime, "linode.instance.interface", args)
	if err != nil {
		return nil, err
	}
	m := res.(*mqlLinodeInstanceInterface)
	m.cacheLinodeInterface = linodeInterface
	return m, nil
}

// derefInt reads an optional id, zero when it is absent.
func derefInt(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// linodeInterfaceArgs maps a Linode interface, whose purpose is the one of
// `public`, `vpc` and `vlan` that is set.
func linodeInterfaceArgs(linodeID int, in *linodego.LinodeInterface) map[string]*llx.RawData {
	purpose := ""
	vlanLabel, ipam := llx.NilData, llx.NilData
	addrs, nat, ranges := []string{}, []string{}, []string{}
	switch {
	case in.VPC != nil:
		purpose = string(linodego.InterfacePurposeVPC)
		for _, a := range in.VPC.IPv4.Addresses {
			addrs = append(addrs, a.Address)
			if a.NAT1To1Address != nil && *a.NAT1To1Address != "" {
				nat = append(nat, *a.NAT1To1Address)
			}
		}
		for _, rg := range in.VPC.IPv4.Ranges {
			ranges = append(ranges, rg.Range)
		}
	case in.VLAN != nil:
		purpose = string(linodego.InterfacePurposeVLAN)
		vlanLabel = optString(in.VLAN.VLANLabel)
		if in.VLAN.IPAMAddress != nil {
			ipam = optString(*in.VLAN.IPAMAddress)
		}
	case in.Public != nil:
		purpose = string(linodego.InterfacePurposePublic)
		if in.Public.IPv4 != nil {
			for _, a := range in.Public.IPv4.Addresses {
				addrs = append(addrs, a.Address)
			}
		}
	}
	primary := false
	if d := in.DefaultRoute; d != nil {
		primary = (d.IPv4 != nil && *d.IPv4) || (d.IPv6 != nil && *d.IPv6)
	}
	return map[string]*llx.RawData{
		"__id":             llx.StringData(fmt.Sprintf("linode.instance/%d/interface/%d", linodeID, in.ID)),
		"id":               llx.IntData(in.ID),
		"generation":       llx.StringData(string(linodego.GenerationLinode)),
		"configId":         llx.NilData,
		"purpose":          optString(purpose),
		"active":           llx.BoolData(true),
		"primary":          llx.BoolData(primary),
		"macAddress":       optString(in.MACAddress),
		"vlanLabel":        vlanLabel,
		"ipamAddress":      ipam,
		"ipv4Addresses":    strArrayData(addrs),
		"nat1To1Addresses": strArrayData(nat),
		"ipRanges":         strArrayData(ranges),
	}
}

// configInterfaceArgs maps an interface of a configuration profile. The
// label of such an interface is the label of its VLAN.
func configInterfaceArgs(linodeID, configID int, in *linodego.InstanceConfigInterface) map[string]*llx.RawData {
	vlanLabel := llx.NilData
	if in.Purpose == linodego.InterfacePurposeVLAN {
		vlanLabel = optString(in.Label)
	}
	addrs, nat := []string{}, []string{}
	if v := in.IPv4; v != nil {
		if v.VPC != "" {
			addrs = append(addrs, v.VPC)
		}
		if v.NAT1To1 != nil && *v.NAT1To1 != "" {
			nat = append(nat, *v.NAT1To1)
		}
	}
	ranges := in.IPRanges
	if ranges == nil {
		ranges = []string{}
	}
	return map[string]*llx.RawData{
		"__id":             llx.StringData(fmt.Sprintf("linode.instance/%d/config/%d/interface/%d", linodeID, configID, in.ID)),
		"id":               llx.IntData(in.ID),
		"generation":       llx.StringData(string(linodego.GenerationLegacyConfig)),
		"configId":         llx.IntData(configID),
		"purpose":          llx.StringData(string(in.Purpose)),
		"active":           llx.BoolData(in.Active),
		"primary":          llx.BoolData(in.Primary),
		"macAddress":       llx.NilData,
		"vlanLabel":        vlanLabel,
		"ipamAddress":      optString(in.IPAMAddress),
		"ipv4Addresses":    strArrayData(addrs),
		"nat1To1Addresses": strArrayData(nat),
		"ipRanges":         strArrayData(ranges),
	}
}

// firewalls reads the firewalls attached to a Linode interface from the
// reverse index over the account's firewall list. Only a Linode interface is
// a firewall device of its own; the firewall of an instance with
// configuration profile interfaces attaches to the instance.
func (r *mqlLinodeInstanceInterface) firewalls() ([]any, error) {
	if !r.cacheLinodeInterface {
		return []any{}, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return rt.firewallsOfInterface(r.Id.Data)
}

// instancesByID returns the root instances with the given ids, in the order
// the ids are given, skipping ids the list does not hold.
func instancesByID(runtime *plugin.Runtime, ids []int) ([]any, error) {
	out := []any{}
	if len(ids) == 0 {
		return out, nil
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := rt.instanceIndex()
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if x, ok := idx[int64(id)]; ok {
			out = append(out, x)
		}
	}
	return out, nil
}
