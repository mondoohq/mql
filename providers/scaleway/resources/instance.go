// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net"
	"slices"
	"sort"
	"strconv"
	"sync"

	instance "github.com/scaleway/scaleway-sdk-go/api/instance/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

func instanceAPI(runtime *plugin.Runtime) *instance.API {
	return instance.NewAPI(conn(runtime).Client())
}

// listInstanceZones lists an Instance collection in every zone of the
// connection.
func listInstanceZones[T any](runtime *plugin.Runtime, list func(api *instance.API, org *string, z scw.Zone) ([]T, error)) ([]T, error) {
	api := instanceAPI(runtime)
	org := conn(runtime).OrganizationID()
	return listAllZones(runtime, api.Zones(), permInstancesReadOnly, func(z scw.Zone) ([]T, error) {
		return list(api, &org, z)
	})
}

// ipString renders an IP address, or "" when it is absent.
func ipString(ip net.IP) string {
	if len(ip) == 0 {
		return ""
	}
	return ip.String()
}

// ipNetString renders a CIDR prefix, or "" when it is absent.
func ipNetString(n scw.IPNet) string {
	if len(n.IP) == 0 {
		return ""
	}
	return n.String()
}

// ---- servers ----

type mqlScalewayInstanceServerInternal struct {
	cacheProjectID       string
	cacheSecurityGroupID string
	cachePublicIPIDs     []string
	cacheVolumeIDs       []string
	// cachePrivateNetworkIDs holds the Private Networks of the server's
	// private NICs.
	cachePrivateNetworkIDs []string
	// cacheImage is the image the server answer embeds.
	cacheImage *instance.Image
	// userDataOnce guards cacheUserDataKeys, the names of the server's user
	// data keys, listed once. The content of a key is never fetched.
	userDataOnce      sync.Once
	cacheUserDataKeys []string
	userDataErr       error
}

func (r *mqlScaleway) instanceServers() ([]any, error) {
	servers, err := listInstanceZones(r.MqlRuntime, func(api *instance.API, org *string, z scw.Zone) ([]*instance.Server, error) {
		resp, err := api.ListServers(&instance.ListServersRequest{Zone: z, Organization: org}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Servers, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(servers))
	for _, s := range servers {
		if s == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.instance.server", serverArgs(s))
		if err != nil {
			return nil, err
		}
		srv := res.(*mqlScalewayInstanceServer)
		srv.cacheProjectID = s.Project
		if s.SecurityGroup != nil {
			srv.cacheSecurityGroupID = s.SecurityGroup.ID
		}
		srv.cachePublicIPIDs = serverPublicIPIDs(s)
		srv.cacheVolumeIDs = serverVolumeIDs(s)
		srv.cachePrivateNetworkIDs = serverPrivateNetworkIDs(s)
		srv.cacheImage = s.Image
		out = append(out, res)
	}
	return out, nil
}

func serverArgs(s *instance.Server) map[string]*llx.RawData {
	var imageID, imageName string
	if s.Image != nil {
		imageID, imageName = s.Image.ID, s.Image.Name
	}
	return map[string]*llx.RawData{
		"__id":              llx.StringData("scaleway.instance.server/" + string(s.Zone) + "/" + s.ID),
		"id":                llx.StringData(s.ID),
		"name":              llx.StringData(s.Name),
		"zone":              llx.StringData(string(s.Zone)),
		"type":              llx.StringData(s.CommercialType),
		"state":             llx.StringData(string(s.State)),
		"stateDetail":       llx.StringData(s.StateDetail),
		"hostname":          llx.StringData(s.Hostname),
		"arch":              llx.StringData(enumString(s.Arch)),
		"bootType":          llx.StringData(string(s.BootType)),
		"protected":         llx.BoolData(s.Protected),
		"dynamicIpRequired": llx.BoolData(s.DynamicIPRequired),
		"endOfService":      llx.BoolData(s.EndOfService),
		"imageId":           llx.StringData(imageID),
		"imageName":         llx.StringData(imageName),
		"tags":              llx.ArrayData(tagsToAny(s.Tags), types.String),
		"createdAt":         llx.TimeDataPtr(s.CreationDate),
		"updatedAt":         llx.TimeDataPtr(s.ModificationDate),
	}
}

func serverPublicIPIDs(s *instance.Server) []string {
	ids := make([]string, 0, len(s.PublicIPs))
	for _, ip := range s.PublicIPs {
		if ip != nil && ip.ID != "" {
			ids = append(ids, ip.ID)
		}
	}
	return ids
}

// serverPrivateNetworkIDs returns the Private Networks of the server's
// private NICs, once each.
func serverPrivateNetworkIDs(s *instance.Server) []string {
	ids := []string{}
	for _, nic := range s.PrivateNics {
		if nic != nil && nic.PrivateNetworkID != "" && !slices.Contains(ids, nic.PrivateNetworkID) {
			ids = append(ids, nic.PrivateNetworkID)
		}
	}
	return ids
}

// serverVolumeIDs returns the ids of the server's volumes in slot order
// (the map keys are the slot indexes "0", "1", ...).
func serverVolumeIDs(s *instance.Server) []string {
	slots := make([]string, 0, len(s.Volumes))
	for k := range s.Volumes {
		slots = append(slots, k)
	}
	sort.Slice(slots, func(i, j int) bool {
		a, errA := strconv.Atoi(slots[i])
		b, errB := strconv.Atoi(slots[j])
		if errA != nil || errB != nil {
			return slots[i] < slots[j]
		}
		return a < b
	})
	ids := make([]string, 0, len(slots))
	for _, k := range slots {
		if v := s.Volumes[k]; v != nil && v.ID != "" {
			ids = append(ids, v.ID)
		}
	}
	return ids
}

func (r *mqlScalewayInstanceServer) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayInstanceServer) securityGroup() (*mqlScalewayInstanceSecurityGroup, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	groups := rt.GetInstanceSecurityGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	g, ok, err := lookupByID(r.MqlRuntime, groups.Data, r.cacheSecurityGroupID, func(g *mqlScalewayInstanceSecurityGroup) string { return g.Id.Data })
	if err != nil {
		return nil, err
	}
	if !ok {
		r.SecurityGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return g, nil
}

func (r *mqlScalewayInstanceServer) publicIps() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	ips := rt.GetInstanceIps()
	if ips.Error != nil {
		return nil, ips.Error
	}
	return pickIndexed(r.MqlRuntime, ips.Data, r.cachePublicIPIDs, func(ip *mqlScalewayInstanceIp) string { return ip.Id.Data })
}

func (r *mqlScalewayInstanceServer) volumes() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	vols := rt.GetInstanceVolumes()
	if vols.Error != nil {
		return nil, vols.Error
	}
	return pickIndexed(r.MqlRuntime, vols.Data, r.cacheVolumeIDs, func(v *mqlScalewayInstanceVolume) string { return v.Id.Data })
}

func (r *mqlScalewayInstanceServer) blockVolumes() ([]any, error) {
	if len(r.cacheVolumeIDs) == 0 {
		return []any{}, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	vols := rt.GetBlockVolumes()
	if vols.Error != nil {
		return nil, vols.Error
	}
	return pickIndexed(r.MqlRuntime, vols.Data, r.cacheVolumeIDs, func(v *mqlScalewayBlockVolume) string { return v.Id.Data })
}

// cloudInitUserDataKey is the user data key whose content cloud-init runs at
// first boot.
const cloudInitUserDataKey = "cloud-init"

// listServerUserDataKeys returns the names of a server's user data keys,
// sorted. It lists the names only: the content of a key often holds secrets
// and is never requested. The list call is not paginated.
func listServerUserDataKeys(api *instance.API, zone scw.Zone, serverID string) ([]string, error) {
	resp, err := api.ListServerUserData(&instance.ListServerUserDataRequest{Zone: zone, ServerID: serverID})
	if err != nil {
		return nil, classifyError(err, permInstancesReadOnly)
	}
	return userDataKeyNames(resp), nil
}

// userDataKeyNames returns the key names of a user data listing, sorted and
// once each, without empty names.
func userDataKeyNames(resp *instance.ListServerUserDataResponse) []string {
	keys := []string{}
	if resp == nil {
		return keys
	}
	for _, k := range resp.UserData {
		if k != "" && !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}

func (r *mqlScalewayInstanceServer) fetchUserDataKeys() ([]string, error) {
	r.userDataOnce.Do(func() {
		r.cacheUserDataKeys, r.userDataErr = listServerUserDataKeys(instanceAPI(r.MqlRuntime), scw.Zone(r.Zone.Data), r.Id.Data)
	})
	return r.cacheUserDataKeys, r.userDataErr
}

func (r *mqlScalewayInstanceServer) userDataKeys() ([]any, error) {
	keys, err := r.fetchUserDataKeys()
	if err != nil {
		return nil, err
	}
	return strsToAny(keys), nil
}

// hasCloudInitUserData fails when the keys could not be listed: an unknown
// answer never reads as false.
func (r *mqlScalewayInstanceServer) hasCloudInitUserData() (bool, error) {
	keys, err := r.fetchUserDataKeys()
	if err != nil {
		return false, err
	}
	return hasCloudInitKey(keys), nil
}

// hasCloudInitKey reports whether the cloud-init key is among the key names.
// The match is exact: the metadata service serves a key under the name it
// was stored with.
func hasCloudInitKey(keys []string) bool {
	return slices.Contains(keys, cloudInitUserDataKey)
}

// serverByID resolves a server id through the once-listed servers.
func serverByID(runtime *plugin.Runtime, id string) (*mqlScalewayInstanceServer, bool, error) {
	if id == "" {
		return nil, false, nil
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, false, err
	}
	servers := rt.GetInstanceServers()
	if servers.Error != nil {
		return nil, false, servers.Error
	}
	return lookupByID(runtime, servers.Data, id, func(s *mqlScalewayInstanceServer) string { return s.Id.Data })
}

// ---- security groups ----

type mqlScalewayInstanceSecurityGroupInternal struct {
	cacheProjectID string
	cacheServerIDs []string
	// rawRules holds the rules as rules() listed them, for openToInternet.
	rawRules []*instance.SecurityGroupRule
}

func (r *mqlScaleway) instanceSecurityGroups() ([]any, error) {
	groups, err := listInstanceZones(r.MqlRuntime, func(api *instance.API, org *string, z scw.Zone) ([]*instance.SecurityGroup, error) {
		resp, err := api.ListSecurityGroups(&instance.ListSecurityGroupsRequest{Zone: z, Organization: org}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.SecurityGroups, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(groups))
	for _, g := range groups {
		if g == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.instance.securityGroup", map[string]*llx.RawData{
			"__id":                   llx.StringData("scaleway.instance.securityGroup/" + string(g.Zone) + "/" + g.ID),
			"id":                     llx.StringData(g.ID),
			"name":                   llx.StringData(g.Name),
			"description":            llx.StringData(g.Description),
			"zone":                   llx.StringData(string(g.Zone)),
			"stateful":               llx.BoolData(g.Stateful),
			"inboundDefaultPolicy":   llx.StringData(enumString(g.InboundDefaultPolicy)),
			"outboundDefaultPolicy":  llx.StringData(enumString(g.OutboundDefaultPolicy)),
			"defaultSecurityEnabled": llx.BoolData(g.EnableDefaultSecurity),
			"projectDefault":         llx.BoolData(g.ProjectDefault),
			"state":                  llx.StringData(string(g.State)),
			"tags":                   llx.ArrayData(tagsToAny(g.Tags), types.String),
			"createdAt":              llx.TimeDataPtr(g.CreationDate),
			"updatedAt":              llx.TimeDataPtr(g.ModificationDate),
		})
		if err != nil {
			return nil, err
		}
		sg := res.(*mqlScalewayInstanceSecurityGroup)
		sg.cacheProjectID = g.Project
		for _, s := range g.Servers {
			if s != nil {
				sg.cacheServerIDs = append(sg.cacheServerIDs, s.ID)
			}
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlScalewayInstanceSecurityGroup) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayInstanceSecurityGroup) servers() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	servers := rt.GetInstanceServers()
	if servers.Error != nil {
		return nil, servers.Error
	}
	return pickIndexed(r.MqlRuntime, servers.Data, r.cacheServerIDs, func(s *mqlScalewayInstanceServer) string { return s.Id.Data })
}

func (r *mqlScalewayInstanceSecurityGroup) rules() ([]any, error) {
	resp, err := instanceAPI(r.MqlRuntime).ListSecurityGroupRules(&instance.ListSecurityGroupRulesRequest{
		Zone:            scw.Zone(r.Zone.Data),
		SecurityGroupID: r.Id.Data,
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permInstancesReadOnly)
	}
	r.rawRules = resp.Rules
	out := make([]any, 0, len(resp.Rules))
	for _, rule := range resp.Rules {
		if rule == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.instance.securityGroup.rule", ruleArgs(r.Zone.Data, r.Id.Data, rule))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func ruleArgs(zone, groupID string, rule *instance.SecurityGroupRule) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":           llx.StringData("scaleway.instance.securityGroup.rule/" + zone + "/" + groupID + "/" + rule.ID),
		"id":             llx.StringData(rule.ID),
		"direction":      llx.StringData(enumString(rule.Direction)),
		"action":         llx.StringData(enumString(rule.Action)),
		"protocol":       llx.StringData(enumString(rule.Protocol)),
		"ipRange":        llx.StringData(ipNetString(rule.IPRange)),
		"destPortFrom":   uint32PtrData(rule.DestPortFrom),
		"destPortTo":     uint32PtrData(rule.DestPortTo),
		"position":       llx.IntData(int64(rule.Position)),
		"editable":       llx.BoolData(rule.Editable),
		"openToInternet": llx.BoolData(ruleOpenToInternet(rule)),
	}
}

func uint32PtrData(p *uint32) *llx.RawData {
	if p == nil {
		return llx.NilData
	}
	return llx.IntData(int64(*p))
}

// isWorldRange reports a range that covers the whole IPv4 or IPv6 internet.
func isWorldRange(n scw.IPNet) bool {
	if len(n.IP) == 0 || n.Mask == nil {
		return false
	}
	ones, _ := n.Mask.Size()
	return ones == 0
}

// ruleOpenToInternet reports an inbound accept rule for 0.0.0.0/0 or ::/0.
func ruleOpenToInternet(rule *instance.SecurityGroupRule) bool {
	return rule.Direction == instance.SecurityGroupRuleDirectionInbound &&
		rule.Action == instance.SecurityGroupRuleActionAccept &&
		isWorldRange(rule.IPRange)
}

// isDropAll reports an inbound rule that drops every protocol and port from
// the whole internet of one address family.
func isDropAll(rule *instance.SecurityGroupRule) bool {
	return rule.Direction == instance.SecurityGroupRuleDirectionInbound &&
		rule.Action == instance.SecurityGroupRuleActionDrop &&
		rule.Protocol == instance.SecurityGroupRuleProtocolANY &&
		rule.DestPortFrom == nil && rule.DestPortTo == nil &&
		isWorldRange(rule.IPRange)
}

// securityGroupOpenToInternet evaluates inbound rules in position order, per
// address family. The group is open when an inbound accept rule for the
// whole internet is reached before a rule that drops all traffic from it, or
// when the default inbound policy is accept and no rule drops all traffic
// from the internet of that family.
func securityGroupOpenToInternet(inboundDefault instance.SecurityGroupPolicy, rules []*instance.SecurityGroupRule) bool {
	sorted := slices.Clone(rules)
	sorted = slices.DeleteFunc(sorted, func(r *instance.SecurityGroupRule) bool { return r == nil })
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Position < sorted[j].Position })

	for _, v4 := range []bool{true, false} {
		blocked := false
		for _, rule := range sorted {
			if !isWorldRange(rule.IPRange) || (rule.IPRange.IP.To4() != nil) != v4 {
				continue
			}
			if isDropAll(rule) {
				blocked = true
				break
			}
			if ruleOpenToInternet(rule) {
				return true
			}
		}
		if !blocked && inboundDefault == instance.SecurityGroupPolicyAccept {
			return true
		}
	}
	return false
}

func (r *mqlScalewayInstanceSecurityGroup) openToInternet() (bool, error) {
	if rules := r.GetRules(); rules.Error != nil {
		return false, rules.Error
	}
	return securityGroupOpenToInternet(instance.SecurityGroupPolicy(r.InboundDefaultPolicy.Data), r.rawRules), nil
}

// ---- flexible IPs ----

type mqlScalewayInstanceIpInternal struct {
	cacheProjectID string
	cacheServerID  string
}

func (r *mqlScaleway) instanceIps() ([]any, error) {
	ips, err := listInstanceZones(r.MqlRuntime, func(api *instance.API, org *string, z scw.Zone) ([]*instance.IP, error) {
		resp, err := api.ListIPs(&instance.ListIPsRequest{Zone: z, Organization: org}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.IPs, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.instance.ip", map[string]*llx.RawData{
			"__id":    llx.StringData("scaleway.instance.ip/" + string(ip.Zone) + "/" + ip.ID),
			"id":      llx.StringData(ip.ID),
			"address": llx.StringData(ipString(ip.Address)),
			"prefix":  llx.StringData(ipNetString(ip.Prefix)),
			"type":    llx.StringData(enumString(ip.Type)),
			"state":   llx.StringData(enumString(ip.State)),
			"reverse": llx.StringData(strPtr(ip.Reverse)),
			"zone":    llx.StringData(string(ip.Zone)),
			"tags":    llx.ArrayData(tagsToAny(ip.Tags), types.String),
		})
		if err != nil {
			return nil, err
		}
		mip := res.(*mqlScalewayInstanceIp)
		mip.cacheProjectID = ip.Project
		if ip.Server != nil {
			mip.cacheServerID = ip.Server.ID
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlScalewayInstanceIp) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayInstanceIp) server() (*mqlScalewayInstanceServer, error) {
	s, ok, err := serverByID(r.MqlRuntime, r.cacheServerID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Server.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return s, nil
}

// ---- volumes ----

type mqlScalewayInstanceVolumeInternal struct {
	cacheProjectID string
	cacheServerID  string
}

func (r *mqlScaleway) instanceVolumes() ([]any, error) {
	vols, err := listInstanceZones(r.MqlRuntime, func(api *instance.API, org *string, z scw.Zone) ([]*instance.Volume, error) {
		resp, err := api.ListVolumes(&instance.ListVolumesRequest{Zone: z, Organization: org}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Volumes, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(vols))
	for _, v := range vols {
		if v == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.instance.volume", map[string]*llx.RawData{
			"__id":      llx.StringData("scaleway.instance.volume/" + string(v.Zone) + "/" + v.ID),
			"id":        llx.StringData(v.ID),
			"name":      llx.StringData(v.Name),
			"type":      llx.StringData(string(v.VolumeType)),
			"sizeGb":    llx.IntData(sizeInGB(v.Size)),
			"state":     llx.StringData(string(v.State)),
			"zone":      llx.StringData(string(v.Zone)),
			"tags":      llx.ArrayData(tagsToAny(v.Tags), types.String),
			"createdAt": llx.TimeDataPtr(v.CreationDate),
			"updatedAt": llx.TimeDataPtr(v.ModificationDate),
		})
		if err != nil {
			return nil, err
		}
		mv := res.(*mqlScalewayInstanceVolume)
		mv.cacheProjectID = v.Project
		if v.Server != nil {
			mv.cacheServerID = v.Server.ID
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlScalewayInstanceVolume) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayInstanceVolume) server() (*mqlScalewayInstanceServer, error) {
	s, ok, err := serverByID(r.MqlRuntime, r.cacheServerID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Server.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return s, nil
}

// ---- snapshots ----

type mqlScalewayInstanceSnapshotInternal struct {
	cacheProjectID    string
	cacheBaseVolumeID string
}

func (r *mqlScaleway) instanceSnapshots() ([]any, error) {
	snaps, err := listInstanceZones(r.MqlRuntime, func(api *instance.API, org *string, z scw.Zone) ([]*instance.Snapshot, error) {
		resp, err := api.ListSnapshots(&instance.ListSnapshotsRequest{Zone: z, Organization: org}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Snapshots, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(snaps))
	for _, s := range snaps {
		if s == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.instance.snapshot", map[string]*llx.RawData{
			"__id":        llx.StringData("scaleway.instance.snapshot/" + string(s.Zone) + "/" + s.ID),
			"id":          llx.StringData(s.ID),
			"name":        llx.StringData(s.Name),
			"type":        llx.StringData(string(s.VolumeType)),
			"sizeGb":      llx.IntData(sizeInGB(s.Size)),
			"state":       llx.StringData(string(s.State)),
			"errorReason": llx.StringData(strPtr(s.ErrorReason)),
			"zone":        llx.StringData(string(s.Zone)),
			"tags":        llx.ArrayData(tagsToAny(s.Tags), types.String),
			"createdAt":   llx.TimeDataPtr(s.CreationDate),
			"updatedAt":   llx.TimeDataPtr(s.ModificationDate),
		})
		if err != nil {
			return nil, err
		}
		ms := res.(*mqlScalewayInstanceSnapshot)
		ms.cacheProjectID = s.Project
		if s.BaseVolume != nil {
			ms.cacheBaseVolumeID = s.BaseVolume.ID
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlScalewayInstanceSnapshot) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayInstanceSnapshot) baseVolume() (*mqlScalewayInstanceVolume, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	vols := rt.GetInstanceVolumes()
	if vols.Error != nil {
		return nil, vols.Error
	}
	v, ok, err := lookupByID(r.MqlRuntime, vols.Data, r.cacheBaseVolumeID, func(v *mqlScalewayInstanceVolume) string { return v.Id.Data })
	if err != nil {
		return nil, err
	}
	if !ok {
		r.BaseVolume.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return v, nil
}

// ---- images ----

type mqlScalewayInstanceImageInternal struct {
	cacheFromServerID string
	cacheProjectID    string
}

// image builds the server's image from the copy the server answer embeds,
// so it costs no call. A marketplace image is not in the organization's
// image list, which only holds images it owns.
func (r *mqlScalewayInstanceServer) image() (*mqlScalewayInstanceImage, error) {
	if r.cacheImage == nil || r.cacheImage.ID == "" {
		r.Image.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newImage(r.MqlRuntime, r.cacheImage)
}

func (r *mqlScaleway) instanceImages() ([]any, error) {
	images, err := listInstanceZones(r.MqlRuntime, func(api *instance.API, org *string, z scw.Zone) ([]*instance.Image, error) {
		resp, err := api.ListImages(&instance.ListImagesRequest{Zone: z, Organization: org}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Images, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(images))
	for _, img := range images {
		if img == nil {
			continue
		}
		res, err := newImage(r.MqlRuntime, img)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func newImage(runtime *plugin.Runtime, img *instance.Image) (*mqlScalewayInstanceImage, error) {
	res, err := CreateResource(runtime, "scaleway.instance.image", instanceImageArgs(img))
	if err != nil {
		return nil, err
	}
	out := res.(*mqlScalewayInstanceImage)
	out.cacheFromServerID = img.FromServer
	out.cacheProjectID = img.Project
	return out, nil
}

func instanceImageArgs(img *instance.Image) map[string]*llx.RawData {
	rootSize := llx.NilData
	// The Instance API does not know the size of a Block Storage snapshot and
	// sends 0 for it.
	if v := img.RootVolume; v != nil && (v.Size > 0 || v.VolumeType != instance.VolumeVolumeTypeSbsSnapshot) {
		rootSize = llx.IntData(sizeInGB(v.Size))
	}
	return map[string]*llx.RawData{
		"__id":             llx.StringData("scaleway.instance.image/" + img.ID),
		"id":               llx.StringData(img.ID),
		"name":             llx.StringData(img.Name),
		"arch":             llx.StringData(enumString(img.Arch)),
		"state":            llx.StringData(enumString(img.State)),
		"public":           llx.BoolData(img.Public),
		"zone":             llx.StringData(string(img.Zone)),
		"tags":             llx.ArrayData(tagsToAny(img.Tags), types.String),
		"createdAt":        llx.TimeDataPtr(img.CreationDate),
		"updatedAt":        llx.TimeDataPtr(img.ModificationDate),
		"rootVolumeSizeGb": rootSize,
	}
}

func (r *mqlScalewayInstanceImage) fromServer() (*mqlScalewayInstanceServer, error) {
	srv, ok, err := serverByID(r.MqlRuntime, r.cacheFromServerID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.FromServer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return srv, nil
}

func (r *mqlScalewayInstanceImage) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}
