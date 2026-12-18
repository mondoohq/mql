// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	rdb "github.com/scaleway/scaleway-sdk-go/api/rdb/v1"
	redis "github.com/scaleway/scaleway-sdk-go/api/redis/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

const (
	permRDBReadOnly   = "RelationalDatabasesReadOnly"
	permRedisReadOnly = "RedisReadOnly"
)

// ---- RDB ----

type mqlScalewayRdbInstanceInternal struct {
	cacheProjectID         string
	cachePrivateNetworkIDs []string
	cacheACL               []*rdb.ACLRule
	aclOnce                sync.Once
	aclErr                 error
}

func (r *mqlScaleway) rdbInstances() ([]any, error) {
	api := rdb.NewAPI(conn(r.MqlRuntime).Client())
	org := conn(r.MqlRuntime).OrganizationID()
	instances, err := listAllRegions(r.MqlRuntime, api.Regions(), permRDBReadOnly, func(rg scw.Region) ([]*rdb.Instance, error) {
		resp, err := api.ListInstances(&rdb.ListInstancesRequest{Region: rg, OrganizationID: &org}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Instances, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(instances))
	for _, in := range instances {
		if in == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.rdb.instance", rdbInstanceArgs(in))
		if err != nil {
			return nil, err
		}
		mi := res.(*mqlScalewayRdbInstance)
		mi.cacheProjectID = in.ProjectID
		mi.cachePrivateNetworkIDs = rdbPrivateNetworkIDs(in)
		out = append(out, res)
	}
	return out, nil
}

func rdbInstanceArgs(in *rdb.Instance) map[string]*llx.RawData {
	// Without a backup schedule in the answer nothing is known about
	// backups, so the three fields stay null rather than claiming one.
	backupDisabled, frequency, retention := llx.NilData, llx.NilData, llx.NilData
	if b := in.BackupSchedule; b != nil {
		backupDisabled = llx.BoolData(b.Disabled)
		frequency = llx.IntData(int64(b.Frequency))
		retention = llx.IntData(int64(b.Retention))
	}
	volumeType, volumeSize := llx.NilData, llx.NilData
	if v := in.Volume; v != nil {
		volumeType = llx.StringData(string(v.Type))
		volumeSize = llx.IntData(sizeInGB(v.Size))
	}
	endpoints, public := rdbEndpoints(in)
	return map[string]*llx.RawData{
		"__id":                 llx.StringData("scaleway.rdb.instance/" + string(in.Region) + "/" + in.ID),
		"id":                   llx.StringData(in.ID),
		"name":                 llx.StringData(in.Name),
		"engine":               llx.StringData(in.Engine),
		"status":               llx.StringData(enumString(in.Status)),
		"nodeType":             llx.StringData(in.NodeType),
		"region":               llx.StringData(string(in.Region)),
		"isHaCluster":          llx.BoolData(in.IsHaCluster),
		"backupDisabled":       backupDisabled,
		"backupFrequencyHours": frequency,
		"backupRetentionDays":  retention,
		"backupSameRegion":     llx.BoolData(in.BackupSameRegion),
		"encryptionAtRest":     llx.BoolData(in.Encryption != nil && in.Encryption.Enabled),
		"volumeType":           volumeType,
		"volumeSizeGb":         volumeSize,
		"settings":             llx.MapData(rdbSettings(in.Settings), types.String),
		"initSettings":         llx.MapData(rdbSettings(in.InitSettings), types.String),
		"hasPublicEndpoint":    llx.BoolData(public),
		"endpoints":            llx.ArrayData(endpoints, types.Dict),
		"tags":                 llx.ArrayData(tagsToAny(in.Tags), types.String),
		"createdAt":            llx.TimeDataPtr(in.CreatedAt),
	}
}

func rdbSettings(settings []*rdb.InstanceSetting) map[string]any {
	out := make(map[string]any, len(settings))
	for _, s := range settings {
		if s != nil {
			out[s.Name] = s.Value
		}
	}
	return out
}

// rdbEndpoint is an endpoint of a Database Instance or of one of its Read
// Replicas. readReplicaID is empty for the instance's own endpoints.
type rdbEndpoint struct {
	readReplicaID string
	*rdb.Endpoint
}

// rdbAllEndpoints lists the endpoints of the instance and of its Read
// Replicas. A Read Replica's endpoints are reported only on the replica,
// never on the instance.
func rdbAllEndpoints(in *rdb.Instance) []rdbEndpoint {
	var out []rdbEndpoint
	for _, e := range in.Endpoints {
		if e != nil {
			out = append(out, rdbEndpoint{Endpoint: e})
		}
	}
	for _, rr := range in.ReadReplicas {
		if rr == nil {
			continue
		}
		for _, e := range rr.Endpoints {
			if e != nil {
				out = append(out, rdbEndpoint{readReplicaID: rr.ID, Endpoint: e})
			}
		}
	}
	return out
}

// rdbEndpoints maps the endpoints of the instance and its Read Replicas and
// reports whether one is public. A load balancer endpoint is the public
// endpoint of a Database Instance, and a direct access endpoint the public
// endpoint of a Read Replica.
func rdbEndpoints(in *rdb.Instance) ([]any, bool) {
	all := rdbAllEndpoints(in)
	out := make([]any, 0, len(all))
	public := false
	for _, e := range all {
		ep := map[string]any{
			"id":               e.ID,
			"readReplicaId":    e.readReplicaID,
			"port":             int64(e.Port),
			"hostname":         strPtr(e.Hostname),
			"ip":               "",
			"privateNetworkId": "",
		}
		if e.IP != nil {
			ep["ip"] = ipString(*e.IP)
		}
		switch {
		case e.LoadBalancer != nil:
			ep["type"] = "loadBalancer"
			public = true
		case e.PrivateNetwork != nil:
			ep["type"] = "privateNetwork"
			ep["privateNetworkId"] = e.PrivateNetwork.PrivateNetworkID
		case e.DirectAccess != nil:
			ep["type"] = "directAccess"
			public = true
		default:
			ep["type"] = ""
		}
		out = append(out, ep)
	}
	return out, public
}

// rdbPrivateNetworkIDs lists the Private Networks the instance or one of
// its Read Replicas has an endpoint on, each once.
func rdbPrivateNetworkIDs(in *rdb.Instance) []string {
	var ids []string
	seen := map[string]bool{}
	for _, e := range rdbAllEndpoints(in) {
		if e.PrivateNetwork == nil || e.PrivateNetwork.PrivateNetworkID == "" || seen[e.PrivateNetwork.PrivateNetworkID] {
			continue
		}
		seen[e.PrivateNetwork.PrivateNetworkID] = true
		ids = append(ids, e.PrivateNetwork.PrivateNetworkID)
	}
	return ids
}

func (r *mqlScalewayRdbInstance) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayRdbInstance) privateNetworks() ([]any, error) {
	return privateNetworksByID(r.MqlRuntime, r.cachePrivateNetworkIDs)
}

func (r *mqlScalewayRdbInstance) fetchACL() ([]*rdb.ACLRule, error) {
	r.aclOnce.Do(func() {
		resp, err := rdb.NewAPI(conn(r.MqlRuntime).Client()).ListInstanceACLRules(&rdb.ListInstanceACLRulesRequest{
			Region:     scw.Region(r.Region.Data),
			InstanceID: r.Id.Data,
		}, scw.WithAllPages())
		if err != nil {
			r.aclErr = classifyError(err, permRDBReadOnly)
			return
		}
		r.cacheACL = resp.Rules
	})
	return r.cacheACL, r.aclErr
}

func (r *mqlScalewayRdbInstance) aclRules() ([]any, error) {
	rules, err := r.fetchACL()
	if err != nil {
		return nil, err
	}
	return rdbACLDicts(rules), nil
}

func rdbACLDicts(rules []*rdb.ACLRule) []any {
	out := make([]any, 0, len(rules))
	for _, a := range rules {
		if a == nil {
			continue
		}
		rule := map[string]any{
			"ip":          ipNetString(a.IP),
			"protocol":    string(a.Protocol),
			"direction":   string(a.Direction),
			"action":      string(a.Action),
			"description": a.Description,
		}
		if a.Port != nil {
			rule["port"] = int64(*a.Port)
		}
		out = append(out, rule)
	}
	return out
}

func (r *mqlScalewayRdbInstance) aclOpenToInternet() (bool, error) {
	rules, err := r.fetchACL()
	if err != nil {
		return false, err
	}
	return rdbACLOpenToInternet(rules), nil
}

// rdbACLOpenToInternet reports an ACL rule that allows 0.0.0.0/0 or ::/0.
func rdbACLOpenToInternet(rules []*rdb.ACLRule) bool {
	for _, a := range rules {
		if a != nil && a.Action != rdb.ACLRuleActionDeny && isWorldRange(a.IP) {
			return true
		}
	}
	return false
}

func (r *mqlScalewayRdbInstance) certificateExpiresAt() (*time.Time, error) {
	f, err := rdb.NewAPI(conn(r.MqlRuntime).Client()).GetInstanceCertificate(&rdb.GetInstanceCertificateRequest{
		Region:     scw.Region(r.Region.Data),
		InstanceID: r.Id.Data,
	})
	if err != nil {
		return nil, classifyError(err, permRDBReadOnly)
	}
	if f == nil || f.Content == nil {
		r.CertificateExpiresAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	raw, err := io.ReadAll(f.Content)
	if err != nil {
		return nil, err
	}
	notAfter, err := certificateNotAfter(raw)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	return &notAfter, nil
}

// certificateNotAfter returns the expiry of the first certificate of a PEM
// bundle.
func certificateNotAfter(pemBytes []byte) (time.Time, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return time.Time{}, errors.New("no PEM certificate found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}

// privateNetworksByID resolves Private Network ids through the once-listed
// Private Networks.
func privateNetworksByID(runtime *plugin.Runtime, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, err
	}
	pns := rt.GetPrivateNetworks()
	if pns.Error != nil {
		return nil, pns.Error
	}
	return pickIndexed(runtime, pns.Data, ids, func(pn *mqlScalewayVpcPrivateNetwork) string { return pn.Id.Data })
}

// ---- Redis ----

type mqlScalewayRedisClusterInternal struct {
	cacheProjectID         string
	cachePrivateNetworkIDs []string
}

func (r *mqlScaleway) redisClusters() ([]any, error) {
	api := redis.NewAPI(conn(r.MqlRuntime).Client())
	org := conn(r.MqlRuntime).OrganizationID()
	clusters, err := listAllZones(r.MqlRuntime, api.Zones(), permRedisReadOnly, func(z scw.Zone) ([]*redis.Cluster, error) {
		resp, err := api.ListClusters(&redis.ListClustersRequest{Zone: z, OrganizationID: &org}, scw.WithAllPages())
		if err != nil {
			return nil, err
		}
		return resp.Clusters, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(clusters))
	for _, c := range clusters {
		if c == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.redis.cluster", redisClusterArgs(c))
		if err != nil {
			return nil, err
		}
		mc := res.(*mqlScalewayRedisCluster)
		mc.cacheProjectID = c.ProjectID
		for _, e := range c.Endpoints {
			if e != nil && e.PrivateNetwork != nil && e.PrivateNetwork.ID != "" {
				mc.cachePrivateNetworkIDs = append(mc.cachePrivateNetworkIDs, e.PrivateNetwork.ID)
			}
		}
		out = append(out, res)
	}
	return out, nil
}

func redisClusterArgs(c *redis.Cluster) map[string]*llx.RawData {
	endpoints := make([]any, 0, len(c.Endpoints))
	public := false
	for _, e := range c.Endpoints {
		if e == nil {
			continue
		}
		ips := make([]any, 0, len(e.IPs))
		for _, ip := range e.IPs {
			ips = append(ips, ipString(ip))
		}
		ep := map[string]any{"id": e.ID, "port": int64(e.Port), "ips": ips, "privateNetworkId": "", "type": ""}
		switch {
		case e.PublicNetwork != nil:
			ep["type"] = "publicNetwork"
			public = true
		case e.PrivateNetwork != nil:
			ep["type"] = "privateNetwork"
			ep["privateNetworkId"] = e.PrivateNetwork.ID
		}
		endpoints = append(endpoints, ep)
	}

	acls := make([]any, 0, len(c.ACLRules))
	open := false
	for _, a := range c.ACLRules {
		if a == nil {
			continue
		}
		ip := ""
		if a.IPCidr != nil {
			ip = ipNetString(*a.IPCidr)
			open = open || isWorldRange(*a.IPCidr)
		}
		acls = append(acls, map[string]any{"ip": ip, "description": strPtr(a.Description)})
	}

	settings := make(map[string]any, len(c.ClusterSettings))
	for _, s := range c.ClusterSettings {
		if s != nil {
			settings[s.Name] = s.Value
		}
	}

	return map[string]*llx.RawData{
		"__id":               llx.StringData("scaleway.redis.cluster/" + string(c.Zone) + "/" + c.ID),
		"id":                 llx.StringData(c.ID),
		"name":               llx.StringData(c.Name),
		"version":            llx.StringData(c.Version),
		"status":             llx.StringData(enumString(c.Status)),
		"nodeType":           llx.StringData(c.NodeType),
		"clusterSize":        llx.IntData(int64(c.ClusterSize)),
		"zone":               llx.StringData(string(c.Zone)),
		"tlsEnabled":         llx.BoolData(c.TLSEnabled),
		"hasPublicNetwork":   llx.BoolData(public),
		"endpoints":          llx.ArrayData(endpoints, types.Dict),
		"aclRules":           llx.ArrayData(acls, types.Dict),
		"aclOpenToInternet":  llx.BoolData(open),
		"settings":           llx.MapData(settings, types.String),
		"upgradableVersions": llx.ArrayData(strsToAny(c.UpgradableVersions), types.String),
		"tags":               llx.ArrayData(tagsToAny(c.Tags), types.String),
		"createdAt":          llx.TimeDataPtr(c.CreatedAt),
		"updatedAt":          llx.TimeDataPtr(c.UpdatedAt),
	}
}

func (r *mqlScalewayRedisCluster) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

func (r *mqlScalewayRedisCluster) privateNetworks() ([]any, error) {
	return privateNetworksByID(r.MqlRuntime, r.cachePrivateNetworkIDs)
}

// rdbInstances lists the RDB instances with an endpoint on the Private
// Network.
func (r *mqlScalewayVpcPrivateNetwork) rdbInstances() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	instances := rt.GetRdbInstances()
	if instances.Error != nil {
		return nil, instances.Error
	}
	return filterList(instances.Data, func(in *mqlScalewayRdbInstance) bool {
		return slices.Contains(in.cachePrivateNetworkIDs, r.Id.Data)
	}), nil
}

// redisClusters lists the Redis clusters with an endpoint on the Private
// Network.
func (r *mqlScalewayVpcPrivateNetwork) redisClusters() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	clusters := rt.GetRedisClusters()
	if clusters.Error != nil {
		return nil, clusters.Error
	}
	return filterList(clusters.Data, func(c *mqlScalewayRedisCluster) bool {
		return slices.Contains(c.cachePrivateNetworkIDs, r.Id.Data)
	}), nil
}
