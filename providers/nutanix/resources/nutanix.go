// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	clustermgmtclient "github.com/nutanix/ntnx-api-golang-clients/clustermgmt-go-client/v4/client"
	clustermgmtconfig "github.com/nutanix/ntnx-api-golang-clients/clustermgmt-go-client/v4/models/clustermgmt/v4/config"
	clustercommon "github.com/nutanix/ntnx-api-golang-clients/clustermgmt-go-client/v4/models/common/v1/config"
	vmcommon "github.com/nutanix/ntnx-api-golang-clients/vmm-go-client/v4/models/common/v1/config"
	vmmconfig "github.com/nutanix/ntnx-api-golang-clients/vmm-go-client/v4/models/vmm/v4/ahv/config"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/nutanix/connection"
	"go.mondoo.com/mql/types"
)

// pageSize is the number of items requested per list page from the v4 APIs.
const pageSize = 100

func (a *mqlNutanix) conn() *connection.NutanixConnection {
	return a.MqlRuntime.Connection.(*connection.NutanixConnection)
}

// guard serializes a single SDK call on the given namespace mutex. The v4 SDK
// ApiClient mutates per-request state without locking (see NutanixConnection),
// so concurrent field resolution would otherwise race on a shared client.
func guard[T any](mu *sync.Mutex, fn func() (T, error)) (T, error) {
	mu.Lock()
	defer mu.Unlock()
	return fn()
}

// cachedResource returns an already-resolved resource of the given type by its
// __id, letting cross-reference accessors skip a redundant per-instance API
// fetch when the same entity was already created during this scan.
func cachedResource[T plugin.Resource](runtime *plugin.Runtime, name, id string) (T, bool) {
	var zero T
	if r, ok := runtime.Resources.Get(name + "\x00" + id); ok {
		if typed, ok := r.(T); ok {
			return typed, true
		}
	}
	return zero, false
}

// ---------------------------------------------------------------------------
// pointer dereference helpers
// ---------------------------------------------------------------------------

func derefInt64(v *int64) int64 {
	if v == nil {
		return 0
	}
	return *v
}

func derefInt(v *int) int64 {
	if v == nil {
		return 0
	}
	return int64(*v)
}

func derefBool(v *bool) bool {
	if v == nil {
		return false
	}
	return *v
}

// subResourceID returns extID when it is set, otherwise a stable
// parent-qualified fallback of the form "<parentID>/<kind>/<index>". Child
// records (disks, NICs, nodes, ...) whose ExtId/UUID the API omits would
// otherwise all share an empty cache key and collapse onto the first sibling
// built, so the index makes each one unique within its parent.
func subResourceID(extID, parentID, kind string, index int) string {
	if extID != "" {
		return extID
	}
	return fmt.Sprintf("%s/%s/%d", parentID, kind, index)
}

// usecsToTime converts a microsecond Unix timestamp pointer to a *time.Time,
// returning nil when the source is nil or zero.
func usecsToTime(usecs *int64) *time.Time {
	if usecs == nil || *usecs == 0 {
		return nil
	}
	t := time.UnixMicro(*usecs).UTC()
	return &t
}

func clusterIPToString(ip *clustercommon.IPAddress) string {
	if ip == nil {
		return ""
	}
	if ip.Ipv4 != nil && ip.Ipv4.Value != nil {
		return *ip.Ipv4.Value
	}
	if ip.Ipv6 != nil && ip.Ipv6.Value != nil {
		return *ip.Ipv6.Value
	}
	return ""
}

func vmIPv4ToString(ip *vmcommon.IPv4Address) string {
	if ip == nil || ip.Value == nil {
		return ""
	}
	return *ip.Value
}

func clusterIPv4ToString(ip *clustercommon.IPv4Address) string {
	if ip == nil || ip.Value == nil {
		return ""
	}
	return *ip.Value
}

func clusterIPOrFqdnToString(a *clustercommon.IPAddressOrFQDN) string {
	if a == nil {
		return ""
	}
	if a.Ipv4 != nil && a.Ipv4.Value != nil {
		return *a.Ipv4.Value
	}
	if a.Ipv6 != nil && a.Ipv6.Value != nil {
		return *a.Ipv6.Value
	}
	if a.Fqdn != nil && a.Fqdn.Value != nil {
		return *a.Fqdn.Value
	}
	return ""
}

// ---------------------------------------------------------------------------
// root accessors
// ---------------------------------------------------------------------------

type mqlNutanixInternal struct {
	clustersLock    sync.Mutex
	clustersFetched bool
	cacheClusters   []clustermgmtconfig.Cluster
}

// allClusters lists every cluster registered with Prism Central once per scan,
// regardless of the connection's scope, so clusters and prismCentral share a
// single ListClusters walk.
func (a *mqlNutanix) allClusters() ([]clustermgmtconfig.Cluster, error) {
	a.clustersLock.Lock()
	defer a.clustersLock.Unlock()
	if a.clustersFetched {
		return a.cacheClusters, nil
	}
	clusters, err := listClusters(a.conn())
	if err != nil {
		return nil, err
	}
	a.cacheClusters = clusters
	a.clustersFetched = true
	return clusters, nil
}

func (a *mqlNutanix) endpoint() (string, error) {
	return a.conn().Endpoint(), nil
}

func (a *mqlNutanix) prismCentral() (*mqlNutanixCluster, error) {
	clusters, err := a.allClusters()
	if err != nil {
		return nil, err
	}
	pc := findPrismCentral(clusters)
	if pc == nil {
		a.PrismCentral.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := newMqlCluster(a.MqlRuntime, pc)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.PrismCentral.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

// isPrismCentralCluster reports whether a cluster record is the Prism Central
// instance itself: ListClusters on Prism Central returns Prism Central as a
// cluster whose functions include PRISM_CENTRAL.
func isPrismCentralCluster(c *clustermgmtconfig.Cluster) bool {
	if c == nil || c.Config == nil {
		return false
	}
	for _, fn := range c.Config.ClusterFunction {
		if fn.GetName() == "PRISM_CENTRAL" {
			return true
		}
	}
	return false
}

// findPrismCentral returns the Prism Central record from a cluster list, or
// nil when the list carries none with an ExtId.
func findPrismCentral(clusters []clustermgmtconfig.Cluster) *clustermgmtconfig.Cluster {
	for i := range clusters {
		if clusters[i].ExtId != nil && isPrismCentralCluster(&clusters[i]) {
			return &clusters[i]
		}
	}
	return nil
}

// prismCentralOf resolves the Prism Central cluster through the root resource
// so every cluster and host shares one ListClusters walk. It returns nil when
// there is none or when it is the entity identified by selfID.
func prismCentralOf(runtime *plugin.Runtime, selfID string) (*mqlNutanixCluster, error) {
	root, err := getMqlNutanix(runtime)
	if err != nil {
		return nil, err
	}
	pc := root.GetPrismCentral()
	if pc.Error != nil {
		return nil, pc.Error
	}
	if pc.Data == nil || (selfID != "" && pc.Data.Id.Data == selfID) {
		return nil, nil
	}
	return pc.Data, nil
}

func (a *mqlNutanix) clusters() ([]any, error) {
	conn := a.conn()
	clusters, err := a.allClusters()
	if err != nil {
		return nil, err
	}

	scopeCluster := conn.ClusterID()
	res := []any{}
	for i := range clusters {
		c := clusters[i]
		if scopeCluster != "" && (c.ExtId == nil || *c.ExtId != scopeCluster) {
			continue
		}
		mqlCluster, err := newMqlCluster(a.MqlRuntime, &c)
		if err != nil {
			return nil, err
		}
		if mqlCluster == nil {
			continue
		}
		res = append(res, mqlCluster)
	}
	return res, nil
}

func (a *mqlNutanix) hosts() ([]any, error) {
	conn := a.conn()
	hosts, err := listHosts(conn)
	if err != nil {
		return nil, err
	}

	scopeNode := conn.NodeID()
	scopeCluster := conn.ClusterID()
	res := []any{}
	for i := range hosts {
		h := hosts[i]
		if scopeNode != "" && (h.ExtId == nil || *h.ExtId != scopeNode) {
			continue
		}
		if scopeCluster != "" && (h.Cluster == nil || h.Cluster.Uuid == nil || *h.Cluster.Uuid != scopeCluster) {
			continue
		}
		mqlHost, err := newMqlHost(a.MqlRuntime, &h)
		if err != nil {
			return nil, err
		}
		if mqlHost == nil {
			continue
		}
		res = append(res, mqlHost)
	}
	return res, nil
}

func (a *mqlNutanix) vms() ([]any, error) {
	conn := a.conn()
	vms, err := listVms(conn)
	if err != nil {
		return nil, err
	}

	scopeNode := conn.NodeID()
	scopeCluster := conn.ClusterID()
	res := []any{}
	for i := range vms {
		vm := vms[i]
		if scopeNode != "" && (vm.Host == nil || vm.Host.ExtId == nil || *vm.Host.ExtId != scopeNode) {
			continue
		}
		if scopeCluster != "" && (vm.Cluster == nil || vm.Cluster.ExtId == nil || *vm.Cluster.ExtId != scopeCluster) {
			continue
		}
		mqlVm, err := newMqlVm(a.MqlRuntime, &vm)
		if err != nil {
			return nil, err
		}
		if mqlVm == nil {
			continue
		}
		res = append(res, mqlVm)
	}
	return res, nil
}

// ---------------------------------------------------------------------------
// SDK list helpers (paginated)
// ---------------------------------------------------------------------------

func listClusters(conn *connection.NutanixConnection) ([]clustermgmtconfig.Cluster, error) {
	api := conn.ClustersApi()
	limit := pageSize
	all := []clustermgmtconfig.Cluster{}
	for page := 0; ; page++ {
		p := page
		resp, err := guard(conn.CmgMu(), func() (*clustermgmtconfig.ListClustersApiResponse, error) {
			return api.ListClusters(&p, &limit, nil, nil, nil, nil, nil)
		})
		if err != nil {
			return nil, err
		}
		data := resp.GetData()
		if data == nil {
			break
		}
		items, ok := data.([]clustermgmtconfig.Cluster)
		if !ok {
			return nil, fmt.Errorf("nutanix: unexpected response type %T from ListClusters", data)
		}
		all = append(all, items...)
		if len(items) < limit {
			break
		}
	}
	return all, nil
}

func listHosts(conn *connection.NutanixConnection) ([]clustermgmtconfig.Host, error) {
	api := conn.ClustersApi()
	limit := pageSize
	all := []clustermgmtconfig.Host{}
	for page := 0; ; page++ {
		p := page
		resp, err := guard(conn.CmgMu(), func() (*clustermgmtconfig.ListHostsApiResponse, error) {
			return api.ListHosts(&p, &limit, nil, nil, nil, nil)
		})
		if err != nil {
			return nil, err
		}
		data := resp.GetData()
		if data == nil {
			break
		}
		items, ok := data.([]clustermgmtconfig.Host)
		if !ok {
			return nil, fmt.Errorf("nutanix: unexpected response type %T from ListHosts", data)
		}
		all = append(all, items...)
		if len(items) < limit {
			break
		}
	}
	return all, nil
}

func listVms(conn *connection.NutanixConnection) ([]vmmconfig.Vm, error) {
	api := conn.VmApi()
	limit := pageSize
	all := []vmmconfig.Vm{}
	for page := 0; ; page++ {
		p := page
		resp, err := guard(conn.VmmMu(), func() (*vmmconfig.ListVmsApiResponse, error) {
			return api.ListVms(&p, &limit, nil, nil, nil)
		})
		if err != nil {
			return nil, err
		}
		data := resp.GetData()
		if data == nil {
			break
		}
		items, ok := data.([]vmmconfig.Vm)
		if !ok {
			return nil, fmt.Errorf("nutanix: unexpected response type %T from ListVms", data)
		}
		all = append(all, items...)
		if len(items) < limit {
			break
		}
	}
	return all, nil
}

// ---------------------------------------------------------------------------
// resource builders
// ---------------------------------------------------------------------------

func newMqlCluster(runtime *plugin.Runtime, c *clustermgmtconfig.Cluster) (*mqlNutanixCluster, error) {
	if c.ExtId == nil {
		return nil, nil
	}
	hypervisorTypes := []any{}
	functions := []any{}
	encryptionOptions := []any{}
	encryptionScopes := []any{}
	softwareMap := map[string]any{}
	// A setting the API leaves out stays nil and reads as null. "Off", 0 or an
	// empty string would claim an answer nobody gave.
	var version, fullVersion, arch, clusterType, operationMode, encryptionInTransitStatus *string
	var pulsePiiScrubbingLevel, timezone *string
	var redundancyFactor, incarnationId *int64
	var isLts, isAvailable, isPasswordRemoteLoginEnabled, isRemoteSupportEnabled, pulseEnabled *bool

	if c.Config != nil {
		cfg := c.Config
		for _, ht := range cfg.HypervisorTypes {
			hypervisorTypes = append(hypervisorTypes, ht.GetName())
		}
		for _, fn := range cfg.ClusterFunction {
			functions = append(functions, fn.GetName())
		}
		// The v4.0 API does not expose a distinct cluster type; the cluster
		// functions carry the equivalent classification. Surface it as
		// clusterType so audits can select clusters by role (an AOS compute
		// cluster versus the Prism Central cluster).
		switch {
		case slices.Contains(functions, "AOS"):
			clusterType = new("AOS")
		case slices.Contains(functions, "PRISM_CENTRAL"):
			clusterType = new("PRISM_CENTRAL")
		case slices.Contains(functions, "CLOUD_DATA_GATEWAY"):
			clusterType = new("CLOUD_DATA_GATEWAY")
		default:
			clusterType = new("UNKNOWN")
		}
		for _, eo := range cfg.EncryptionOption {
			encryptionOptions = append(encryptionOptions, eo.GetName())
		}
		for _, es := range cfg.EncryptionScope {
			encryptionScopes = append(encryptionScopes, es.GetName())
		}
		for _, sw := range cfg.ClusterSoftwareMap {
			if sw.SoftwareType != nil && sw.Version != nil {
				softwareMap[sw.SoftwareType.GetName()] = *sw.Version
			}
		}
		if cfg.BuildInfo != nil {
			version = cfg.BuildInfo.Version
			fullVersion = cfg.BuildInfo.FullVersion
		}
		if cfg.ClusterArch != nil {
			arch = new(cfg.ClusterArch.GetName())
		}
		if cfg.OperationMode != nil {
			operationMode = new(cfg.OperationMode.GetName())
		}
		if cfg.EncryptionInTransitStatus != nil {
			encryptionInTransitStatus = new(cfg.EncryptionInTransitStatus.GetName())
		}
		redundancyFactor = cfg.RedundancyFactor
		incarnationId = cfg.IncarnationId
		isLts = cfg.IsLts
		isAvailable = cfg.IsAvailable
		isPasswordRemoteLoginEnabled = cfg.IsPasswordRemoteLoginEnabled
		isRemoteSupportEnabled = cfg.IsRemoteSupportEnabled
		if cfg.PulseStatus != nil {
			pulseEnabled = cfg.PulseStatus.IsEnabled
			if cfg.PulseStatus.PiiScrubbingLevel != nil {
				pulsePiiScrubbingLevel = new(cfg.PulseStatus.PiiScrubbingLevel.GetName())
			}
		}
		timezone = cfg.Timezone
	}

	var nodeCount *int
	if c.Nodes != nil {
		nodeCount = c.Nodes.NumberOfNodes
	}

	var upgradeStatus *string
	if c.UpgradeStatus != nil {
		upgradeStatus = new(c.UpgradeStatus.GetName())
	}

	categories := []any{}
	for _, cat := range c.Categories {
		categories = append(categories, cat)
	}

	res, err := CreateResource(runtime, "nutanix.cluster", map[string]*llx.RawData{
		"__id":                         llx.StringDataPtr(c.ExtId),
		"id":                           llx.StringDataPtr(c.ExtId),
		"tenantId":                     llx.StringDataPtr(c.TenantId),
		"name":                         llx.StringDataPtr(c.Name),
		"version":                      llx.StringDataPtr(version),
		"fullVersion":                  llx.StringDataPtr(fullVersion),
		"arch":                         llx.StringDataPtr(arch),
		"clusterType":                  llx.StringDataPtr(clusterType),
		"functions":                    llx.ArrayData(functions, types.String),
		"hypervisorTypes":              llx.ArrayData(hypervisorTypes, types.String),
		"nodeCount":                    llx.IntDataPtr(nodeCount),
		"vmCount":                      llx.IntDataPtr(c.VmCount),
		"inefficientVmCount":           llx.IntDataPtr(c.InefficientVmCount),
		"redundancyFactor":             llx.IntDataPtr(redundancyFactor),
		"operationMode":                llx.StringDataPtr(operationMode),
		"encryptionInTransitStatus":    llx.StringDataPtr(encryptionInTransitStatus),
		"encryptionOptions":            llx.ArrayData(encryptionOptions, types.String),
		"encryptionScopes":             llx.ArrayData(encryptionScopes, types.String),
		"isLts":                        llx.BoolDataPtr(isLts),
		"isAvailable":                  llx.BoolDataPtr(isAvailable),
		"isPasswordRemoteLoginEnabled": llx.BoolDataPtr(isPasswordRemoteLoginEnabled),
		"isRemoteSupportEnabled":       llx.BoolDataPtr(isRemoteSupportEnabled),
		"pulseEnabled":                 llx.BoolDataPtr(pulseEnabled),
		"pulsePiiScrubbingLevel":       llx.StringDataPtr(pulsePiiScrubbingLevel),
		"incarnationId":                llx.IntDataPtr(incarnationId),
		"backupEligibilityScore":       llx.IntDataPtr(c.BackupEligibilityScore),
		"timezone":                     llx.StringDataPtr(timezone),
		"categories":                   llx.ArrayData(categories, types.String),
		"softwareMap":                  llx.MapData(softwareMap, types.String),
		"upgradeStatus":                llx.StringDataPtr(upgradeStatus),
	})
	if err != nil {
		return nil, err
	}
	mqlCluster := res.(*mqlNutanixCluster)
	if c.ExtId != nil {
		mqlCluster.clusterId = *c.ExtId
	}
	mqlCluster.cacheNetwork = c.Network
	if c.Config != nil {
		mqlCluster.cacheFaultTolerance = c.Config.FaultToleranceState
	}
	if c.Nodes != nil {
		mqlCluster.cacheNodeList = c.Nodes.NodeList
	}
	return mqlCluster, nil
}

type mqlNutanixClusterInternal struct {
	clusterId           string
	cacheNetwork        *clustermgmtconfig.ClusterNetworkReference
	cacheFaultTolerance *clustermgmtconfig.FaultToleranceState
	cacheNodeList       []clustermgmtconfig.NodeListItemReference
	snmpLock            sync.Mutex
	snmpFetched         bool
	cacheSnmp           *clustermgmtconfig.SnmpConfig
}

func (a *mqlNutanixCluster) prismCentral() (*mqlNutanixCluster, error) {
	res, err := prismCentralOf(a.MqlRuntime, a.clusterId)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.PrismCentral.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

// snmpConfig fetches the cluster's SNMP configuration once and feeds the
// snmpEnabled, snmpTransports and snmpUsers fields from it.
func (a *mqlNutanixCluster) snmpConfig() (*clustermgmtconfig.SnmpConfig, error) {
	a.snmpLock.Lock()
	defer a.snmpLock.Unlock()
	if a.snmpFetched {
		return a.cacheSnmp, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.NutanixConnection)
	id := a.clusterId
	resp, err := guard(conn.CmgMu(), func() (*clustermgmtconfig.GetSnmpConfigByClusterIdApiResponse, error) {
		return conn.ClustersApi().GetSnmpConfigByClusterId(&id)
	})
	if err != nil {
		return nil, err
	}
	switch data := resp.GetData().(type) {
	case nil:
	case clustermgmtconfig.SnmpConfig:
		a.cacheSnmp = &data
	default:
		return nil, fmt.Errorf("nutanix: unexpected response type %T from GetSnmpConfigByClusterId", data)
	}
	a.snmpFetched = true
	return a.cacheSnmp, nil
}

func (a *mqlNutanixCluster) snmpEnabled() (bool, error) {
	cfg, err := a.snmpConfig()
	if err != nil {
		return false, err
	}
	if cfg == nil || cfg.IsEnabled == nil {
		a.SnmpEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *cfg.IsEnabled, nil
}

func (a *mqlNutanixCluster) snmpTransports() ([]any, error) {
	cfg, err := a.snmpConfig()
	if err != nil {
		return nil, err
	}
	return snmpTransportDicts(cfg), nil
}

func (a *mqlNutanixCluster) snmpUsers() ([]any, error) {
	cfg, err := a.snmpConfig()
	if err != nil {
		return nil, err
	}
	return snmpUserDicts(cfg), nil
}

// snmpTransportDicts converts the SNMP agent transports to dicts carrying
// protocol and port.
func snmpTransportDicts(cfg *clustermgmtconfig.SnmpConfig) []any {
	res := []any{}
	if cfg == nil {
		return res
	}
	for _, t := range cfg.Transports {
		entry := map[string]any{}
		if t.Protocol != nil {
			entry["protocol"] = t.Protocol.GetName()
		}
		if t.Port != nil {
			entry["port"] = int64(*t.Port)
		}
		res = append(res, entry)
	}
	return res
}

// snmpUserDicts converts the SNMPv3 users to dicts carrying username, authType
// and privType. The authentication and privacy keys are secrets and are never
// copied.
func snmpUserDicts(cfg *clustermgmtconfig.SnmpConfig) []any {
	res := []any{}
	if cfg == nil {
		return res
	}
	for _, u := range cfg.Users {
		entry := map[string]any{}
		if u.Username != nil {
			entry["username"] = *u.Username
		}
		if u.AuthType != nil {
			entry["authType"] = u.AuthType.GetName()
		}
		if u.PrivType != nil {
			entry["privType"] = u.PrivType.GetName()
		}
		res = append(res, entry)
	}
	return res
}

func (a *mqlNutanixCluster) rsyslogServers() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.NutanixConnection)
	id := a.clusterId
	resp, err := guard(conn.CmgMu(), func() (*clustermgmtconfig.ListRsyslogServersByClusterIdApiResponse, error) {
		return conn.ClustersApi().ListRsyslogServersByClusterId(&id)
	})
	if err != nil {
		var apiErr clustermgmtclient.GenericOpenAPIError
		if errors.As(err, &apiErr) && strings.HasPrefix(apiErr.Status, "403") {
			return nil, llx.Forbidden(err, llx.WithPermissions("View Cluster Rsyslog Server"))
		}
		return nil, err
	}

	var servers []clustermgmtconfig.RsyslogServer
	switch data := resp.GetData().(type) {
	case nil:
		// An answer without a list means there are no servers. The client library
		// drops decoding errors, so a body without metadata was not understood.
		if resp.Metadata == nil {
			a.RsyslogServers.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
	case []clustermgmtconfig.RsyslogServer:
		servers = data
	default:
		return nil, fmt.Errorf("nutanix: unexpected response type %T from ListRsyslogServersByClusterId", data)
	}

	res := make([]any, 0, len(servers))
	for i := range servers {
		s := &servers[i]
		var address, protocol *string
		if ip := clusterIPToString(s.IpAddress); ip != "" {
			address = &ip
		}
		if s.NetworkProtocol != nil {
			protocol = new(s.NetworkProtocol.GetName())
		}
		extID := ""
		if s.ExtId != nil {
			extID = *s.ExtId
		}
		server, err := CreateResource(a.MqlRuntime, "nutanix.cluster.rsyslogServer", map[string]*llx.RawData{
			"__id":     llx.StringData(fmt.Sprintf("%s/rsyslogServer/%s", a.clusterId, subResourceID(extID, a.clusterId, "rsyslogServer", i))),
			"id":       llx.StringDataPtr(s.ExtId),
			"name":     llx.StringDataPtr(s.ServerName),
			"address":  llx.StringDataPtr(address),
			"port":     llx.IntDataPtr(s.Port),
			"protocol": llx.StringDataPtr(protocol),
			"modules":  llx.ArrayData(rsyslogModuleDicts(s.Modules), types.Dict),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, server)
	}
	return res, nil
}

// rsyslogModuleDicts converts the modules a syslog server receives to dicts
// carrying name, logSeverityLevel and monitorFiles.
func rsyslogModuleDicts(modules []clustermgmtconfig.RsyslogModuleItem) []any {
	res := make([]any, 0, len(modules))
	for _, m := range modules {
		entry := map[string]any{}
		if m.Name != nil {
			entry["name"] = m.Name.GetName()
		}
		if m.LogSeverityLevel != nil {
			entry["logSeverityLevel"] = m.LogSeverityLevel.GetName()
		}
		if m.ShouldLogMonitorFiles != nil {
			entry["monitorFiles"] = *m.ShouldLogMonitorFiles
		}
		res = append(res, entry)
	}
	return res
}

// httpProxyExemptionDicts converts the HTTP proxy allowlist (targets that
// bypass the proxy) to dicts carrying target and targetType.
func httpProxyExemptionDicts(list []clustermgmtconfig.HttpProxyWhiteListConfig) []any {
	res := []any{}
	for _, w := range list {
		entry := map[string]any{}
		if w.Target != nil {
			entry["target"] = *w.Target
		}
		if w.TargetType != nil {
			entry["targetType"] = w.TargetType.GetName()
		}
		res = append(res, entry)
	}
	return res
}

func (a *mqlNutanixCluster) network() (*mqlNutanixClusterNetworkConfig, error) {
	n := a.cacheNetwork
	if n == nil {
		a.Network.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	nameServers := []any{}
	for i := range n.NameServerIpList {
		nameServers = append(nameServers, clusterIPOrFqdnToString(&n.NameServerIpList[i]))
	}
	ntpServers := []any{}
	for i := range n.NtpServerIpList {
		ntpServers = append(ntpServers, clusterIPOrFqdnToString(&n.NtpServerIpList[i]))
	}
	nfs := []any{}
	for _, s := range n.NfsSubnetWhitelist {
		nfs = append(nfs, s)
	}

	httpProxies := []any{}
	for i := range n.HttpProxyList {
		p := n.HttpProxyList[i]
		proxy := map[string]any{
			"ipAddress": clusterIPToString(p.IpAddress),
			"port":      derefInt(p.Port),
		}
		if p.Name != nil {
			proxy["name"] = *p.Name
		}
		if p.Username != nil {
			proxy["username"] = *p.Username
		}
		proxyTypes := []any{}
		for _, t := range p.ProxyTypes {
			proxyTypes = append(proxyTypes, t.GetName())
		}
		proxy["proxyTypes"] = proxyTypes
		httpProxies = append(httpProxies, proxy)
	}

	fqdn := ""
	if n.Fqdn != nil {
		fqdn = *n.Fqdn
	}
	externalSubnet := ""
	if n.ExternalSubnet != nil {
		externalSubnet = *n.ExternalSubnet
	}
	internalSubnet := ""
	if n.InternalSubnet != nil {
		internalSubnet = *n.InternalSubnet
	}
	var kmsType *string
	if n.KeyManagementServerType != nil {
		kmsType = new(n.KeyManagementServerType.GetName())
	}
	smtpEmail := ""
	var smtpType *string
	smtpServerAddress := ""
	var smtpServerPort *int
	if n.SmtpServer != nil {
		if n.SmtpServer.EmailAddress != nil {
			smtpEmail = *n.SmtpServer.EmailAddress
		}
		if n.SmtpServer.Type != nil {
			smtpType = new(n.SmtpServer.Type.GetName())
		}
		// The server block also carries the SMTP password; it is never read.
		if n.SmtpServer.Server != nil {
			smtpServerAddress = clusterIPOrFqdnToString(n.SmtpServer.Server.IpAddress)
			smtpServerPort = n.SmtpServer.Server.Port
		}
	}

	var backplaneSegmentationEnabled *bool
	var backplaneVlanTag *int64
	backplaneSubnet := ""
	backplaneNetmask := ""
	if n.Backplane != nil {
		backplaneSegmentationEnabled = n.Backplane.IsSegmentationEnabled
		backplaneVlanTag = n.Backplane.VlanTag
		backplaneSubnet = clusterIPv4ToString(n.Backplane.Subnet)
		backplaneNetmask = clusterIPv4ToString(n.Backplane.Netmask)
	}

	managementServerType := ""
	managementServerAddress := ""
	var managementServerRegistered *bool
	if n.ManagementServer != nil {
		if n.ManagementServer.Type != nil {
			managementServerType = n.ManagementServer.Type.GetName()
		}
		managementServerAddress = clusterIPToString(n.ManagementServer.Ip)
		managementServerRegistered = n.ManagementServer.IsRegistered
	}

	res, err := CreateResource(a.MqlRuntime, "nutanix.cluster.networkConfig", map[string]*llx.RawData{
		"__id":                    llx.StringData(fmt.Sprintf("%s/network", a.clusterId)),
		"externalAddress":         llx.StringData(clusterIPToString(n.ExternalAddress)),
		"externalDataServiceIp":   llx.StringData(clusterIPToString(n.ExternalDataServiceIp)),
		"externalSubnet":          llx.StringData(externalSubnet),
		"internalSubnet":          llx.StringData(internalSubnet),
		"fqdn":                    llx.StringData(fqdn),
		"masqueradingIp":          llx.StringData(clusterIPToString(n.MasqueradingIp)),
		"masqueradingPort":        llx.IntDataPtr(n.MasqueradingPort),
		"nameServers":             llx.ArrayData(nameServers, types.String),
		"ntpServers":              llx.ArrayData(ntpServers, types.String),
		"nfsSubnetWhitelist":      llx.ArrayData(nfs, types.String),
		"keyManagementServerType": llx.StringDataPtr(kmsType),
		"smtpEmailAddress":        llx.StringData(smtpEmail),
		"smtpType":                llx.StringDataPtr(smtpType),
		"httpProxies":             llx.ArrayData(httpProxies, types.Dict),
		"httpProxyExemptions":     llx.ArrayData(httpProxyExemptionDicts(n.HttpProxyWhiteList), types.Dict),
		"smtpServerAddress":       llx.StringData(smtpServerAddress),
		"smtpServerPort":          llx.IntDataPtr(smtpServerPort),

		"backplaneSegmentationEnabled": llx.BoolDataPtr(backplaneSegmentationEnabled),
		"backplaneSubnet":              llx.StringData(backplaneSubnet),
		"backplaneNetmask":             llx.StringData(backplaneNetmask),
		"backplaneVlanTag":             llx.IntDataPtr(backplaneVlanTag),
		"managementServerType":         llx.StringData(managementServerType),
		"managementServerAddress":      llx.StringData(managementServerAddress),
		"managementServerRegistered":   llx.BoolDataPtr(managementServerRegistered),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlNutanixClusterNetworkConfig), nil
}

func (a *mqlNutanixCluster) faultTolerance() (*mqlNutanixClusterFaultToleranceState, error) {
	ft := a.cacheFaultTolerance
	if ft == nil {
		a.FaultTolerance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	// As in newMqlCluster, a value the API leaves out reads as null.
	var current, desired, domain *string
	if ft.CurrentClusterFaultTolerance != nil {
		current = new(ft.CurrentClusterFaultTolerance.GetName())
	}
	if ft.DesiredClusterFaultTolerance != nil {
		desired = new(ft.DesiredClusterFaultTolerance.GetName())
	}
	if ft.DomainAwarenessLevel != nil {
		domain = new(ft.DomainAwarenessLevel.GetName())
	}
	var cassandra, zookeeper *bool
	if ft.RedundancyStatus != nil {
		cassandra = ft.RedundancyStatus.IsCassandraPreparationDone
		zookeeper = ft.RedundancyStatus.IsZookeeperPreparationDone
	}

	res, err := CreateResource(a.MqlRuntime, "nutanix.cluster.faultToleranceState", map[string]*llx.RawData{
		"__id":                         llx.StringData(fmt.Sprintf("%s/faultTolerance", a.clusterId)),
		"currentClusterFaultTolerance": llx.StringDataPtr(current),
		"desiredClusterFaultTolerance": llx.StringDataPtr(desired),
		"currentMaxFaultTolerance":     llx.IntDataPtr(ft.CurrentMaxFaultTolerance),
		"desiredMaxFaultTolerance":     llx.IntDataPtr(ft.DesiredMaxFaultTolerance),
		"domainAwarenessLevel":         llx.StringDataPtr(domain),
		"cassandraPreparationDone":     llx.BoolDataPtr(cassandra),
		"zookeeperPreparationDone":     llx.BoolDataPtr(zookeeper),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlNutanixClusterFaultToleranceState), nil
}

func (a *mqlNutanixCluster) nodes() ([]any, error) {
	res := []any{}
	for i := range a.cacheNodeList {
		n := a.cacheNodeList[i]
		nodeUuid := ""
		if n.NodeUuid != nil {
			nodeUuid = *n.NodeUuid
		}
		mqlNode, err := CreateResource(a.MqlRuntime, "nutanix.cluster.node", map[string]*llx.RawData{
			"__id":           llx.StringData(subResourceID(nodeUuid, a.clusterId, "node", i)),
			"id":             llx.StringData(nodeUuid),
			"hostIp":         llx.StringData(clusterIPToString(n.HostIp)),
			"controllerVmIp": llx.StringData(clusterIPToString(n.ControllerVmIp)),
		})
		if err != nil {
			return nil, err
		}
		node := mqlNode.(*mqlNutanixClusterNode)
		node.cacheClusterId = a.clusterId
		node.cacheNodeUuid = nodeUuid
		res = append(res, node)
	}
	return res, nil
}

type mqlNutanixClusterNodeInternal struct {
	cacheClusterId string
	cacheNodeUuid  string
}

func (a *mqlNutanixClusterNode) host() (*mqlNutanixHost, error) {
	if a.cacheClusterId == "" || a.cacheNodeUuid == "" {
		a.Host.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := hostByID(a.MqlRuntime, a.cacheClusterId, a.cacheNodeUuid)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.Host.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

// hostByID resolves a host by the pair of identifiers the clustermgmt API
// needs, the external UUID of the owning cluster and the external UUID of the
// host itself, returning the cached resource when it was already created
// during this scan. A nil result means the host could not be found.
func hostByID(runtime *plugin.Runtime, clusterID, hostID string) (*mqlNutanixHost, error) {
	if h, ok := cachedResource[*mqlNutanixHost](runtime, "nutanix.host", hostID); ok {
		return h, nil
	}
	conn := runtime.Connection.(*connection.NutanixConnection)
	resp, err := guard(conn.CmgMu(), func() (*clustermgmtconfig.GetHostApiResponse, error) {
		return conn.ClustersApi().GetHostById(&clusterID, &hostID)
	})
	if err != nil {
		return nil, err
	}
	data := resp.GetData()
	if data == nil {
		return nil, nil
	}
	host, ok := data.(clustermgmtconfig.Host)
	if !ok {
		return nil, nil
	}
	return newMqlHost(runtime, &host)
}

func newMqlHost(runtime *plugin.Runtime, h *clustermgmtconfig.Host) (*mqlNutanixHost, error) {
	if h.ExtId == nil {
		return nil, nil
	}
	hypervisorType := ""
	hypervisorFullName := ""
	hypervisorState := ""
	hypervisorAcropolisConnectionState := ""
	hypervisorExternalAddress := ""
	hypervisorUserName := ""
	vmCount := int64(0)
	if h.Hypervisor != nil {
		hv := h.Hypervisor
		if hv.Type != nil {
			hypervisorType = hv.Type.GetName()
		}
		if hv.FullName != nil {
			hypervisorFullName = *hv.FullName
		}
		if hv.State != nil {
			hypervisorState = hv.State.GetName()
		}
		if hv.AcropolisConnectionState != nil {
			hypervisorAcropolisConnectionState = hv.AcropolisConnectionState.GetName()
		}
		hypervisorExternalAddress = clusterIPToString(hv.ExternalAddress)
		if hv.UserName != nil {
			hypervisorUserName = *hv.UserName
		}
		vmCount = derefInt64(hv.NumberOfVms)
	}

	hostType := ""
	if h.HostType != nil {
		hostType = h.HostType.GetName()
	}
	nodeStatus := ""
	if h.NodeStatus != nil {
		nodeStatus = h.NodeStatus.GetName()
	}

	gpus := []any{}
	for _, g := range h.GpuList {
		gpus = append(gpus, g)
	}

	res, err := CreateResource(runtime, "nutanix.host", map[string]*llx.RawData{
		"__id":             llx.StringDataPtr(h.ExtId),
		"id":               llx.StringDataPtr(h.ExtId),
		"tenantId":         llx.StringDataPtr(h.TenantId),
		"name":             llx.StringDataPtr(h.HostName),
		"hostType":         llx.StringData(hostType),
		"blockModel":       llx.StringDataPtr(h.BlockModel),
		"blockSerial":      llx.StringDataPtr(h.BlockSerial),
		"rackableUnitUuid": llx.StringDataPtr(h.RackableUnitUuid),
		// The v4.0 API does not report a node-level serial number.
		"cpuModel":                           llx.StringDataPtr(h.CpuModel),
		"cpuCores":                           llx.IntData(derefInt64(h.NumberOfCpuCores)),
		"cpuSockets":                         llx.IntData(derefInt64(h.NumberOfCpuSockets)),
		"cpuThreads":                         llx.IntData(derefInt64(h.NumberOfCpuThreads)),
		"cpuCapacityHz":                      llx.IntData(derefInt64(h.CpuCapacityHz)),
		"cpuFrequencyHz":                     llx.IntData(derefInt64(h.CpuFrequencyHz)),
		"memorySizeBytes":                    llx.IntData(derefInt64(h.MemorySizeBytes)),
		"gpuDriverVersion":                   llx.StringDataPtr(h.GpuDriverVersion),
		"gpus":                               llx.ArrayData(gpus, types.String),
		"hypervisorType":                     llx.StringData(hypervisorType),
		"hypervisorFullName":                 llx.StringData(hypervisorFullName),
		"hypervisorState":                    llx.StringData(hypervisorState),
		"hypervisorAcropolisConnectionState": llx.StringData(hypervisorAcropolisConnectionState),
		"hypervisorExternalAddress":          llx.StringData(hypervisorExternalAddress),
		"hypervisorUserName":                 llx.StringData(hypervisorUserName),
		"vmCount":                            llx.IntData(vmCount),
		"bootTime":                           llx.TimeDataPtr(usecsToTime(h.BootTimeUsecs)),
		"nodeStatus":                         llx.StringData(nodeStatus),
		"maintenanceState":                   llx.StringDataPtr(h.MaintenanceState),
		"isDegraded":                         llx.BoolDataPtr(h.IsDegraded),
		"isRebootPending":                    llx.BoolDataPtr(h.IsRebootPending),
		"isSecureBooted":                     llx.BoolDataPtr(h.IsSecureBooted),
		"isHardwareVirtualized":              llx.BoolDataPtr(h.IsHardwareVirtualized),
		"hasCsr":                             llx.BoolDataPtr(h.HasCsr),
		"failoverClusterFqdn":                llx.StringDataPtr(h.FailoverClusterFqdn),
		"failoverClusterNodeStatus":          llx.StringDataPtr(h.FailoverClusterNodeStatus),
		"defaultVmLocation":                  llx.StringDataPtr(h.DefaultVmLocation),
		"defaultVhdLocation":                 llx.StringDataPtr(h.DefaultVhdLocation),
	})
	if err != nil {
		return nil, err
	}
	mqlHost := res.(*mqlNutanixHost)
	if h.Cluster != nil && h.Cluster.Uuid != nil {
		mqlHost.clusterUuid = *h.Cluster.Uuid
	}
	mqlHost.hostId = ""
	if h.ExtId != nil {
		mqlHost.hostId = *h.ExtId
	}
	if h.DefaultVmContainerUuid != nil {
		mqlHost.cacheDefaultVmContainerId = *h.DefaultVmContainerUuid
	}
	if h.DefaultVhdContainerUuid != nil {
		mqlHost.cacheDefaultVhdContainerId = *h.DefaultVhdContainerUuid
	}
	mqlHost.cacheControllerVm = h.ControllerVm
	mqlHost.cacheIpmi = h.Ipmi
	mqlHost.cacheDisks = h.Disk
	return mqlHost, nil
}

func (a *mqlNutanixHost) controllerVm() (*mqlNutanixHostControllerVmInfo, error) {
	cvm := a.cacheControllerVm
	if cvm == nil {
		a.ControllerVm.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	rdma := []any{}
	for i := range cvm.RdmaBackplaneAddress {
		rdma = append(rdma, clusterIPToString(&cvm.RdmaBackplaneAddress[i]))
	}
	res, err := CreateResource(a.MqlRuntime, "nutanix.host.controllerVmInfo", map[string]*llx.RawData{
		"__id":                   llx.StringData(fmt.Sprintf("%s/controllerVm", a.hostId)),
		"externalAddress":        llx.StringData(clusterIPToString(cvm.ExternalAddress)),
		"backplaneAddress":       llx.StringData(clusterIPToString(cvm.BackplaneAddress)),
		"natIp":                  llx.StringData(clusterIPToString(cvm.NatIp)),
		"natPort":                llx.IntData(derefInt(cvm.NatPort)),
		"isInMaintenanceMode":    llx.BoolDataPtr(cvm.IsInMaintenanceMode),
		"rdmaBackplaneAddresses": llx.ArrayData(rdma, types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlNutanixHostControllerVmInfo), nil
}

func (a *mqlNutanixHost) ipmi() (*mqlNutanixHostIpmiInfo, error) {
	ipmi := a.cacheIpmi
	if ipmi == nil {
		a.Ipmi.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(a.MqlRuntime, "nutanix.host.ipmiInfo", map[string]*llx.RawData{
		"__id":     llx.StringData(fmt.Sprintf("%s/ipmi", a.hostId)),
		"ip":       llx.StringData(clusterIPToString(ipmi.Ip)),
		"username": llx.StringDataPtr(ipmi.Username),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlNutanixHostIpmiInfo), nil
}

func (a *mqlNutanixHost) disks() ([]any, error) {
	res := []any{}
	for i := range a.cacheDisks {
		d := a.cacheDisks[i]
		uuid := ""
		if d.Uuid != nil {
			uuid = *d.Uuid
		}
		storageTier := ""
		if d.StorageTier != nil {
			storageTier = d.StorageTier.GetName()
		}
		mqlDisk, err := CreateResource(a.MqlRuntime, "nutanix.host.disk", map[string]*llx.RawData{
			"__id":        llx.StringData(subResourceID(uuid, a.hostId, "disk", i)),
			"id":          llx.StringData(uuid),
			"mountPath":   llx.StringDataPtr(d.MountPath),
			"serialId":    llx.StringDataPtr(d.SerialId),
			"sizeInBytes": llx.IntData(derefInt64(d.SizeInBytes)),
			"storageTier": llx.StringData(storageTier),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlDisk)
	}
	return res, nil
}

func newMqlVm(runtime *plugin.Runtime, vm *vmmconfig.Vm) (*mqlNutanixVm, error) {
	if vm.ExtId == nil {
		return nil, nil
	}
	powerState := ""
	if vm.PowerState != nil {
		powerState = vm.PowerState.GetName()
	}
	machineType := ""
	if vm.MachineType != nil {
		machineType = vm.MachineType.GetName()
	}
	protectionType := ""
	if vm.ProtectionType != nil {
		protectionType = vm.ProtectionType.GetName()
	}

	categories := []any{}
	for _, cat := range vm.Categories {
		if cat.ExtId != nil {
			categories = append(categories, *cat.ExtId)
		}
	}

	// Source carries the entity the VM was created from. When the entity is a
	// VM, sourceVm resolves it; otherwise the raw ExtId is exposed as sourceId.
	sourceType := ""
	sourceVmId := ""
	sourceId := ""
	if vm.Source != nil {
		if vm.Source.EntityType != nil {
			sourceType = vm.Source.EntityType.GetName()
		}
		if vm.Source.ExtId != nil {
			if sourceType == "VM" {
				sourceVmId = *vm.Source.ExtId
			} else {
				sourceId = *vm.Source.ExtId
			}
		}
	}

	bootType, secureBootEnabled := vmBootSettings(vm.BootConfig)
	vtpmEnabled, vtpmVersion := vmVtpmSettings(vm.VtpmConfig)

	res, err := CreateResource(runtime, "nutanix.vm", map[string]*llx.RawData{
		"__id":     llx.StringDataPtr(vm.ExtId),
		"id":       llx.StringDataPtr(vm.ExtId),
		"tenantId": llx.StringDataPtr(vm.TenantId),
		// The v4.0 API does not report a project reference on the VM.
		"sourceType":                        llx.StringData(sourceType),
		"sourceId":                          llx.StringData(sourceId),
		"name":                              llx.StringDataPtr(vm.Name),
		"description":                       llx.StringDataPtr(vm.Description),
		"powerState":                        llx.StringData(powerState),
		"numSockets":                        llx.IntData(derefInt(vm.NumSockets)),
		"numCoresPerSocket":                 llx.IntData(derefInt(vm.NumCoresPerSocket)),
		"numThreadsPerCore":                 llx.IntData(derefInt(vm.NumThreadsPerCore)),
		"numNumaNodes":                      llx.IntData(derefInt(vm.NumNumaNodes)),
		"memorySizeBytes":                   llx.IntData(derefInt64(vm.MemorySizeBytes)),
		"biosUuid":                          llx.StringDataPtr(vm.BiosUuid),
		"generationUuid":                    llx.StringDataPtr(vm.GenerationUuid),
		"machineType":                       llx.StringData(machineType),
		"hardwareClockTimezone":             llx.StringDataPtr(vm.HardwareClockTimezone),
		"protectionType":                    llx.StringData(protectionType),
		"categories":                        llx.ArrayData(categories, types.String),
		"isAgentVm":                         llx.BoolDataPtr(vm.IsAgentVm),
		"isCpuHotplugEnabled":               llx.BoolDataPtr(vm.IsCpuHotplugEnabled),
		"isCpuPassthroughEnabled":           llx.BoolDataPtr(vm.IsCpuPassthroughEnabled),
		"isMemoryOvercommitEnabled":         llx.BoolDataPtr(vm.IsMemoryOvercommitEnabled),
		"isVcpuHardPinningEnabled":          llx.BoolDataPtr(vm.IsVcpuHardPinningEnabled),
		"isGpuConsoleEnabled":               llx.BoolDataPtr(vm.IsGpuConsoleEnabled),
		"isVgaConsoleEnabled":               llx.BoolDataPtr(vm.IsVgaConsoleEnabled),
		"isScsiControllerEnabled":           llx.BoolDataPtr(vm.IsScsiControllerEnabled),
		"isLiveMigrateCapable":              llx.BoolDataPtr(vm.IsLiveMigrateCapable),
		"isCrossClusterMigrationInProgress": llx.BoolDataPtr(vm.IsCrossClusterMigrationInProgress),
		"isBrandingEnabled":                 llx.BoolDataPtr(vm.IsBrandingEnabled),
		"bootType":                          llx.StringDataPtr(bootType),
		"secureBootEnabled":                 llx.BoolDataPtr(secureBootEnabled),
		"vtpmEnabled":                       llx.BoolDataPtr(vtpmEnabled),
		"vtpmVersion":                       llx.StringDataPtr(vtpmVersion),
		"createTime":                        llx.TimeDataPtr(vm.CreateTime),
		"updateTime":                        llx.TimeDataPtr(vm.UpdateTime),
	})
	if err != nil {
		return nil, err
	}
	mqlVm := res.(*mqlNutanixVm)
	if vm.ExtId != nil {
		mqlVm.vmId = *vm.ExtId
	}
	if vm.Cluster != nil && vm.Cluster.ExtId != nil {
		mqlVm.clusterExtId = *vm.Cluster.ExtId
	}
	if vm.Host != nil && vm.Host.ExtId != nil {
		mqlVm.hostExtId = *vm.Host.ExtId
	}
	if vm.OwnershipInfo != nil && vm.OwnershipInfo.Owner != nil && vm.OwnershipInfo.Owner.ExtId != nil {
		mqlVm.cacheOwnerId = *vm.OwnershipInfo.Owner.ExtId
	}
	mqlVm.cacheSourceVmId = sourceVmId
	mqlVm.cacheDisks = vm.Disks
	mqlVm.cacheNics = vm.Nics
	mqlVm.cacheGpus = vm.Gpus
	mqlVm.cacheCdRoms = vm.CdRoms
	mqlVm.cacheGuestTools = vm.GuestTools
	return mqlVm, nil
}

// vmBootSettings reads the firmware boot mode and Secure Boot state from a
// VM's boot configuration. Both are nil when the configuration is absent or
// holds a variant this SDK does not know. Legacy boot cannot use Secure Boot,
// so it reports false. A UEFI record without the Secure Boot flag reports nil.
func vmBootSettings(bc *vmmconfig.OneOfVmBootConfig) (*string, *bool) {
	if bc == nil {
		return nil, nil
	}
	switch v := bc.GetValue().(type) {
	case vmmconfig.LegacyBoot:
		return new("LEGACY"), new(false)
	case vmmconfig.UefiBoot:
		return new("UEFI"), v.IsSecureBootEnabled
	default:
		return nil, nil
	}
}

// vmVtpmSettings reads whether a vTPM is enabled and its version. A VM
// without a vTPM configuration has no vTPM. A configuration without the
// enabled flag reports nil.
func vmVtpmSettings(cfg *vmmconfig.VtpmConfig) (*bool, *string) {
	if cfg == nil {
		return new(false), nil
	}
	return cfg.IsVtpmEnabled, cfg.Version
}

func (a *mqlNutanixVm) disks() ([]any, error) {
	res := []any{}
	for i := range a.cacheDisks {
		d := a.cacheDisks[i]
		extId := ""
		if d.ExtId != nil {
			extId = *d.ExtId
		}
		busType := ""
		busIndex := int64(0)
		if d.DiskAddress != nil {
			if d.DiskAddress.BusType != nil {
				busType = d.DiskAddress.BusType.GetName()
			}
			busIndex = derefInt(d.DiskAddress.Index)
		}
		tenantId := ""
		if d.TenantId != nil {
			tenantId = *d.TenantId
		}
		sizeBytes := int64(0)
		diskExtId := ""
		storageContainerId := ""
		var isMigrating *bool
		// dataSource records the image or VM disk a disk's contents were seeded
		// from. The reference is a OneOf of either an image or a VM disk.
		sourceImageId := ""
		sourceDiskId := ""
		sourceVmId := ""
		if d.BackingInfo != nil {
			if vd, ok := d.BackingInfo.GetValue().(vmmconfig.VmDisk); ok {
				sizeBytes = derefInt64(vd.DiskSizeBytes)
				if vd.DiskExtId != nil {
					diskExtId = *vd.DiskExtId
				}
				if vd.StorageContainer != nil && vd.StorageContainer.ExtId != nil {
					storageContainerId = *vd.StorageContainer.ExtId
				}
				isMigrating = vd.IsMigrationInProgress
				if vd.DataSource != nil && vd.DataSource.Reference != nil {
					switch ref := vd.DataSource.Reference.GetValue().(type) {
					case vmmconfig.ImageReference:
						if ref.ImageExtId != nil {
							sourceImageId = *ref.ImageExtId
						}
					case vmmconfig.VmDiskReference:
						if ref.DiskExtId != nil {
							sourceDiskId = *ref.DiskExtId
						}
						if ref.VmReference != nil && ref.VmReference.ExtId != nil {
							sourceVmId = *ref.VmReference.ExtId
						}
					}
				}
			}
		}
		mqlDisk, err := CreateResource(a.MqlRuntime, "nutanix.vm.disk", map[string]*llx.RawData{
			"__id":                  llx.StringData(subResourceID(extId, a.vmId, "disk", i)),
			"id":                    llx.StringData(extId),
			"tenantId":              llx.StringData(tenantId),
			"busType":               llx.StringData(busType),
			"busIndex":              llx.IntData(busIndex),
			"sizeBytes":             llx.IntData(sizeBytes),
			"diskExtId":             llx.StringData(diskExtId),
			"sourceDiskId":          llx.StringData(sourceDiskId),
			"isMigrationInProgress": llx.BoolDataPtr(isMigrating),
		})
		if err != nil {
			return nil, err
		}
		mqlVmDisk := mqlDisk.(*mqlNutanixVmDisk)
		mqlVmDisk.cacheStorageContainerId = storageContainerId
		mqlVmDisk.cacheSourceVmId = sourceVmId
		mqlVmDisk.cacheSourceImageId = sourceImageId
		res = append(res, mqlVmDisk)
	}
	return res, nil
}

type mqlNutanixVmDiskInternal struct {
	cacheStorageContainerId string
	cacheSourceVmId         string
	cacheSourceImageId      string
}

func (a *mqlNutanixVmDisk) sourceImage() (*mqlNutanixImage, error) {
	if a.cacheSourceImageId == "" {
		a.SourceImage.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := imageByID(a.MqlRuntime, a.cacheSourceImageId)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.SourceImage.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlNutanixVmDisk) sourceVm() (*mqlNutanixVm, error) {
	if a.cacheSourceVmId == "" {
		a.SourceVm.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := vmByID(a.MqlRuntime, a.cacheSourceVmId)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.SourceVm.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlNutanixVmDisk) storageContainer() (*mqlNutanixStorageContainer, error) {
	if a.cacheStorageContainerId == "" {
		a.StorageContainer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := storageContainerByID(a.MqlRuntime, a.cacheStorageContainerId)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.StorageContainer.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlNutanixVm) nics() ([]any, error) {
	res := []any{}
	for i := range a.cacheNics {
		n := a.cacheNics[i]
		extId := ""
		if n.ExtId != nil {
			extId = *n.ExtId
		}
		macAddress := ""
		model := ""
		var isConnected *bool
		if n.BackingInfo != nil {
			if n.BackingInfo.MacAddress != nil {
				macAddress = *n.BackingInfo.MacAddress
			}
			if n.BackingInfo.Model != nil {
				model = n.BackingInfo.Model.GetName()
			}
			isConnected = n.BackingInfo.IsConnected
		}
		nicType := ""
		vlanMode := ""
		subnetId := ""
		ipAddresses := []any{}
		learnedIps := []any{}
		if n.NetworkInfo != nil {
			ni := n.NetworkInfo
			if ni.NicType != nil {
				nicType = ni.NicType.GetName()
			}
			if ni.VlanMode != nil {
				vlanMode = ni.VlanMode.GetName()
			}
			if ni.Subnet != nil && ni.Subnet.ExtId != nil {
				subnetId = *ni.Subnet.ExtId
			}
			if ni.Ipv4Config != nil {
				if ni.Ipv4Config.IpAddress != nil {
					ipAddresses = append(ipAddresses, vmIPv4ToString(ni.Ipv4Config.IpAddress))
				}
				for j := range ni.Ipv4Config.SecondaryIpAddressList {
					ipAddresses = append(ipAddresses, vmIPv4ToString(&ni.Ipv4Config.SecondaryIpAddressList[j]))
				}
			}
			if ni.Ipv4Info != nil {
				for j := range ni.Ipv4Info.LearnedIpAddresses {
					learnedIps = append(learnedIps, vmIPv4ToString(&ni.Ipv4Info.LearnedIpAddresses[j]))
				}
			}
		}
		mqlNic, err := CreateResource(a.MqlRuntime, "nutanix.vm.nic", map[string]*llx.RawData{
			"__id":               llx.StringData(subResourceID(extId, a.vmId, "nic", i)),
			"id":                 llx.StringData(extId),
			"macAddress":         llx.StringData(macAddress),
			"model":              llx.StringData(model),
			"isConnected":        llx.BoolDataPtr(isConnected),
			"nicType":            llx.StringData(nicType),
			"vlanMode":           llx.StringData(vlanMode),
			"ipAddresses":        llx.ArrayData(ipAddresses, types.String),
			"learnedIpAddresses": llx.ArrayData(learnedIps, types.String),
		})
		if err != nil {
			return nil, err
		}
		mqlNic.(*mqlNutanixVmNic).cacheSubnetId = subnetId
		res = append(res, mqlNic)
	}
	return res, nil
}

type mqlNutanixVmNicInternal struct {
	cacheSubnetId string
}

func (a *mqlNutanixVmNic) subnet() (*mqlNutanixNetworkSubnet, error) {
	if a.cacheSubnetId == "" {
		a.Subnet.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := subnetByID(a.MqlRuntime, a.cacheSubnetId)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.Subnet.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlNutanixVm) gpus() ([]any, error) {
	res := []any{}
	for i := range a.cacheGpus {
		g := a.cacheGpus[i]
		extId := ""
		if g.ExtId != nil {
			extId = *g.ExtId
		}
		mode := ""
		if g.Mode != nil {
			mode = g.Mode.GetName()
		}
		vendor := ""
		if g.Vendor != nil {
			vendor = g.Vendor.GetName()
		}
		mqlGpu, err := CreateResource(a.MqlRuntime, "nutanix.vm.gpu", map[string]*llx.RawData{
			"__id":                   llx.StringData(subResourceID(extId, a.vmId, "gpu", i)),
			"id":                     llx.StringData(extId),
			"name":                   llx.StringDataPtr(g.Name),
			"mode":                   llx.StringData(mode),
			"vendor":                 llx.StringData(vendor),
			"deviceId":               llx.IntData(derefInt(g.DeviceId)),
			"fraction":               llx.IntData(derefInt(g.Fraction)),
			"frameBufferSizeBytes":   llx.IntData(derefInt64(g.FrameBufferSizeBytes)),
			"numVirtualDisplayHeads": llx.IntData(derefInt(g.NumVirtualDisplayHeads)),
			"guestDriverVersion":     llx.StringDataPtr(g.GuestDriverVersion),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlGpu)
	}
	return res, nil
}

func (a *mqlNutanixVm) cdRoms() ([]any, error) {
	res := []any{}
	for i := range a.cacheCdRoms {
		c := a.cacheCdRoms[i]
		extId := ""
		if c.ExtId != nil {
			extId = *c.ExtId
		}
		isoType := ""
		if c.IsoType != nil {
			isoType = c.IsoType.GetName()
		}
		busType := ""
		busIndex := int64(0)
		if c.DiskAddress != nil {
			if c.DiskAddress.BusType != nil {
				busType = c.DiskAddress.BusType.GetName()
			}
			busIndex = derefInt(c.DiskAddress.Index)
		}
		sizeBytes := int64(0)
		storageContainerId := ""
		if c.BackingInfo != nil {
			sizeBytes = derefInt64(c.BackingInfo.DiskSizeBytes)
			if c.BackingInfo.StorageContainer != nil && c.BackingInfo.StorageContainer.ExtId != nil {
				storageContainerId = *c.BackingInfo.StorageContainer.ExtId
			}
		}
		mqlCdRom, err := CreateResource(a.MqlRuntime, "nutanix.vm.cdrom", map[string]*llx.RawData{
			"__id":      llx.StringData(subResourceID(extId, a.vmId, "cdrom", i)),
			"id":        llx.StringData(extId),
			"isoType":   llx.StringData(isoType),
			"busType":   llx.StringData(busType),
			"busIndex":  llx.IntData(busIndex),
			"sizeBytes": llx.IntData(sizeBytes),
		})
		if err != nil {
			return nil, err
		}
		mqlCdRom.(*mqlNutanixVmCdrom).cacheStorageContainerId = storageContainerId
		res = append(res, mqlCdRom)
	}
	return res, nil
}

type mqlNutanixVmCdromInternal struct {
	cacheStorageContainerId string
}

func (a *mqlNutanixVmCdrom) storageContainer() (*mqlNutanixStorageContainer, error) {
	if a.cacheStorageContainerId == "" {
		a.StorageContainer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := storageContainerByID(a.MqlRuntime, a.cacheStorageContainerId)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.StorageContainer.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlNutanixVm) guestTools() (*mqlNutanixVmGuestToolsInfo, error) {
	gt := a.cacheGuestTools
	if gt == nil {
		a.GuestTools.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	capabilities := []any{}
	for _, c := range gt.Capabilities {
		capabilities = append(capabilities, c.GetName())
	}
	res, err := CreateResource(a.MqlRuntime, "nutanix.vm.guestToolsInfo", map[string]*llx.RawData{
		"__id":                 llx.StringData(fmt.Sprintf("%s/guestTools", a.vmId)),
		"isEnabled":            llx.BoolDataPtr(gt.IsEnabled),
		"isInstalled":          llx.BoolDataPtr(gt.IsInstalled),
		"isReachable":          llx.BoolDataPtr(gt.IsReachable),
		"isIsoInserted":        llx.BoolDataPtr(gt.IsIsoInserted),
		"isVssSnapshotCapable": llx.BoolDataPtr(gt.IsVssSnapshotCapable),
		"version":              llx.StringDataPtr(gt.Version),
		"availableVersion":     llx.StringDataPtr(gt.AvailableVersion),
		"guestOsVersion":       llx.StringDataPtr(gt.GuestOsVersion),
		"capabilities":         llx.ArrayData(capabilities, types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlNutanixVmGuestToolsInfo), nil
}

// ---------------------------------------------------------------------------
// cross-references
// ---------------------------------------------------------------------------

type mqlNutanixHostInternal struct {
	hostId                     string
	clusterUuid                string
	cacheDefaultVmContainerId  string
	cacheDefaultVhdContainerId string
	cacheControllerVm          *clustermgmtconfig.ControllerVmReference
	cacheIpmi                  *clustermgmtconfig.IpmiReference
	cacheDisks                 []clustermgmtconfig.DiskReference
}

func (a *mqlNutanixHost) defaultVmContainer() (*mqlNutanixStorageContainer, error) {
	if a.cacheDefaultVmContainerId == "" {
		a.DefaultVmContainer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := storageContainerByID(a.MqlRuntime, a.cacheDefaultVmContainerId)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.DefaultVmContainer.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlNutanixHost) defaultVhdContainer() (*mqlNutanixStorageContainer, error) {
	if a.cacheDefaultVhdContainerId == "" {
		a.DefaultVhdContainer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := storageContainerByID(a.MqlRuntime, a.cacheDefaultVhdContainerId)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.DefaultVhdContainer.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlNutanixHost) prismCentral() (*mqlNutanixCluster, error) {
	res, err := prismCentralOf(a.MqlRuntime, "")
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.PrismCentral.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlNutanixHost) cluster() (*mqlNutanixCluster, error) {
	if a.clusterUuid == "" {
		a.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := clusterByID(a.MqlRuntime, a.clusterUuid)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

type mqlNutanixVmInternal struct {
	vmId            string
	clusterExtId    string
	hostExtId       string
	cacheOwnerId    string
	cacheSourceVmId string
	cacheDisks      []vmmconfig.Disk
	cacheNics       []vmmconfig.Nic
	cacheGpus       []vmmconfig.Gpu
	cacheCdRoms     []vmmconfig.CdRom
	cacheGuestTools *vmmconfig.GuestTools
}

func (a *mqlNutanixVm) owner() (*mqlNutanixIamUser, error) {
	if a.cacheOwnerId == "" {
		a.Owner.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := userByID(a.MqlRuntime, a.cacheOwnerId)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.Owner.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlNutanixVm) sourceVm() (*mqlNutanixVm, error) {
	if a.cacheSourceVmId == "" {
		a.SourceVm.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := vmByID(a.MqlRuntime, a.cacheSourceVmId)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.SourceVm.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

// vmByID resolves a Nutanix VM by its external UUID, returning the cached
// resource when it was already created during this scan and otherwise fetching
// it on demand. A nil result means the VM could not be found.
func vmByID(runtime *plugin.Runtime, vmID string) (*mqlNutanixVm, error) {
	if v, ok := cachedResource[*mqlNutanixVm](runtime, "nutanix.vm", vmID); ok {
		return v, nil
	}
	conn := runtime.Connection.(*connection.NutanixConnection)
	id := vmID
	resp, err := guard(conn.VmmMu(), func() (*vmmconfig.GetVmApiResponse, error) {
		return conn.VmApi().GetVmById(&id)
	})
	if err != nil {
		return nil, err
	}
	data := resp.GetData()
	if data == nil {
		return nil, nil
	}
	vm, ok := data.(vmmconfig.Vm)
	if !ok {
		return nil, nil
	}
	return newMqlVm(runtime, &vm)
}

func (a *mqlNutanixVm) cluster() (*mqlNutanixCluster, error) {
	if a.clusterExtId == "" {
		a.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := clusterByID(a.MqlRuntime, a.clusterExtId)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlNutanixVm) host() (*mqlNutanixHost, error) {
	if a.hostExtId == "" || a.clusterExtId == "" {
		a.Host.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := hostByID(a.MqlRuntime, a.clusterExtId, a.hostExtId)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.Host.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func clusterByID(runtime *plugin.Runtime, clusterID string) (*mqlNutanixCluster, error) {
	if c, ok := cachedResource[*mqlNutanixCluster](runtime, "nutanix.cluster", clusterID); ok {
		return c, nil
	}
	conn := runtime.Connection.(*connection.NutanixConnection)
	id := clusterID
	resp, err := guard(conn.CmgMu(), func() (*clustermgmtconfig.GetClusterApiResponse, error) {
		return conn.ClustersApi().GetClusterById(&id, nil)
	})
	if err != nil {
		return nil, err
	}
	data := resp.GetData()
	if data == nil {
		return nil, nil
	}
	cluster, ok := data.(clustermgmtconfig.Cluster)
	if !ok {
		return nil, nil
	}
	return newMqlCluster(runtime, &cluster)
}
