// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/option"
	tpu "google.golang.org/api/tpu/v2"
)

const service_tpu = "tpu.googleapis.com"

type mqlGcpProjectTpuServiceInternal struct {
	serviceGate
	locationsOnce sync.Once
	locations     []string
	locationsErr  error
}

func (g *mqlGcpProject) tpu() (*mqlGcpProjectTpuService, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	res, err := CreateResource(g.MqlRuntime, "gcp.project.tpuService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.Id.Data),
	})
	if err != nil {
		return nil, err
	}
	serviceEnabled, err := g.isServiceEnabled(service_tpu)
	if err != nil {
		return nil, err
	}
	svc := res.(*mqlGcpProjectTpuService)
	svc.recordEnabled(serviceEnabled)
	if !serviceEnabled {
		log.Debug().Str("service", service_tpu).Msg("gcp service is not enabled, skipping")
	}
	return svc, nil
}

func initGcpProjectTpuService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	conn, ok := runtime.Connection.(*connection.GcpConnection)
	if !ok {
		return nil, nil, errors.New("invalid connection provided, it is not a GCP connection")
	}
	return map[string]*llx.RawData{"projectId": llx.StringData(conn.ResourceID())}, nil, nil
}

func (g *mqlGcpProjectTpuService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/tpuService", g.ProjectId.Data), nil
}

// isEnabled reports whether the Cloud TPU API is enabled on this project.
func (g *mqlGcpProjectTpuService) isEnabled() (bool, error) {
	return g.resolveEnabled(g.MqlRuntime, g.ProjectId, service_tpu)
}

// httpClient returns the authenticated client the Cloud TPU REST service is
// built on. Each caller builds the service with tpu.NewService itself, which
// is what lets the permission extractor attribute its calls.
func (g *mqlGcpProjectTpuService) httpClient() (option.ClientOption, error) {
	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	client, err := conn.Client(tpu.CloudPlatformScope)
	if err != nil {
		return nil, err
	}
	return option.WithHTTPClient(client), nil
}

// listLocations returns the zones Cloud TPU reports for the project, read once
// per service resource.
func (g *mqlGcpProjectTpuService) listLocations() ([]string, error) {
	g.locationsOnce.Do(func() {
		ctx := context.Background()
		opt, err := g.httpClient()
		if err != nil {
			g.locationsErr = err
			return
		}
		svc, err := tpu.NewService(ctx, opt)
		if err != nil {
			g.locationsErr = err
			return
		}
		g.locationsErr = svc.Projects.Locations.List("projects/"+g.ProjectId.Data).Pages(ctx, func(page *tpu.ListLocationsResponse) error {
			for _, l := range page.Locations {
				if l == nil {
					continue
				}
				if parent := tpuLocationParent(g.ProjectId.Data, l.LocationId); parent != "" {
					g.locations = append(g.locations, parent)
				}
			}
			return nil
		})
	})
	return g.locations, g.locationsErr
}

// tpuLocationPattern is the shape of a Cloud TPU location: a zone such as
// us-central2-b or a region such as us-central1.
var tpuLocationPattern = regexp.MustCompile(`^[a-z]+(-[a-z]+)*[0-9]+(-[a-z])?$`)

// tpuLocationParent builds the parent the per-location list calls use from a
// location ID the API reported. The ID is placed in the request path, so
// anything that is not a zone or region is dropped ("").
func tpuLocationParent(projectId, locationId string) string {
	if projectId == "" || !tpuLocationPattern.MatchString(locationId) {
		return ""
	}
	return "projects/" + projectId + "/locations/" + locationId
}

// eachTpuLocation lists one kind of TPU resource in every location. Callers
// consult the service gate first.
func (g *mqlGcpProjectTpuService) eachTpuLocation(kind, permission string, fn func(location string) ([]any, error)) ([]any, error) {
	locations, err := g.listLocations()
	if err != nil {
		return listRefusal(err, "cannot list Cloud TPU locations", "tpu.locations.list")
	}
	// A location that fails is logged and skipped; the listing fails only
	// when every location does, which is how a refusal for the whole project
	// reaches the caller instead of reading as an empty list.
	res, err := listAcrossAgentLocations(kind, locations, fn)
	if err != nil {
		return listRefusal(err, "cannot list Cloud TPU "+kind, permission)
	}
	return res, nil
}

// tpuNameWithoutProject drops the "projects/{project}/" prefix of a Cloud TPU
// resource name. The API may name the project by id in one field and by
// number in another, so two names of the same resource compare equal only
// without it.
func tpuNameWithoutProject(name string) string {
	if strings.HasPrefix(name, "projects/") {
		parts := strings.SplitN(name, "/", 3)
		if len(parts) == 3 {
			return parts[2]
		}
	}
	return name
}

// zoneRegion returns the region of a zone, us-central2 for us-central2-b.
func zoneRegion(zone string) string {
	if i := strings.LastIndex(zone, "-"); i > 0 {
		return zone[:i]
	}
	return zone
}

// tpuNetworkPath expands a Cloud TPU network reference to a resource path.
// The API accepts and may return a bare network name, which names a network
// of the node's own project.
func tpuNetworkPath(projectId, network string) string {
	if network == "" || strings.Contains(network, "/") {
		return network
	}
	return "projects/" + projectId + "/global/networks/" + network
}

// tpuSubnetworkPath expands a Cloud TPU subnetwork reference to a resource
// path. A bare name is a subnetwork in the region of the node's zone.
func tpuSubnetworkPath(projectId, zone, subnetwork string) string {
	if subnetwork == "" || strings.Contains(subnetwork, "/") {
		return subnetwork
	}
	return "projects/" + projectId + "/regions/" + zoneRegion(zone) + "/subnetworks/" + subnetwork
}

// tpuUsesDefaultServiceAccount reports whether a TPU node runs as the Compute
// Engine default service account. Cloud TPU uses it when no email is set.
func tpuUsesDefaultServiceAccount(sa *tpu.ServiceAccount) bool {
	if sa == nil || sa.Email == "" {
		return true
	}
	return defaultComputeServiceAccountRe.MatchString(sa.Email)
}

// tpuHasFullCloudPlatformScope reports whether a TPU node's service account
// may call every Cloud API: either cloud-platform is granted or no scope is
// set, which Cloud TPU treats as access to all Cloud APIs.
func tpuHasFullCloudPlatformScope(sa *tpu.ServiceAccount) bool {
	if sa == nil || len(sa.Scope) == 0 {
		return true
	}
	for _, s := range sa.Scope {
		if s == cloudPlatformOAuthScope || s == "cloud-platform" {
			return true
		}
	}
	return false
}

// tpuNetworkConfigs returns a node's network configurations. A node carries
// either one networkConfig or a list of networkConfigs.
func tpuNetworkConfigs(n *tpu.Node) []*tpu.NetworkConfig {
	if n == nil {
		return nil
	}
	if len(n.NetworkConfigs) > 0 {
		return n.NetworkConfigs
	}
	if n.NetworkConfig != nil {
		return []*tpu.NetworkConfig{n.NetworkConfig}
	}
	return nil
}

// tpuExternalIps returns the external addresses of a node's workers.
func tpuExternalIps(endpoints []*tpu.NetworkEndpoint) []any {
	res := []any{}
	for _, e := range endpoints {
		if e != nil && e.AccessConfig != nil && e.AccessConfig.ExternalIp != "" {
			res = append(res, e.AccessConfig.ExternalIp)
		}
	}
	return res
}

// tpuHasPublicIp reports whether a node is reachable from the internet: a
// worker holds an external address, or a network configuration requests
// external addresses (a stopped node has no endpoints but gets them on start).
func tpuHasPublicIp(cfgs []*tpu.NetworkConfig, endpoints []*tpu.NetworkEndpoint) bool {
	if len(tpuExternalIps(endpoints)) > 0 {
		return true
	}
	for _, c := range cfgs {
		if c != nil && c.EnableExternalIps {
			return true
		}
	}
	return false
}

func tpuNetworkEndpoints(endpoints []*tpu.NetworkEndpoint) []any {
	res := make([]any, 0, len(endpoints))
	for _, e := range endpoints {
		if e == nil {
			continue
		}
		externalIp := ""
		if e.AccessConfig != nil {
			externalIp = e.AccessConfig.ExternalIp
		}
		res = append(res, map[string]any{
			"ipAddress":  e.IpAddress,
			"port":       e.Port,
			"externalIp": externalIp,
		})
	}
	return res
}

func tpuSymptoms(symptoms []*tpu.Symptom) []any {
	res := make([]any, 0, len(symptoms))
	for _, s := range symptoms {
		if s == nil {
			continue
		}
		res = append(res, map[string]any{
			"symptomType": s.SymptomType,
			"details":     s.Details,
			"workerId":    s.WorkerId,
			"createdAt":   s.CreateTime,
		})
	}
	return res
}

func tpuUpcomingMaintenance(m *tpu.UpcomingMaintenance) map[string]any {
	if m == nil {
		return nil
	}
	return map[string]any{
		"type":                  m.Type,
		"maintenanceStatus":     m.MaintenanceStatus,
		"canReschedule":         m.CanReschedule,
		"windowStartTime":       m.WindowStartTime,
		"windowEndTime":         m.WindowEndTime,
		"latestWindowStartTime": m.LatestWindowStartTime,
	}
}

// tpuQueuedResourceTier names the capacity tier of a queued resource.
func tpuQueuedResourceTier(qr *tpu.QueuedResource) string {
	switch {
	case qr == nil:
		return ""
	case qr.Spot != nil:
		return "SPOT"
	case qr.Guaranteed != nil:
		return "GUARANTEED"
	}
	return ""
}

func newMqlTpuNetworkConfigs(runtime *plugin.Runtime, parentId, projectId, zone string, cfgs []*tpu.NetworkConfig) ([]any, error) {
	res := make([]any, 0, len(cfgs))
	for i, c := range cfgs {
		if c == nil {
			continue
		}
		r, err := CreateResource(runtime, "gcp.project.tpuService.node.networkConfig", map[string]*llx.RawData{
			"__id":              llx.StringData(fmt.Sprintf("%s/networkConfig/%d", parentId, i)),
			"enableExternalIps": llx.BoolData(c.EnableExternalIps),
			"canIpForward":      llx.BoolData(c.CanIpForward),
			"queueCount":        llx.IntData(c.QueueCount),
		})
		if err != nil {
			return nil, err
		}
		mqlCfg := r.(*mqlGcpProjectTpuServiceNodeNetworkConfig)
		mqlCfg.cacheNetwork = tpuNetworkPath(projectId, c.Network)
		mqlCfg.cacheSubnetwork = tpuSubnetworkPath(projectId, zone, c.Subnetwork)
		mqlCfg.cacheProjectId = projectId
		res = append(res, r)
	}
	return res, nil
}

type mqlGcpProjectTpuServiceNodeNetworkConfigInternal struct {
	cacheNetwork    string
	cacheSubnetwork string
	cacheProjectId  string
}

// tpuRefInProject reports whether a Compute Engine reference read from API
// data (a self-link or a "projects/..." path) names the given project. Only
// resources of the scanned project are looked up.
func tpuRefInProject(ref, projectId string) bool {
	ref = strings.TrimPrefix(ref, "https://www.googleapis.com/compute/v1/")
	ref = strings.TrimPrefix(ref, "https://compute.googleapis.com/compute/v1/")
	return projectId != "" && projectFromResourceName(ref) == projectId
}

func (g *mqlGcpProjectTpuServiceNodeNetworkConfig) network() (*mqlGcpProjectComputeServiceNetwork, error) {
	if g.cacheNetwork == "" || !tpuRefInProject(g.cacheNetwork, g.cacheProjectId) {
		g.Network.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return getNetworkByUrl(g.cacheNetwork, g.MqlRuntime)
}

func (g *mqlGcpProjectTpuServiceNodeNetworkConfig) subnetwork() (*mqlGcpProjectComputeServiceSubnetwork, error) {
	if g.cacheSubnetwork == "" || !tpuRefInProject(g.cacheSubnetwork, g.cacheProjectId) {
		g.Subnetwork.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return getSubnetworkByUrl(g.cacheSubnetwork, g.MqlRuntime)
}

type mqlGcpProjectTpuServiceNodeInternal struct {
	cacheServiceAccountEmail string
	cacheBootDiskKmsKey      string
	cacheQueuedResource      string
}

func (g *mqlGcpProjectTpuServiceNode) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectTpuService) nodes() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	projectId := g.ProjectId.Data
	ctx := context.Background()
	opt, err := g.httpClient()
	if err != nil {
		return nil, err
	}
	svc, err := tpu.NewService(ctx, opt)
	if err != nil {
		return nil, err
	}
	return g.eachTpuLocation("nodes", "tpu.nodes.list", func(location string) ([]any, error) {
		var items []any
		err := svc.Projects.Locations.Nodes.List(location).Pages(ctx, func(page *tpu.ListNodesResponse) error {
			for _, n := range page.Nodes {
				if n == nil {
					continue
				}
				r, err := newMqlTpuNode(g.MqlRuntime, projectId, n)
				if err != nil {
					return err
				}
				items = append(items, r)
			}
			return nil
		})
		return items, err
	})
}

func newMqlTpuNode(runtime *plugin.Runtime, projectId string, n *tpu.Node) (plugin.Resource, error) {
	zone := tpuLocationOf(n.Name)
	cfgs := tpuNetworkConfigs(n)
	networkConfigs, err := newMqlTpuNetworkConfigs(runtime, n.Name, projectId, zone, cfgs)
	if err != nil {
		return nil, err
	}

	var acceleratorConfigType, acceleratorConfigTopology string
	if n.AcceleratorConfig != nil {
		acceleratorConfigType = n.AcceleratorConfig.Type
		acceleratorConfigTopology = n.AcceleratorConfig.Topology
	}
	var scopes []string
	if n.ServiceAccount != nil {
		scopes = n.ServiceAccount.Scope
	}
	var enableSecureBoot bool
	if n.ShieldedInstanceConfig != nil {
		enableSecureBoot = n.ShieldedInstanceConfig.EnableSecureBoot
	}
	var preemptible, spot, reserved bool
	if n.SchedulingConfig != nil {
		preemptible = n.SchedulingConfig.Preemptible
		spot = n.SchedulingConfig.Spot
		reserved = n.SchedulingConfig.Reserved
	}

	dataDisks := make([]any, 0, len(n.DataDisks))
	for i, d := range n.DataDisks {
		if d == nil {
			continue
		}
		r, err := CreateResource(runtime, "gcp.project.tpuService.node.dataDisk", map[string]*llx.RawData{
			"__id": llx.StringData(fmt.Sprintf("%s/dataDisk/%d", n.Name, i)),
			"mode": llx.StringData(d.Mode),
		})
		if err != nil {
			return nil, err
		}
		mqlDisk := r.(*mqlGcpProjectTpuServiceNodeDataDisk)
		mqlDisk.cacheSourceDisk = d.SourceDisk
		mqlDisk.cacheProjectId = projectId
		dataDisks = append(dataDisks, r)
	}

	upcomingMaintenance := llx.NilData
	if m := tpuUpcomingMaintenance(n.UpcomingMaintenance); m != nil {
		upcomingMaintenance = llx.DictData(m)
	}

	id := ""
	if n.Id != 0 {
		id = fmt.Sprintf("%d", n.Id)
	}

	r, err := CreateResource(runtime, "gcp.project.tpuService.node", map[string]*llx.RawData{
		"name":                      llx.StringData(n.Name),
		"id":                        llx.StringData(id),
		"projectId":                 llx.StringData(projectId),
		"location":                  llx.StringData(zone),
		"description":               llx.StringData(n.Description),
		"acceleratorType":           llx.StringData(n.AcceleratorType),
		"acceleratorConfigType":     llx.StringData(acceleratorConfigType),
		"acceleratorConfigTopology": llx.StringData(acceleratorConfigTopology),
		"apiVersion":                llx.StringData(n.ApiVersion),
		"runtimeVersion":            llx.StringData(n.RuntimeVersion),
		"state":                     llx.StringData(n.State),
		"health":                    llx.StringData(n.Health),
		"healthDescription":         llx.StringData(n.HealthDescription),
		"protectionTier":            llx.StringData(n.ProtectionTier),
		"cidrBlock":                 llx.StringData(n.CidrBlock),
		"networkConfigs":            llx.ArrayData(networkConfigs, types.Resource("gcp.project.tpuService.node.networkConfig")),
		"networkEndpoints":          llx.ArrayData(tpuNetworkEndpoints(n.NetworkEndpoints), types.Dict),
		"externalIps":               llx.ArrayData(tpuExternalIps(n.NetworkEndpoints), types.String),
		"hasPublicIp":               llx.BoolData(tpuHasPublicIp(cfgs, n.NetworkEndpoints)),
		"serviceAccountScopes":      llx.ArrayData(convert.SliceAnyToInterface(scopes), types.String),
		"usesDefaultServiceAccount": llx.BoolData(tpuUsesDefaultServiceAccount(n.ServiceAccount)),
		"hasFullCloudPlatformScope": llx.BoolData(tpuHasFullCloudPlatformScope(n.ServiceAccount)),
		"enableSecureBoot":          llx.BoolData(enableSecureBoot),
		"preemptible":               llx.BoolData(preemptible),
		"spot":                      llx.BoolData(spot),
		"reserved":                  llx.BoolData(reserved),
		"dataDisks":                 llx.ArrayData(dataDisks, types.Resource("gcp.project.tpuService.node.dataDisk")),
		"labels":                    llx.MapData(convert.MapToInterfaceMap(n.Labels), types.String),
		"metadata":                  llx.MapData(convert.MapToInterfaceMap(n.Metadata), types.String),
		"tags":                      llx.ArrayData(convert.SliceAnyToInterface(n.Tags), types.String),
		"multisliceNode":            llx.BoolData(n.MultisliceNode),
		"symptoms":                  llx.ArrayData(tpuSymptoms(n.Symptoms), types.Dict),
		"upcomingMaintenance":       upcomingMaintenance,
		"createdAt":                 llx.TimeDataPtr(parseTime(n.CreateTime)),
	})
	if err != nil {
		return nil, err
	}
	mqlNode := r.(*mqlGcpProjectTpuServiceNode)
	if n.ServiceAccount != nil {
		mqlNode.cacheServiceAccountEmail = n.ServiceAccount.Email
	}
	if n.BootDiskConfig != nil && n.BootDiskConfig.CustomerEncryptionKey != nil {
		mqlNode.cacheBootDiskKmsKey = n.BootDiskConfig.CustomerEncryptionKey.KmsKeyName
	}
	mqlNode.cacheQueuedResource = n.QueuedResource
	return r, nil
}

// tpuLocationOf returns the location segment of a Cloud TPU resource name
// such as projects/p/locations/us-central2-b/nodes/n.
func tpuLocationOf(name string) string {
	parts := strings.Split(name, "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "locations" {
			return parts[i+1]
		}
	}
	return ""
}

func (g *mqlGcpProjectTpuServiceNode) serviceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	sa, err := resolveServiceAccountRef(g.MqlRuntime, g.cacheServiceAccountEmail, g.ProjectId.Data)
	if err != nil {
		return nil, err
	}
	if sa == nil {
		g.ServiceAccount.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return sa, nil
}

func (g *mqlGcpProjectTpuServiceNode) bootDiskKmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	if g.cacheBootDiskKmsKey == "" {
		g.BootDiskKmsKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(g.MqlRuntime, "gcp.project.kmsService.keyring.cryptokey",
		map[string]*llx.RawData{"resourcePath": llx.StringData(g.cacheBootDiskKmsKey)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectKmsServiceKeyringCryptokey), nil
}

func (g *mqlGcpProjectTpuServiceNode) tpuService() (*mqlGcpProjectTpuService, error) {
	res, err := NewResource(g.MqlRuntime, "gcp.project.tpuService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.ProjectId.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectTpuService), nil
}

func (g *mqlGcpProjectTpuServiceNode) queuedResource() (*mqlGcpProjectTpuServiceQueuedResource, error) {
	if g.cacheQueuedResource == "" {
		g.QueuedResource.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	svc, err := g.tpuService()
	if err != nil {
		return nil, err
	}
	qrs := svc.GetQueuedResources()
	if qrs.Error != nil {
		return nil, qrs.Error
	}
	want := tpuNameWithoutProject(g.cacheQueuedResource)
	for _, raw := range qrs.Data {
		qr := raw.(*mqlGcpProjectTpuServiceQueuedResource)
		if tpuNameWithoutProject(qr.Name.Data) == want {
			return qr, nil
		}
	}
	// The queued resource was deleted after it created the node.
	g.QueuedResource.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

type mqlGcpProjectTpuServiceNodeDataDiskInternal struct {
	cacheSourceDisk string
	cacheProjectId  string
}

func (g *mqlGcpProjectTpuServiceNodeDataDisk) disk() (*mqlGcpProjectComputeServiceDisk, error) {
	if g.cacheSourceDisk == "" {
		g.Disk.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	// Only a disk of the node's own project is looked up.
	if !tpuRefInProject(g.cacheSourceDisk, g.cacheProjectId) {
		g.Disk.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	disk, err := findComputeDiskByUrl(g.MqlRuntime, g.cacheProjectId, g.cacheSourceDisk)
	if err != nil {
		return nil, err
	}
	if disk == nil {
		g.Disk.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return disk, nil
}

func (g *mqlGcpProjectTpuServiceQueuedResource) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectTpuService) queuedResources() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	projectId := g.ProjectId.Data
	ctx := context.Background()
	opt, err := g.httpClient()
	if err != nil {
		return nil, err
	}
	svc, err := tpu.NewService(ctx, opt)
	if err != nil {
		return nil, err
	}
	// Cloud TPU has no tpu.queuedresources.* permission: the API reference
	// gates projects.locations.queuedResources.list on tpu.nodes.list.
	return g.eachTpuLocation("queuedResources", "tpu.nodes.list", func(location string) ([]any, error) {
		var items []any
		err := svc.Projects.Locations.QueuedResources.List(location).Pages(ctx, func(page *tpu.ListQueuedResourcesResponse) error {
			for _, qr := range page.QueuedResources {
				if qr == nil {
					continue
				}
				r, err := newMqlTpuQueuedResource(g.MqlRuntime, projectId, qr)
				if err != nil {
					return err
				}
				items = append(items, r)
			}
			return nil
		})
		return items, err
	})
}

func newMqlTpuQueuedResource(runtime *plugin.Runtime, projectId string, qr *tpu.QueuedResource) (plugin.Resource, error) {
	var state, stateInitiator, failureMessage string
	if qr.State != nil {
		state = qr.State.State
		stateInitiator = qr.State.StateInitiator
		if qr.State.FailedData != nil && qr.State.FailedData.Error != nil {
			failureMessage = qr.State.FailedData.Error.Message
		}
	}
	var guaranteedMinDuration string
	if qr.Guaranteed != nil {
		guaranteedMinDuration = qr.Guaranteed.MinDuration
	}
	var validAfterTime, validUntilTime, validIntervalStart, validIntervalEnd string
	var validAfterDuration, validUntilDuration string
	if p := qr.QueueingPolicy; p != nil {
		validAfterTime = p.ValidAfterTime
		validUntilTime = p.ValidUntilTime
		validAfterDuration = p.ValidAfterDuration
		validUntilDuration = p.ValidUntilDuration
		if p.ValidInterval != nil {
			validIntervalStart = p.ValidInterval.StartTime
			validIntervalEnd = p.ValidInterval.EndTime
		}
	}

	nodeSpecs := []any{}
	if qr.Tpu != nil {
		for i, spec := range qr.Tpu.NodeSpec {
			if spec == nil {
				continue
			}
			r, err := newMqlTpuNodeSpec(runtime, fmt.Sprintf("%s/nodeSpec/%d", qr.Name, i), projectId, spec)
			if err != nil {
				return nil, err
			}
			nodeSpecs = append(nodeSpecs, r)
		}
	}

	return CreateResource(runtime, "gcp.project.tpuService.queuedResource", map[string]*llx.RawData{
		"name":                  llx.StringData(qr.Name),
		"projectId":             llx.StringData(projectId),
		"location":              llx.StringData(tpuLocationOf(qr.Name)),
		"state":                 llx.StringData(state),
		"stateInitiator":        llx.StringData(stateInitiator),
		"failureMessage":        llx.StringData(failureMessage),
		"tier":                  llx.StringData(tpuQueuedResourceTier(qr)),
		"guaranteedMinDuration": llx.StringData(guaranteedMinDuration),
		"reservationName":       llx.StringData(qr.ReservationName),
		"validAfterTime":        llx.TimeDataPtr(parseTime(validAfterTime)),
		"validAfterDuration":    llx.StringData(validAfterDuration),
		"validUntilTime":        llx.TimeDataPtr(parseTime(validUntilTime)),
		"validUntilDuration":    llx.StringData(validUntilDuration),
		"validIntervalStart":    llx.TimeDataPtr(parseTime(validIntervalStart)),
		"validIntervalEnd":      llx.TimeDataPtr(parseTime(validIntervalEnd)),
		"nodeSpecs":             llx.ArrayData(nodeSpecs, types.Resource("gcp.project.tpuService.queuedResource.nodeSpec")),
		"createdAt":             llx.TimeDataPtr(parseTime(qr.CreateTime)),
	})
}

type mqlGcpProjectTpuServiceQueuedResourceNodeSpecInternal struct {
	cacheServiceAccountEmail string
	cacheProjectId           string
}

func newMqlTpuNodeSpec(runtime *plugin.Runtime, specId, projectId string, spec *tpu.NodeSpec) (plugin.Resource, error) {
	zone := tpuLocationOf(spec.Parent)
	n := spec.Node
	if n == nil {
		n = &tpu.Node{}
	}
	cfgs := tpuNetworkConfigs(n)
	networkConfigs, err := newMqlTpuNetworkConfigs(runtime, specId, projectId, zone, cfgs)
	if err != nil {
		return nil, err
	}
	var multisliceNodeCount int64
	var multisliceNodeIdPrefix string
	if spec.MultisliceParams != nil {
		multisliceNodeCount = spec.MultisliceParams.NodeCount
		multisliceNodeIdPrefix = spec.MultisliceParams.NodeIdPrefix
	}
	var acceleratorConfigType, acceleratorConfigTopology string
	if n.AcceleratorConfig != nil {
		acceleratorConfigType = n.AcceleratorConfig.Type
		acceleratorConfigTopology = n.AcceleratorConfig.Topology
	}
	var scopes []string
	if n.ServiceAccount != nil {
		scopes = n.ServiceAccount.Scope
	}
	var enableSecureBoot bool
	if n.ShieldedInstanceConfig != nil {
		enableSecureBoot = n.ShieldedInstanceConfig.EnableSecureBoot
	}
	var preemptible, spot, reserved bool
	if n.SchedulingConfig != nil {
		preemptible = n.SchedulingConfig.Preemptible
		spot = n.SchedulingConfig.Spot
		reserved = n.SchedulingConfig.Reserved
	}

	r, err := CreateResource(runtime, "gcp.project.tpuService.queuedResource.nodeSpec", map[string]*llx.RawData{
		"__id":                      llx.StringData(specId),
		"location":                  llx.StringData(zone),
		"nodeId":                    llx.StringData(spec.NodeId),
		"multisliceNodeCount":       llx.IntData(multisliceNodeCount),
		"multisliceNodeIdPrefix":    llx.StringData(multisliceNodeIdPrefix),
		"acceleratorType":           llx.StringData(n.AcceleratorType),
		"acceleratorConfigType":     llx.StringData(acceleratorConfigType),
		"acceleratorConfigTopology": llx.StringData(acceleratorConfigTopology),
		"runtimeVersion":            llx.StringData(n.RuntimeVersion),
		"networkConfigs":            llx.ArrayData(networkConfigs, types.Resource("gcp.project.tpuService.node.networkConfig")),
		"hasPublicIp":               llx.BoolData(tpuHasPublicIp(cfgs, nil)),
		"serviceAccountScopes":      llx.ArrayData(convert.SliceAnyToInterface(scopes), types.String),
		"usesDefaultServiceAccount": llx.BoolData(tpuUsesDefaultServiceAccount(n.ServiceAccount)),
		"hasFullCloudPlatformScope": llx.BoolData(tpuHasFullCloudPlatformScope(n.ServiceAccount)),
		"enableSecureBoot":          llx.BoolData(enableSecureBoot),
		"preemptible":               llx.BoolData(preemptible),
		"spot":                      llx.BoolData(spot),
		"reserved":                  llx.BoolData(reserved),
		"labels":                    llx.MapData(convert.MapToInterfaceMap(n.Labels), types.String),
		"tags":                      llx.ArrayData(convert.SliceAnyToInterface(n.Tags), types.String),
	})
	if err != nil {
		return nil, err
	}
	mqlSpec := r.(*mqlGcpProjectTpuServiceQueuedResourceNodeSpec)
	if n.ServiceAccount != nil {
		mqlSpec.cacheServiceAccountEmail = n.ServiceAccount.Email
	}
	mqlSpec.cacheProjectId = projectId
	return r, nil
}

func (g *mqlGcpProjectTpuServiceQueuedResourceNodeSpec) serviceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	sa, err := resolveServiceAccountRef(g.MqlRuntime, g.cacheServiceAccountEmail, g.cacheProjectId)
	if err != nil {
		return nil, err
	}
	if sa == nil {
		g.ServiceAccount.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return sa, nil
}

func (g *mqlGcpProjectTpuServiceQueuedResource) nodes() ([]any, error) {
	res, err := NewResource(g.MqlRuntime, "gcp.project.tpuService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.ProjectId.Data),
	})
	if err != nil {
		return nil, err
	}
	nodes := res.(*mqlGcpProjectTpuService).GetNodes()
	if nodes.Error != nil {
		return nil, nodes.Error
	}
	want := tpuNameWithoutProject(g.Name.Data)
	out := []any{}
	for _, raw := range nodes.Data {
		n := raw.(*mqlGcpProjectTpuServiceNode)
		if n.cacheQueuedResource != "" && tpuNameWithoutProject(n.cacheQueuedResource) == want {
			out = append(out, n)
		}
	}
	return out, nil
}

func (g *mqlGcpProjectTpuServiceAcceleratorType) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectTpuService) acceleratorTypes() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	ctx := context.Background()
	opt, err := g.httpClient()
	if err != nil {
		return nil, err
	}
	svc, err := tpu.NewService(ctx, opt)
	if err != nil {
		return nil, err
	}
	return g.eachTpuLocation("acceleratorTypes", "tpu.acceleratortypes.list", func(location string) ([]any, error) {
		var items []any
		err := svc.Projects.Locations.AcceleratorTypes.List(location).Pages(ctx, func(page *tpu.ListAcceleratorTypesResponse) error {
			for _, at := range page.AcceleratorTypes {
				if at == nil {
					continue
				}
				configs := make([]any, 0, len(at.AcceleratorConfigs))
				for _, c := range at.AcceleratorConfigs {
					if c != nil {
						configs = append(configs, map[string]any{"type": c.Type, "topology": c.Topology})
					}
				}
				r, err := CreateResource(g.MqlRuntime, "gcp.project.tpuService.acceleratorType", map[string]*llx.RawData{
					"name":               llx.StringData(at.Name),
					"location":           llx.StringData(tpuLocationOf(at.Name)),
					"type":               llx.StringData(at.Type),
					"acceleratorConfigs": llx.ArrayData(configs, types.Dict),
				})
				if err != nil {
					return err
				}
				items = append(items, r)
			}
			return nil
		})
		return items, err
	})
}

func (g *mqlGcpProjectTpuServiceRuntimeVersion) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectTpuService) runtimeVersions() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	ctx := context.Background()
	opt, err := g.httpClient()
	if err != nil {
		return nil, err
	}
	svc, err := tpu.NewService(ctx, opt)
	if err != nil {
		return nil, err
	}
	return g.eachTpuLocation("runtimeVersions", "tpu.runtimeversions.list", func(location string) ([]any, error) {
		var items []any
		err := svc.Projects.Locations.RuntimeVersions.List(location).Pages(ctx, func(page *tpu.ListRuntimeVersionsResponse) error {
			for _, rv := range page.RuntimeVersions {
				if rv == nil {
					continue
				}
				r, err := CreateResource(g.MqlRuntime, "gcp.project.tpuService.runtimeVersion", map[string]*llx.RawData{
					"name":     llx.StringData(rv.Name),
					"location": llx.StringData(tpuLocationOf(rv.Name)),
					"version":  llx.StringData(rv.Version),
				})
				if err != nil {
					return err
				}
				items = append(items, r)
			}
			return nil
		})
		return items, err
	})
}
