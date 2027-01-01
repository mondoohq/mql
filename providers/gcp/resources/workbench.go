// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	iampb "cloud.google.com/go/iam/apiv1/iampb"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	notebooksv1 "google.golang.org/api/notebooks/v1"
	notebooksv2 "google.golang.org/api/notebooks/v2"
	"google.golang.org/api/option"
	"google.golang.org/genproto/googleapis/type/expr"
)

func newNotebooksService(conn *connection.GcpConnection) (*notebooksv1.Service, error) {
	client, err := conn.Client(notebooksv1.CloudPlatformScope)
	if err != nil {
		return nil, err
	}
	return notebooksv1.NewService(context.Background(), option.WithHTTPClient(client))
}

func (g *mqlGcpProject) workbench() (*mqlGcpProjectWorkbenchService, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	res, err := CreateResource(g.MqlRuntime, "gcp.project.workbenchService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.Id.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectWorkbenchService), nil
}

func (g *mqlGcpProject) notebooks() (*mqlGcpProjectNotebooksService, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	res, err := CreateResource(g.MqlRuntime, "gcp.project.notebooksService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.Id.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectNotebooksService), nil
}

func (g *mqlGcpProjectWorkbenchService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/workbenchService", g.ProjectId.Data), nil
}

func (g *mqlGcpProjectNotebooksService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/notebooksService", g.ProjectId.Data), nil
}

func (g *mqlGcpProjectWorkbenchServiceInstance) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectNotebooksServiceInstance) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// workbenchDisablePublicIp reads disablePublicIp from an instance's GCE
// setup. Without a GCE setup the API said nothing about public IPs, so the
// result is nil (null), not false.
func workbenchDisablePublicIp(gs *notebooksv2.GceSetup) *bool {
	if gs == nil {
		return nil
	}
	v := gs.DisablePublicIp
	return &v
}

// workbenchGceSetupDict converts an instance's GCE setup. The API client leaves
// false booleans out of its JSON, so the ones the API answers by omission are
// sent explicitly: Secure Boot that is off reads false, not absent. Shielded VM
// settings the API did not return stay absent.
func workbenchGceSetupDict(gs *notebooksv2.GceSetup) (map[string]any, error) {
	if gs == nil {
		return convert.JsonToDict(gs)
	}
	setup := *gs
	setup.ForceSendFields = []string{"DisablePublicIp", "EnableIpForwarding"}
	if gs.ShieldedInstanceConfig != nil {
		shielded := *gs.ShieldedInstanceConfig
		shielded.ForceSendFields = []string{"EnableIntegrityMonitoring", "EnableSecureBoot", "EnableVtpm"}
		setup.ShieldedInstanceConfig = &shielded
	}
	return convert.JsonToDict(&setup)
}

func (g *mqlGcpProjectWorkbenchService) instances() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	client, err := conn.Client(notebooksv2.CloudPlatformScope)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	svc, err := notebooksv2.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}

	var res []any
	parent := fmt.Sprintf("projects/%s/locations/-", projectId)
	req := svc.Projects.Locations.Instances.List(parent)
	if err := req.Pages(ctx, func(page *notebooksv2.ListInstancesResponse) error {
		for _, i := range page.Instances {
			mqlInstance, err := newMqlWorkbenchInstance(g.MqlRuntime, projectId, i)
			if err != nil {
				return err
			}
			res = append(res, mqlInstance)
		}
		return nil
	}); err != nil {
		if isSkippable(err) {
			log.Debug().Str("project", projectId).Msg("vertex ai workbench api is not enabled, skipping")
			return []any{}, nil
		}
		return nil, err
	}

	return res, nil
}

// newMqlWorkbenchInstance maps a Workbench instance into an MQL resource.
// Shared by the instances lister and the init that resolves a discovered
// instance asset.
func newMqlWorkbenchInstance(runtime *plugin.Runtime, projectId string, i *notebooksv2.Instance) (*mqlGcpProjectWorkbenchServiceInstance, error) {
	gceSetup, err := workbenchGceSetupDict(i.GceSetup)
	if err != nil {
		return nil, err
	}
	upgradeHistory, err := newMqlWorkbenchUpgradeHistory(runtime, i)
	if err != nil {
		return nil, err
	}
	secureBoot, vtpm, integrityMonitoring := workbenchShieldedSettings(i.GceSetup)
	res, err := CreateResource(runtime, "gcp.project.workbenchService.instance", map[string]*llx.RawData{
		"projectId":                        llx.StringData(projectId),
		"name":                             llx.StringData(i.Name),
		"location":                         llx.StringData(locationFromResourceName(i.Name)),
		"state":                            llx.StringData(i.State),
		"healthState":                      llx.StringData(i.HealthState),
		"proxyUri":                         llx.StringData(i.ProxyUri),
		"creator":                          llx.StringData(i.Creator),
		"instanceOwners":                   llx.ArrayData(convert.SliceAnyToInterface(i.InstanceOwners), types.String),
		"disableProxyAccess":               llx.BoolData(i.DisableProxyAccess),
		"enableDeletionProtection":         llx.BoolData(i.EnableDeletionProtection),
		"enableThirdPartyIdentity":         llx.BoolData(i.EnableThirdPartyIdentity),
		"managedEndUserCredentialsEnabled": llx.BoolData(i.EnableManagedEuc),
		"upgradeHistory":                   llx.ArrayData(upgradeHistory, types.Resource("gcp.project.workbenchService.instance.upgradeHistoryEntry")),
		"labels":                           llx.MapData(convert.MapToInterfaceMap(i.Labels), types.String),
		"gceSetup":                         llx.DictData(gceSetup),
		"disablePublicIp":                  llx.BoolDataPtr(workbenchDisablePublicIp(i.GceSetup)),
		"serviceAccountScopes":             llx.ArrayData(convert.SliceAnyToInterface(workbenchServiceAccountScopes(i.GceSetup)), types.String),
		"networkTags":                      llx.ArrayData(convert.SliceAnyToInterface(workbenchNetworkTags(i.GceSetup)), types.String),
		"secureBootEnabled":                llx.BoolDataPtr(secureBoot),
		"vtpmEnabled":                      llx.BoolDataPtr(vtpm),
		"integrityMonitoringEnabled":       llx.BoolDataPtr(integrityMonitoring),
		"confidentialInstanceType":         llx.StringDataPtr(workbenchConfidentialInstanceType(i.GceSetup)),
		"rootAccessDisabled":               llx.BoolDataPtr(workbenchMetadataBool(i.GceSetup, "notebook-disable-root")),
		"terminalDisabled":                 llx.BoolDataPtr(workbenchMetadataBool(i.GceSetup, "notebook-disable-terminal")),
		"fileDownloadsDisabled":            llx.BoolDataPtr(workbenchMetadataBool(i.GceSetup, "notebook-disable-downloads")),
		"nbconvertDisabled":                llx.BoolDataPtr(workbenchMetadataBool(i.GceSetup, "notebook-disable-nbconvert")),
		"idleTimeoutSeconds":               llx.IntDataPtr(workbenchIdleTimeoutSeconds(i.GceSetup)),
		"createTime":                       llx.TimeDataPtr(parseTime(i.CreateTime)),
		"updateTime":                       llx.TimeDataPtr(parseTime(i.UpdateTime)),
	})
	if err != nil {
		return nil, err
	}
	mqlInst := res.(*mqlGcpProjectWorkbenchServiceInstance)
	mqlInst.cacheServiceAccounts, mqlInst.cacheNetworks, mqlInst.cacheSubnetworks = workbenchGceRefs(i.GceSetup)
	mqlInst.cacheKmsKeys = workbenchKmsKeys(i.GceSetup)
	return mqlInst, nil
}

// newMqlWorkbenchUpgradeHistory maps the upgrades and rollbacks of a Workbench
// instance. Entries have no ID of their own, so their position is part of the
// key.
func newMqlWorkbenchUpgradeHistory(runtime *plugin.Runtime, i *notebooksv2.Instance) ([]any, error) {
	res := make([]any, 0, len(i.UpgradeHistory))
	for idx, e := range i.UpgradeHistory {
		if e == nil {
			continue
		}
		entry, err := CreateResource(runtime, "gcp.project.workbenchService.instance.upgradeHistoryEntry", map[string]*llx.RawData{
			"__id":          llx.StringData(fmt.Sprintf("%s/upgradeHistory/%s/%d", i.Name, e.CreateTime, idx)),
			"action":        llx.StringData(e.Action),
			"state":         llx.StringData(e.State),
			"targetVersion": llx.StringData(e.TargetVersion),
			"createdAt":     llx.TimeDataPtr(parseTime(e.CreateTime)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, entry)
	}
	return res, nil
}

type mqlGcpProjectWorkbenchServiceInstanceInternal struct {
	cacheServiceAccounts []string
	cacheNetworks        []string
	cacheSubnetworks     []string
	cacheKmsKeys         []string
}

// workbenchMetadataBool reads a true/false key of the VM metadata. A key that
// is absent, or holds anything but true or false, gives nil (null): the API
// said nothing the caller could act on.
func workbenchMetadataBool(setup *notebooksv2.GceSetup, key string) *bool {
	if setup == nil {
		return nil
	}
	v, ok := setup.Metadata[key]
	if !ok {
		return nil
	}
	var res bool
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true":
		res = true
	case "false":
	default:
		return nil
	}
	return &res
}

// workbenchIdleTimeoutSeconds reads the idle shutdown timeout from the VM
// metadata, nil when it is absent or not a number.
func workbenchIdleTimeoutSeconds(setup *notebooksv2.GceSetup) *int64 {
	if setup == nil {
		return nil
	}
	v, ok := setup.Metadata["idle-timeout-seconds"]
	if !ok {
		return nil
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

// workbenchShieldedSettings returns the Shielded VM settings of an instance.
// All three are nil when the API returned no Shielded VM configuration, as in
// the gceSetup dict.
func workbenchShieldedSettings(setup *notebooksv2.GceSetup) (secureBoot, vtpm, integrityMonitoring *bool) {
	if setup == nil || setup.ShieldedInstanceConfig == nil {
		return nil, nil, nil
	}
	c := setup.ShieldedInstanceConfig
	sb, vt, im := c.EnableSecureBoot, c.EnableVtpm, c.EnableIntegrityMonitoring
	return &sb, &vt, &im
}

// workbenchConfidentialInstanceType returns the Confidential Computing
// technology of an instance, nil when it has no confidential configuration.
func workbenchConfidentialInstanceType(setup *notebooksv2.GceSetup) *string {
	if setup == nil || setup.ConfidentialInstanceConfig == nil || setup.ConfidentialInstanceConfig.ConfidentialInstanceType == "" {
		return nil
	}
	v := setup.ConfidentialInstanceConfig.ConfidentialInstanceType
	return &v
}

// workbenchNetworkTags returns the network tags of an instance's VM.
func workbenchNetworkTags(setup *notebooksv2.GceSetup) []string {
	if setup == nil {
		return []string{}
	}
	return append([]string{}, setup.Tags...)
}

// workbenchServiceAccountScopes returns the OAuth scopes of every service
// account of an instance's VM, without duplicates and in the order the API
// lists them.
func workbenchServiceAccountScopes(setup *notebooksv2.GceSetup) []string {
	res := []string{}
	if setup == nil {
		return res
	}
	for _, sa := range setup.ServiceAccounts {
		if sa == nil {
			continue
		}
		for _, scope := range sa.Scopes {
			if scope != "" && !slices.Contains(res, scope) {
				res = append(res, scope)
			}
		}
	}
	return res
}

// workbenchKmsKeys returns the customer-managed keys of the boot disk and the
// data disks, without duplicates. A disk that is not CMEK encrypted names no
// key.
func workbenchKmsKeys(setup *notebooksv2.GceSetup) []string {
	if setup == nil {
		return nil
	}
	var res []string
	add := func(key string) {
		if key != "" && !slices.Contains(res, key) {
			res = append(res, key)
		}
	}
	if setup.BootDisk != nil {
		add(setup.BootDisk.KmsKey)
	}
	for _, d := range setup.DataDisks {
		if d != nil {
			add(d.KmsKey)
		}
	}
	return res
}

func (g *mqlGcpProjectWorkbenchServiceInstance) kmsKeys() ([]any, error) {
	res := make([]any, 0, len(g.cacheKmsKeys))
	for _, name := range g.cacheKmsKeys {
		k, err := NewResource(g.MqlRuntime, "gcp.project.kmsService.keyring.cryptokey",
			map[string]*llx.RawData{"resourcePath": llx.StringData(name)})
		if err != nil {
			return nil, err
		}
		res = append(res, k)
	}
	return res, nil
}

// workbenchGceRefs returns the service account emails and the network and
// subnetwork names that a Workbench instance's VM uses, each without
// duplicates and in the order the API lists them.
func workbenchGceRefs(setup *notebooksv2.GceSetup) (serviceAccounts, networks, subnetworks []string) {
	if setup == nil {
		return nil, nil, nil
	}
	appendNew := func(list []string, v string) []string {
		if v == "" || slices.Contains(list, v) {
			return list
		}
		return append(list, v)
	}
	for _, sa := range setup.ServiceAccounts {
		if sa != nil {
			serviceAccounts = appendNew(serviceAccounts, sa.Email)
		}
	}
	for _, nic := range setup.NetworkInterfaces {
		if nic == nil {
			continue
		}
		networks = appendNew(networks, nic.Network)
		subnetworks = appendNew(subnetworks, nic.Subnet)
	}
	return serviceAccounts, networks, subnetworks
}

func (g *mqlGcpProjectWorkbenchServiceInstance) serviceAccounts() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	res := make([]any, 0, len(g.cacheServiceAccounts))
	for _, email := range g.cacheServiceAccounts {
		sa, err := resolveServiceAccountRef(g.MqlRuntime, email, g.ProjectId.Data)
		if err != nil {
			return nil, err
		}
		if sa != nil {
			res = append(res, sa)
		}
	}
	return res, nil
}

func (g *mqlGcpProjectWorkbenchServiceInstance) networks() ([]any, error) {
	res := make([]any, 0, len(g.cacheNetworks))
	for _, url := range g.cacheNetworks {
		network, err := getNetworkByUrl(url, g.MqlRuntime)
		if err != nil {
			return nil, err
		}
		if network != nil {
			res = append(res, network)
		}
	}
	return res, nil
}

func (g *mqlGcpProjectWorkbenchServiceInstance) subnetworks() ([]any, error) {
	res := make([]any, 0, len(g.cacheSubnetworks))
	for _, url := range g.cacheSubnetworks {
		subnet, err := getSubnetworkByUrl(url, g.MqlRuntime)
		if err != nil {
			return nil, err
		}
		if subnet != nil {
			res = append(res, subnet)
		}
	}
	return res, nil
}

// initGcpProjectWorkbenchServiceInstance resolves a single Workbench instance,
// which is how a discovered gcp-workbench-instance asset is scanned. Without
// arguments the name is rebuilt from the asset's platform id, whose region
// segment holds the instance's zone.
func initGcpProjectWorkbenchServiceInstance(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	name, err := resourceNameForInit(runtime, args, "gcp.project.workbenchService.instance", "instances")
	if err != nil {
		return nil, nil, err
	}
	projectId := parseProjectFromPath(name)
	if projectId == "" {
		return nil, nil, errors.New("could not determine the project from workbench instance name " + name)
	}

	conn, ok := runtime.Connection.(*connection.GcpConnection)
	if !ok {
		return nil, nil, errors.New("invalid connection provided, it is not a GCP connection")
	}
	client, err := conn.Client(notebooksv2.CloudPlatformScope)
	if err != nil {
		return nil, nil, err
	}
	ctx := context.Background()
	svc, err := notebooksv2.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, nil, err
	}
	instance, err := svc.Projects.Locations.Instances.Get(name).Context(ctx).Do()
	if err != nil {
		return nil, nil, err
	}
	res, err := newMqlWorkbenchInstance(runtime, projectId, instance)
	if err != nil {
		return nil, nil, err
	}
	return nil, res, nil
}

func (g *mqlGcpProjectNotebooksService) instances() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	svc, err := newNotebooksService(conn)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	var res []any
	parent := fmt.Sprintf("projects/%s/locations/-", projectId)
	req := svc.Projects.Locations.Instances.List(parent)
	if err := req.Pages(ctx, func(page *notebooksv1.ListInstancesResponse) error {
		for _, i := range page.Instances {
			mqlInstance, err := CreateResource(g.MqlRuntime, "gcp.project.notebooksService.instance", map[string]*llx.RawData{
				"projectId":      llx.StringData(projectId),
				"name":           llx.StringData(i.Name),
				"state":          llx.StringData(i.State),
				"machineType":    llx.StringData(i.MachineType),
				"noPublicIp":     llx.BoolData(i.NoPublicIp),
				"noProxyAccess":  llx.BoolData(i.NoProxyAccess),
				"network":        llx.StringData(i.Network),
				"subnet":         llx.StringData(i.Subnet),
				"serviceAccount": llx.StringData(i.ServiceAccount),
				"proxyUri":       llx.StringData(i.ProxyUri),
				"creator":        llx.StringData(i.Creator),
				"labels":         llx.MapData(convert.MapToInterfaceMap(i.Labels), types.String),
				"createTime":     llx.TimeDataPtr(parseTime(i.CreateTime)),
				"updateTime":     llx.TimeDataPtr(parseTime(i.UpdateTime)),
			})
			if err != nil {
				return err
			}
			res = append(res, mqlInstance)
		}
		return nil
	}); err != nil {
		if isSkippable(err) {
			log.Debug().Str("project", projectId).Msg("notebooks api is not enabled, skipping")
			return []any{}, nil
		}
		return nil, err
	}

	return res, nil
}

func (g *mqlGcpProjectWorkbenchServiceInstance) iamPolicy() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	name := g.Name.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	client, err := conn.Client(notebooksv2.CloudPlatformScope)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	// Built here rather than through a helper so the permission extractor
	// sees the service the call goes through.
	svc, err := notebooksv2.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}
	policy, err := svc.Projects.Locations.Instances.GetIamPolicy(name).
		OptionsRequestedPolicyVersion(3).Context(ctx).Do()
	if err != nil {
		return refusedRead(err, &g.IamPolicy, "could not read Workbench instance IAM policy", "notebooks.instances.getIamPolicy")
	}
	return iampbBindingsToMql(g.MqlRuntime, name, workbenchBindingsToIampb(policy.Bindings))
}

func (g *mqlGcpProjectWorkbenchServiceInstance) public() (bool, error) {
	return publicFromIamPolicy(&g.Public, g.GetIamPolicy())
}

// workbenchBindingsToIampb converts the Notebooks REST bindings to the iampb
// shape the shared binding mapper takes.
func workbenchBindingsToIampb(bindings []*notebooksv2.Binding) []*iampb.Binding {
	res := make([]*iampb.Binding, 0, len(bindings))
	for _, b := range bindings {
		if b == nil {
			continue
		}
		ib := &iampb.Binding{Role: b.Role, Members: b.Members}
		if c := b.Condition; c != nil {
			ib.Condition = &expr.Expr{Title: c.Title, Expression: c.Expression, Description: c.Description}
		}
		res = append(res, ib)
	}
	return res
}
