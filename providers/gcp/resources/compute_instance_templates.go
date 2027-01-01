// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

func (g *mqlGcpProjectComputeService) instanceTemplates() ([]any, error) {
	enabled, err := g.serviceEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}

	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)

	client, err := conn.Client(cloudresourcemanager.CloudPlatformReadOnlyScope, iam.CloudPlatformScope, compute.CloudPlatformScope)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()

	computeSvc, err := compute.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}

	var res []any
	req := computeSvc.InstanceTemplates.List(projectId)
	if err := req.Pages(ctx, func(page *compute.InstanceTemplateList) error {
		for _, tmpl := range page.Items {
			mqlTmpl, err := newMqlInstanceTemplate(g.MqlRuntime, tmpl)
			if err != nil {
				return err
			}
			res = append(res, mqlTmpl)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	return res, nil
}

func newMqlInstanceTemplate(runtime *plugin.Runtime, tmpl *compute.InstanceTemplate) (*mqlGcpProjectComputeServiceInstanceTemplate, error) {
	properties, err := convert.JsonToDict(tmpl.Properties)
	if err != nil {
		return nil, err
	}

	templateID := "gcp.project.computeService.instanceTemplate/" + strconv.FormatUint(tmpl.Id, 10)
	vmProperties, err := newMqlInstanceTemplateProperties(runtime, templateID, parseProjectFromComputeUrl(tmpl.SelfLink), tmpl.Properties)
	if err != nil {
		return nil, err
	}

	mqlTmpl, err := CreateResource(runtime, "gcp.project.computeService.instanceTemplate", map[string]*llx.RawData{
		"id":                llx.StringData(strconv.FormatUint(tmpl.Id, 10)),
		"name":              llx.StringData(tmpl.Name),
		"description":       llx.StringData(tmpl.Description),
		"selfLink":          llx.StringData(tmpl.SelfLink),
		"sourceInstance":    llx.StringData(tmpl.SourceInstance),
		"properties":        llx.DictData(properties),
		"vmProperties":      vmProperties,
		"creationTimestamp": llx.TimeDataPtr(parseTime(tmpl.CreationTimestamp)),
	})
	if err != nil {
		return nil, err
	}
	return mqlTmpl.(*mqlGcpProjectComputeServiceInstanceTemplate), nil
}

// parseRegionalInstanceTemplateURL extracts the project, region and name from
// a regional instance template URL, whatever its host and API version. ok is
// false for global templates.
func parseRegionalInstanceTemplateURL(url string) (project, region, name string, ok bool) {
	i := strings.Index(url, "projects/")
	if i < 0 {
		return "", "", "", false
	}
	parts := strings.Split(url[i:], "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "regions" || parts[4] != "instanceTemplates" {
		return "", "", "", false
	}
	return parts[1], parts[3], parts[5], true
}

// getRegionalInstanceTemplate reads a regional instance template, which
// computeService.instanceTemplates (global templates only) does not list.
// A refused read is nil without structured errors and a classified error
// with them. Any other error, including a 404 for a template that no longer
// exists, is returned as is.
func getRegionalInstanceTemplate(runtime *plugin.Runtime, project, region, name string) (*mqlGcpProjectComputeServiceInstanceTemplate, error) {
	conn := runtime.Connection.(*connection.GcpConnection)
	client, err := conn.Client(cloudresourcemanager.CloudPlatformReadOnlyScope, iam.CloudPlatformScope, compute.CloudPlatformScope)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	computeSvc, err := compute.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}

	tmpl, err := computeSvc.RegionInstanceTemplates.Get(project, region, name).Context(ctx).Do()
	if err != nil {
		rerr := classifyRefusal(err, "compute.instanceTemplates.get")
		if rerr == nil {
			return nil, err
		}
		if !plugin.StructuredErrors() {
			log.Warn().Err(err).Str("project", project).Str("region", region).Str("template", name).
				Msg("cannot read regional instance template; reporting it as null")
			return nil, nil
		}
		return nil, rerr
	}
	return newMqlInstanceTemplate(runtime, tmpl)
}

func (g *mqlGcpProjectComputeServiceInstanceTemplate) id() (string, error) {
	if g.Id.Error != nil {
		return "", g.Id.Error
	}
	id := g.Id.Data
	return fmt.Sprintf("gcp.project.computeService.instanceTemplate/%s", id), nil
}

func (g *mqlGcpProjectComputeServiceInstanceTemplate) sourceInstanceRef() (*mqlGcpProjectComputeServiceInstance, error) {
	if g.SourceInstance.Error != nil {
		return nil, g.SourceInstance.Error
	}
	url := g.SourceInstance.Data
	if url == "" {
		g.SourceInstanceRef.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	// URL format: https://www.googleapis.com/compute/v1/projects/{project}/zones/{zone}/instances/{name}
	params := strings.TrimPrefix(url, "https://www.googleapis.com/compute/v1/")
	params = strings.TrimPrefix(params, "https://compute.googleapis.com/compute/v1/")
	parts := strings.Split(params, "/")
	if len(parts) < 6 || parts[0] != "projects" || parts[2] != "zones" || parts[4] != "instances" {
		g.SourceInstanceRef.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	project, zone, name := parts[1], parts[3], parts[5]

	res, err := NewResource(g.MqlRuntime, "gcp.project.computeService.instance", map[string]*llx.RawData{
		"name":      llx.StringData(name),
		"region":    llx.StringData(zone),
		"projectId": llx.StringData(project),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectComputeServiceInstance), nil
}

// newMqlInstanceTemplateProperties promotes the instance-properties block of an
// instance template into a resource. Returns llx.NilData when the template
// carries no properties, which the API only does for a malformed template.
//
// The flattened booleans come from optional nested messages
// (shieldedInstanceConfig, confidentialInstanceConfig, scheduling,
// advancedMachineFeatures). An absent message means the feature is off, so each
// one reports false rather than staying null: a Secure Boot audit has to be able
// to tell "off" from "not read".
//
// projectID is the project the template belongs to, which is where its VMs are
// created. It may be empty when the template self-link does not parse.
func newMqlInstanceTemplateProperties(runtime *plugin.Runtime, templateID, projectID string, props *compute.InstanceProperties) (*llx.RawData, error) {
	if props == nil {
		return llx.NilData, nil
	}

	metadata := map[string]any{}
	if props.Metadata != nil {
		for _, item := range props.Metadata.Items {
			if item == nil || item.Value == nil {
				continue
			}
			metadata[item.Key] = *item.Value
		}
	}

	tags := []any{}
	if props.Tags != nil {
		for _, t := range props.Tags.Items {
			tags = append(tags, t)
		}
	}

	var enableSecureBoot, enableVtpm, enableIntegrityMonitoring bool
	if props.ShieldedInstanceConfig != nil {
		enableSecureBoot = props.ShieldedInstanceConfig.EnableSecureBoot
		enableVtpm = props.ShieldedInstanceConfig.EnableVtpm
		enableIntegrityMonitoring = props.ShieldedInstanceConfig.EnableIntegrityMonitoring
	}

	var enableConfidentialCompute bool
	var confidentialInstanceType string
	if props.ConfidentialInstanceConfig != nil {
		enableConfidentialCompute = props.ConfidentialInstanceConfig.EnableConfidentialCompute
		confidentialInstanceType = props.ConfidentialInstanceConfig.ConfidentialInstanceType
	}

	var preemptible bool
	var provisioningModel, instanceTerminationAction string
	if props.Scheduling != nil {
		preemptible = props.Scheduling.Preemptible
		provisioningModel = props.Scheduling.ProvisioningModel
		instanceTerminationAction = props.Scheduling.InstanceTerminationAction
	}

	var nestedVirtualizationEnabled bool
	if props.AdvancedMachineFeatures != nil {
		nestedVirtualizationEnabled = props.AdvancedMachineFeatures.EnableNestedVirtualization
	}

	serviceAccounts := []any{}
	for _, sa := range props.ServiceAccounts {
		if sa == nil {
			continue
		}
		mqlSa, err := CreateResource(runtime, "gcp.project.computeService.serviceaccount", map[string]*llx.RawData{
			"__id":   llx.StringData(templateID + "/serviceaccount/" + sa.Email),
			"email":  llx.StringData(sa.Email),
			"scopes": llx.ArrayData(convert.SliceAnyToInterface(sa.Scopes), types.String),
		})
		if err != nil {
			return nil, err
		}
		serviceAccounts = append(serviceAccounts, mqlSa)
	}

	disks, err := convert.JsonToDictSlice(props.Disks)
	if err != nil {
		return nil, err
	}
	networkInterfaces, err := convert.JsonToDictSlice(props.NetworkInterfaces)
	if err != nil {
		return nil, err
	}

	// The id carries the position, not the interface name: a template is not
	// required to name its interfaces, and two unnamed ones must stay distinct.
	nics := make([]any, 0, len(props.NetworkInterfaces))
	for i, ni := range props.NetworkInterfaces {
		if ni == nil {
			continue
		}
		nic, err := newMqlComputeNetworkInterfaceWithID(runtime, templateID+"/vmProperties/networkInterface/"+strconv.Itoa(i), ni)
		if err != nil {
			return nil, err
		}
		nics = append(nics, nic)
	}

	accelerators, err := newMqlComputeAccelerators(runtime, templateID+"/vmProperties", props.GuestAccelerators)
	if err != nil {
		return nil, err
	}

	res, err := CreateResource(runtime, "gcp.project.computeService.instanceTemplate.instanceProperties", map[string]*llx.RawData{
		"__id":                        llx.StringData(templateID + "/vmProperties"),
		"machineType":                 llx.StringData(props.MachineType),
		"canIpForward":                llx.BoolData(props.CanIpForward),
		"minCpuPlatform":              llx.StringData(props.MinCpuPlatform),
		"metadata":                    llx.MapData(metadata, types.String),
		"tags":                        llx.ArrayData(tags, types.String),
		"enableSecureBoot":            llx.BoolData(enableSecureBoot),
		"enableVtpm":                  llx.BoolData(enableVtpm),
		"enableIntegrityMonitoring":   llx.BoolData(enableIntegrityMonitoring),
		"enableConfidentialCompute":   llx.BoolData(enableConfidentialCompute),
		"confidentialInstanceType":    llx.StringData(confidentialInstanceType),
		"serviceAccounts":             llx.ArrayData(serviceAccounts, types.Resource("gcp.project.computeService.serviceaccount")),
		"preemptible":                 llx.BoolData(preemptible),
		"provisioningModel":           llx.StringData(provisioningModel),
		"instanceTerminationAction":   llx.StringData(instanceTerminationAction),
		"keyRevocationActionType":     llx.StringData(props.KeyRevocationActionType),
		"nestedVirtualizationEnabled": llx.BoolData(nestedVirtualizationEnabled),
		"labels":                      llx.MapData(convert.MapToInterfaceMap(props.Labels), types.String),
		"disks":                       llx.ArrayData(disks, types.Dict),
		"networkInterfaces":           llx.ArrayData(networkInterfaces, types.Dict),
		"accelerators":                llx.ArrayData(accelerators, types.Resource("gcp.project.computeService.instance.accelerator")),
		"nics":                        llx.ArrayData(nics, types.Resource("gcp.project.computeService.instance.networkInterface")),
	})
	if err != nil {
		return nil, err
	}
	res.(*mqlGcpProjectComputeServiceInstanceTemplateInstanceProperties).cacheProjectId = projectID
	return llx.ResourceData(res, "gcp.project.computeService.instanceTemplate.instanceProperties"), nil
}

type mqlGcpProjectComputeServiceInstanceTemplateInstancePropertiesInternal struct {
	// cacheProjectId is the project of the template, whose commonInstanceMetadata
	// the VMs inherit for keys the template does not set.
	cacheProjectId string
}

// templateNics returns the network interfaces of the template.
func (g *mqlGcpProjectComputeServiceInstanceTemplateInstanceProperties) templateNics() ([]*mqlGcpProjectComputeServiceInstanceNetworkInterface, error) {
	nics := g.GetNics()
	if nics.Error != nil {
		return nil, nics.Error
	}
	res := make([]*mqlGcpProjectComputeServiceInstanceNetworkInterface, 0, len(nics.Data))
	for _, n := range nics.Data {
		if nic, ok := n.(*mqlGcpProjectComputeServiceInstanceNetworkInterface); ok && nic != nil {
			res = append(res, nic)
		}
	}
	return res, nil
}

func (g *mqlGcpProjectComputeServiceInstanceTemplateInstanceProperties) networks() ([]any, error) {
	nics, err := g.templateNics()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(nics))
	for _, url := range distinctRefs(nics, func(n *mqlGcpProjectComputeServiceInstanceNetworkInterface) string { return n.cacheNetworkUrl }) {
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

func (g *mqlGcpProjectComputeServiceInstanceTemplateInstanceProperties) subnetworks() ([]any, error) {
	nics, err := g.templateNics()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(nics))
	for _, url := range distinctRefs(nics, func(n *mqlGcpProjectComputeServiceInstanceNetworkInterface) string { return n.cacheSubnetworkUrl }) {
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

// distinctRefs collects the non-empty references the interfaces carry, in
// interface order, each once. Two interfaces on the same network yield one
// entry, whichever host form each reference is written with.
func distinctRefs(nics []*mqlGcpProjectComputeServiceInstanceNetworkInterface, ref func(*mqlGcpProjectComputeServiceInstanceNetworkInterface) string) []string {
	seen := map[string]struct{}{}
	res := []string{}
	for _, nic := range nics {
		url := ref(nic)
		key := computeRefKey(url)
		if key == "" {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		res = append(res, url)
	}
	return res
}

// hasPublicIp is null for a template without any network interface: there is
// nothing to judge, and false would read as "no external address".
func (g *mqlGcpProjectComputeServiceInstanceTemplateInstanceProperties) hasPublicIp() (bool, error) {
	nics, err := g.templateNics()
	if err != nil {
		return false, err
	}
	if len(nics) == 0 {
		g.HasPublicIp.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	for _, nic := range nics {
		if v4, v6 := nic.externalAddressFamilies(); v4 || v6 {
			return true, nil
		}
	}
	return false, nil
}

// defaultServiceAccountAlias is the email a template may carry in place of the
// default Compute Engine service account. Compute Engine resolves it when it
// creates a VM, so an instance never reports it, but a template does.
const defaultServiceAccountAlias = "default"

// templateUsesDefaultServiceAccount reports whether a service account email
// of an instance template names the default Compute Engine service account.
func templateUsesDefaultServiceAccount(email string) bool {
	return email == defaultServiceAccountAlias || defaultComputeServiceAccountRe.MatchString(email)
}

func (g *mqlGcpProjectComputeServiceInstanceTemplateInstanceProperties) usesDefaultServiceAccount() (bool, error) {
	sas := g.GetServiceAccounts()
	if sas.Error != nil {
		return false, sas.Error
	}
	for _, raw := range sas.Data {
		sa, ok := raw.(*mqlGcpProjectComputeServiceServiceaccount)
		if !ok || sa == nil {
			continue
		}
		email := sa.GetEmail()
		if email.Error != nil {
			return false, email.Error
		}
		if templateUsesDefaultServiceAccount(email.Data) {
			return true, nil
		}
	}
	return false, nil
}

func (g *mqlGcpProjectComputeServiceInstanceTemplateInstanceProperties) hasFullCloudPlatformScope() (bool, error) {
	sas := g.GetServiceAccounts()
	if sas.Error != nil {
		return false, sas.Error
	}
	for _, raw := range sas.Data {
		sa, ok := raw.(*mqlGcpProjectComputeServiceServiceaccount)
		if !ok || sa == nil {
			continue
		}
		scopes := sa.GetScopes()
		if scopes.Error != nil {
			return false, scopes.Error
		}
		for _, s := range scopes.Data {
			if str, ok := s.(string); ok && str == cloudPlatformOAuthScope {
				return true, nil
			}
		}
	}
	return false, nil
}

func (g *mqlGcpProjectComputeServiceInstanceTemplateInstanceProperties) blockProjectSshKeysEnabled() (bool, error) {
	md := g.GetMetadata()
	if md.Error != nil {
		return false, md.Error
	}
	return metadataBoolFlag(md.Data, "block-project-ssh-keys"), nil
}

func (g *mqlGcpProjectComputeServiceInstanceTemplateInstanceProperties) osLoginEnabled() (bool, error) {
	return g.inheritedMetadataFlag("enable-oslogin", &g.OsLoginEnabled)
}

func (g *mqlGcpProjectComputeServiceInstanceTemplateInstanceProperties) serialPortEnabled() (bool, error) {
	return g.inheritedMetadataFlag("serial-port-enable", &g.SerialPortEnabled)
}

// inheritedMetadataFlag resolves a boolean metadata key the way Compute Engine
// does for a VM created from the template: the template's own value wins, and
// a template that does not set the key inherits the project's
// commonInstanceMetadata value.
//
// Without a known project there is no inherited value to read. The field is
// then null rather than false: false is the passing answer for
// serial-port-enable, and it would claim a setting nobody read.
func (g *mqlGcpProjectComputeServiceInstanceTemplateInstanceProperties) inheritedMetadataFlag(key string, field *plugin.TValue[bool]) (bool, error) {
	md := g.GetMetadata()
	if md.Error != nil {
		return false, md.Error
	}
	if _, set := md.Data[key]; set {
		return metadataBoolFlag(md.Data, key), nil
	}
	if g.cacheProjectId == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return projectMetadataBoolFlag(g.MqlRuntime, g.cacheProjectId, key)
}
