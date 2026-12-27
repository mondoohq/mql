// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/aiven/go-client-codegen/handler/billinggroup"
	"github.com/aiven/go-client-codegen/handler/organization"
	"github.com/aiven/go-client-codegen/handler/project"
	"github.com/aiven/go-client-codegen/handler/staticip"
	"github.com/aiven/go-client-codegen/handler/vpc"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aiven/connection"
	"go.mondoo.com/mql/types"
)

// --- cached reads ----------------------------------------------------------

func listVpcs(conn *connection.AivenConnection, projectName string) ([]vpc.VpcOut, error) {
	return connection.Cached(conn, "vpcs/"+projectName, func() ([]vpc.VpcOut, error) {
		res, err := conn.Client().VpcList(context.Background(), projectName)
		return res, connection.Classify(err)
	})
}

func listStaticIPs(conn *connection.AivenConnection, projectName string) ([]staticip.StaticIPOut, error) {
	return connection.Cached(conn, "staticips/"+projectName, func() ([]staticip.StaticIPOut, error) {
		res, err := conn.Client().StaticIPList(context.Background(), projectName)
		return res, connection.Classify(err)
	})
}

// --- project ---------------------------------------------------------------

type mqlAivenProjectInternal struct {
	orgID            string
	accountID        string
	billingGroupID   string
	billingGroupName string
}

func newProject(runtime *plugin.Runtime, p *project.ProjectOut) (*mqlAivenProject, error) {
	emails := make([]string, 0, len(p.TechEmails))
	for _, e := range p.TechEmails {
		emails = append(emails, e.Email)
	}
	res, err := CreateResource(runtime, "aiven.project", map[string]*llx.RawData{
		"__id":            llx.StringData(p.ProjectName),
		"name":            llx.StringData(p.ProjectName),
		"defaultCloud":    llx.StringData(p.DefaultCloud),
		"tags":            llx.MapData(strMap(p.Tags), types.String),
		"technicalEmails": llx.ArrayData(strSlice(emails), types.String),
		"paymentMethod":   llx.StringData(p.PaymentMethod),
	})
	if err != nil {
		return nil, err
	}
	proj := res.(*mqlAivenProject)
	proj.orgID = p.OrganizationId
	proj.accountID = p.AccountId
	proj.billingGroupID = p.BillingGroupId
	proj.billingGroupName = p.BillingGroupName
	return proj, nil
}

// projectByName resolves a project from the cached list, or nil when the
// token cannot see it.
func projectByName(runtime *plugin.Runtime, name string) (*mqlAivenProject, error) {
	if name == "" {
		return nil, nil
	}
	p, err := findProject(aivenConn(runtime), name)
	if err != nil || p == nil {
		return nil, err
	}
	return newProject(runtime, p)
}

// initAivenProject resolves a project selected by name against the projects
// the token can read.
func initAivenProject(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	name, ok := stringArg(args, "name")
	if !ok {
		// On a discovered project or service asset, aiven.project is the
		// project the asset belongs to.
		name = aivenConn(runtime).Project()
	}
	if name == "" {
		return nil, nil, fmt.Errorf(`aiven.project needs a name, for example aiven.project(name: "my-project")`)
	}
	proj, err := projectByName(runtime, name)
	if err != nil {
		return nil, nil, err
	}
	if proj == nil {
		return nil, nil, fmt.Errorf("aiven.project with name %q not found", name)
	}
	return args, proj, nil
}

func (p *mqlAivenProject) organization() (*mqlAivenOrganization, error) {
	o, err := organizationByID(p.MqlRuntime, p.orgID)
	if err != nil {
		return nil, err
	}
	if o == nil {
		setNull(&p.Organization)
	}
	return o, nil
}

func (p *mqlAivenProject) unit() (*mqlAivenOrganizationUnit, error) {
	u, err := unitByID(p.MqlRuntime, p.orgID, p.accountID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		setNull(&p.Unit)
	}
	return u, nil
}

func (p *mqlAivenProject) billingGroup() (*mqlAivenBillingGroup, error) {
	if p.billingGroupID == "" {
		setNull(&p.BillingGroup)
		return nil, nil
	}
	res, err := CreateResource(p.MqlRuntime, "aiven.billingGroup", map[string]*llx.RawData{
		"__id": llx.StringData(p.billingGroupID),
		"id":   llx.StringData(p.billingGroupID),
		"name": llx.StringData(p.billingGroupName),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAivenBillingGroup), nil
}

func (p *mqlAivenProject) permissions() ([]any, error) {
	if p.orgID == "" {
		return []any{}, nil
	}
	perms, err := listPermissions(aivenConn(p.MqlRuntime), p.orgID, organization.ResourceTypeProject, p.Name.Data)
	if err != nil {
		return nil, err
	}
	return newPermissions(p.MqlRuntime, p.orgID, string(organization.ResourceTypeProject), p.Name.Data, perms)
}

func (p *mqlAivenProject) vpcs() ([]any, error) {
	vpcs, err := listVpcs(aivenConn(p.MqlRuntime), p.Name.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(vpcs))
	for i := range vpcs {
		v, err := newVpc(p.MqlRuntime, p.Name.Data, &vpcs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, v)
	}
	return res, nil
}

func (p *mqlAivenProject) staticIps() ([]any, error) {
	ips, err := listStaticIPs(aivenConn(p.MqlRuntime), p.Name.Data)
	if err != nil {
		return nil, err
	}
	return newStaticIPs(p.MqlRuntime, p.Name.Data, ips, "")
}

func (p *mqlAivenProject) services() ([]any, error) {
	svcs, err := listServices(aivenConn(p.MqlRuntime), p.Name.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(svcs))
	for i := range svcs {
		s, err := newService(p.MqlRuntime, &svcs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, s)
	}
	return res, nil
}

func (p *mqlAivenProject) events() ([]any, error) {
	conn := aivenConn(p.MqlRuntime)
	events, err := conn.Client().ProjectGetEventLogs(context.Background(), p.Name.Data) //nolint:staticcheck // SA1019: the SDK offers no replacement for project event logs
	if err != nil {
		return nil, connection.Classify(err, permAuditLogsRead)
	}
	res := make([]any, 0, len(events))
	for i := range events {
		e := events[i]
		created := llx.NilData
		if t := parseTime(e.Time); t != nil {
			created = llx.TimeData(*t)
		}
		r, err := CreateResource(p.MqlRuntime, "aiven.project.event", map[string]*llx.RawData{
			"__id":        llx.StringData(p.Name.Data + "/" + e.Id),
			"id":          llx.StringData(e.Id),
			"actor":       llx.StringData(e.Actor),
			"type":        llx.StringData(e.EventType),
			"description": llx.StringData(e.EventDesc),
			"serviceName": llx.StringData(e.ServiceName),
			"createdAt":   created,
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlAivenProjectEvent).project = p.Name.Data
		res = append(res, r)
	}
	return res, nil
}

type mqlAivenProjectEventInternal struct {
	project string
}

// service resolves the service the event concerns from the project's cached
// service list. Events outlive the services they describe, so a deleted
// service is null while serviceName keeps its name.
func (e *mqlAivenProjectEvent) service() (*mqlAivenService, error) {
	svc, err := serviceByName(e.MqlRuntime, e.project, e.ServiceName.Data)
	if err != nil {
		return nil, err
	}
	if svc == nil {
		setNull(&e.Service)
	}
	return svc, nil
}

// --- billing group ---------------------------------------------------------

type mqlAivenBillingGroupInternal struct {
	lock    sync.Mutex
	fetched bool
	detail  *billinggroup.BillingGroupGetOut
	err     error
}

// fetchDetail reads the billing group once; the project list carries only its
// ID and name.
func (b *mqlAivenBillingGroup) fetchDetail() (*billinggroup.BillingGroupGetOut, error) {
	b.lock.Lock()
	defer b.lock.Unlock()
	if !b.fetched {
		// The organization billing group API that replaces it returns neither
		// the currency nor the billing type and needs organization billing
		// permissions.
		res, err := aivenConn(b.MqlRuntime).Client().BillingGroupGet(context.Background(), b.Id.Data) //nolint:staticcheck // SA1019: no replacement returns the same fields
		b.detail, b.err = res, connection.Classify(err)
		b.fetched = true
	}
	return b.detail, b.err
}

// The detail fields read null when the API answers without a billing group,
// rather than as empty strings that look like an unset currency or method.

func (b *mqlAivenBillingGroup) billingCurrency() (string, error) {
	d, err := b.fetchDetail()
	if err != nil {
		return "", err
	}
	if d == nil {
		setNull(&b.BillingCurrency)
		return "", nil
	}
	return string(d.BillingCurrency), nil
}

func (b *mqlAivenBillingGroup) paymentMethod() (string, error) {
	d, err := b.fetchDetail()
	if err != nil {
		return "", err
	}
	if d == nil {
		setNull(&b.PaymentMethod)
		return "", nil
	}
	return string(d.PaymentMethod), nil
}

func (b *mqlAivenBillingGroup) billingType() (string, error) {
	d, err := b.fetchDetail()
	if err != nil {
		return "", err
	}
	if d == nil {
		setNull(&b.BillingType)
		return "", nil
	}
	return d.BillingType, nil
}

func (b *mqlAivenBillingGroup) createdAt() (*time.Time, error) {
	d, err := b.fetchDetail()
	if err != nil {
		return nil, err
	}
	if d == nil || d.CreateTime.IsZero() {
		setNull(&b.CreatedAt)
		return nil, nil
	}
	t := d.CreateTime
	return &t, nil
}

// --- VPCs ----------------------------------------------------------------

type mqlAivenProjectVpcInternal struct {
	project string
}

func newVpc(runtime *plugin.Runtime, projectName string, v *vpc.VpcOut) (*mqlAivenProjectVpc, error) {
	res, err := CreateResource(runtime, "aiven.project.vpc", map[string]*llx.RawData{
		"__id":        llx.StringData(projectName + "/" + v.ProjectVpcId),
		"id":          llx.StringData(v.ProjectVpcId),
		"cloudName":   llx.StringData(v.CloudName),
		"networkCidr": llx.StringData(v.NetworkCidr),
		"state":       llx.StringData(string(v.State)),
		"createdAt":   timeData(v.CreateTime),
		"updatedAt":   timeData(v.UpdateTime),
	})
	if err != nil {
		return nil, err
	}
	out := res.(*mqlAivenProjectVpc)
	out.project = projectName
	return out, nil
}

// vpcByID resolves a project VPC from the cached VPC list, or nil.
func vpcByID(runtime *plugin.Runtime, projectName, id string) (*mqlAivenProjectVpc, error) {
	if projectName == "" || id == "" {
		return nil, nil
	}
	vpcs, err := listVpcs(aivenConn(runtime), projectName)
	if err != nil {
		return nil, err
	}
	for i := range vpcs {
		if vpcs[i].ProjectVpcId == id {
			return newVpc(runtime, projectName, &vpcs[i])
		}
	}
	return nil, nil
}

func (v *mqlAivenProjectVpc) peeringConnections() ([]any, error) {
	detail, err := aivenConn(v.MqlRuntime).Client().VpcGet(context.Background(), v.project, v.Id.Data)
	if err != nil {
		return nil, connection.Classify(err)
	}
	if detail == nil {
		return []any{}, nil
	}
	res := make([]any, 0, len(detail.PeeringConnections))
	for i := range detail.PeeringConnections {
		r, err := CreateResource(v.MqlRuntime, "aiven.project.vpc.peeringConnection",
			peeringArgs(v.project+"/"+v.Id.Data, &detail.PeeringConnections[i]))
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// peeringArgs maps a peering connection to resource arguments. The cloud-side
// connection ID is empty until the peer accepts, so the ID is built from the
// peer's account, network, region and resource group, which together identify
// the peer.
func peeringArgs(parent string, pc *vpc.PeeringConnectionOut) map[string]*llx.RawData {
	id := parent + "/" + pc.PeerCloudAccount + "/" + pc.PeerVpc + "/" + strPtr(pc.PeerRegion) + "/" + pc.PeerResourceGroup
	stateInfo := pc.StateInfo
	if stateInfo == nil {
		stateInfo = map[string]any{}
	}
	return map[string]*llx.RawData{
		"__id":                 llx.StringData(id),
		"id":                   llx.StringData(strPtr(pc.PeeringConnectionId)),
		"peerCloudAccount":     llx.StringData(pc.PeerCloudAccount),
		"peerVpc":              llx.StringData(pc.PeerVpc),
		"peerRegion":           llx.StringData(strPtr(pc.PeerRegion)),
		"peerResourceGroup":    llx.StringData(pc.PeerResourceGroup),
		"peerAzureTenantId":    llx.StringData(pc.PeerAzureTenantId),
		"peerAzureAppId":       llx.StringData(pc.PeerAzureAppId),
		"userPeerNetworkCidrs": llx.ArrayData(strSlice(pc.UserPeerNetworkCidrs), types.String),
		"state":                llx.StringData(string(pc.State)),
		"stateInfo":            llx.DictData(stateInfo),
		"type":                 llx.StringData(string(pc.VpcPeeringConnectionType)),
		"createdAt":            timeData(pc.CreateTime),
		"updatedAt":            timeData(pc.UpdateTime),
	}
}

// --- static IPs ----------------------------------------------------------

type mqlAivenProjectStaticIpInternal struct {
	project     string
	serviceName string
}

// newStaticIPs builds static IP resources; a non-empty serviceName keeps only
// the addresses assigned to that service.
func newStaticIPs(runtime *plugin.Runtime, projectName string, ips []staticip.StaticIPOut, serviceName string) ([]any, error) {
	res := []any{}
	for i := range ips {
		ip := ips[i]
		if serviceName != "" && ip.ServiceName != serviceName {
			continue
		}
		r, err := CreateResource(runtime, "aiven.project.staticIp", map[string]*llx.RawData{
			"__id":                  llx.StringData(projectName + "/" + ip.StaticIPAddressId),
			"id":                    llx.StringData(ip.StaticIPAddressId),
			"ipAddress":             llx.StringData(ip.IPAddress),
			"cloudName":             llx.StringData(ip.CloudName),
			"state":                 llx.StringData(string(ip.State)),
			"terminationProtection": llx.BoolData(ip.TerminationProtection),
		})
		if err != nil {
			return nil, err
		}
		s := r.(*mqlAivenProjectStaticIp)
		s.project = projectName
		s.serviceName = ip.ServiceName
		res = append(res, s)
	}
	return res, nil
}

func (s *mqlAivenProjectStaticIp) service() (*mqlAivenService, error) {
	svc, err := serviceByName(s.MqlRuntime, s.project, s.serviceName)
	if err != nil {
		return nil, err
	}
	if svc == nil {
		setNull(&s.Service)
	}
	return svc, nil
}
