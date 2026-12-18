// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/osis"
	osistypes "github.com/aws/aws-sdk-go-v2/service/osis/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsOsis) id() (string, error) {
	return "aws.osis", nil
}

// --- pipelines ---

func (a *mqlAwsOsis) pipelines() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "osis", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Osis(region)
		res := []any{}
		paginator := osis.NewListPipelinesPaginator(svc, &osis.ListPipelinesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, p := range page.Pipelines {
				mqlPipeline, err := newMqlAwsOsisPipeline(a.MqlRuntime, region, p)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlPipeline)
			}
		}
		return res, nil
	})
}

// osisDestinations turns the sinks a pipeline reports into dicts.
func osisDestinations(dests []osistypes.PipelineDestination) []any {
	res := make([]any, 0, len(dests))
	for _, d := range dests {
		res = append(res, map[string]any{
			"serviceName": convert.ToValue(d.ServiceName),
			"endpoint":    convert.ToValue(d.Endpoint),
		})
	}
	return res
}

// osisTags turns the tags a pipeline reports into a map.
func osisTags(tags []osistypes.Tag) map[string]any {
	res := make(map[string]any, len(tags))
	for _, t := range tags {
		if t.Key != nil {
			res[*t.Key] = convert.ToValue(t.Value)
		}
	}
	return res
}

func newMqlAwsOsisPipeline(runtime *plugin.Runtime, region string, p osistypes.PipelineSummary) (*mqlAwsOsisPipeline, error) {
	var statusReason *string
	if p.StatusReason != nil {
		statusReason = p.StatusReason.Description
	}
	res, err := CreateResource(runtime, ResourceAwsOsisPipeline, map[string]*llx.RawData{
		"__id":         llx.StringDataPtr(p.PipelineArn),
		"arn":          llx.StringDataPtr(p.PipelineArn),
		"name":         llx.StringDataPtr(p.PipelineName),
		"region":       llx.StringData(region),
		"status":       llx.StringDataPtr(nonEmptyEnum(p.Status)),
		"statusReason": llx.StringData(convert.ToValue(statusReason)),
		"minUnits":     llx.IntDataPtr(p.MinUnits),
		"maxUnits":     llx.IntDataPtr(p.MaxUnits),
		"createdAt":    llx.TimeDataPtr(p.CreatedAt),
		"updatedAt":    llx.TimeDataPtr(p.LastUpdatedAt),
		"destinations": llx.ArrayData(osisDestinations(p.Destinations), types.Dict),
		"tags":         llx.MapData(osisTags(p.Tags), types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsOsisPipeline), nil
}

type mqlAwsOsisPipelineInternal struct {
	detailLock    sync.Mutex
	detailFetched bool
	detail        *osistypes.Pipeline

	policyLock    sync.Mutex
	policyFetched bool
	policy        string
}

func (a *mqlAwsOsisPipeline) id() (string, error) {
	return a.Arn.Data, nil
}

// fetchDetail reads the pipeline once with GetPipeline; the list API does not
// report the network, encryption, logging, buffer, or role settings.
func (a *mqlAwsOsisPipeline) fetchDetail() (*osistypes.Pipeline, error) {
	a.detailLock.Lock()
	defer a.detailLock.Unlock()
	if a.detailFetched {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Osis(a.Region.Data)
	name := a.Name.Data
	out, err := svc.GetPipeline(context.Background(), &osis.GetPipelineInput{PipelineName: &name})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("osis:GetPipeline"))
		}
		return nil, err
	}
	if out.Pipeline == nil {
		return nil, fmt.Errorf("aws.osis.pipeline %q returned no details", name)
	}
	a.detail = out.Pipeline
	a.detailFetched = true
	return a.detail, nil
}

// osisPipelineNetwork is the network placement of a pipeline's ingestion
// endpoint. A pipeline is created with at most one VPC configuration, so the
// first VPC endpoint carries it.
type osisPipelineNetwork struct {
	public             bool
	vpcID              string
	vpcEndpointID      string
	subnetIDs          []string
	securityGroupIDs   []string
	endpointManagement *string
	attachToVpc        *bool
	attachmentCidr     string
}

func osisNetwork(p *osistypes.Pipeline) osisPipelineNetwork {
	if p == nil || len(p.VpcEndpoints) == 0 {
		return osisPipelineNetwork{public: true}
	}
	ep := p.VpcEndpoints[0]
	net := osisPipelineNetwork{
		vpcID:         convert.ToValue(ep.VpcId),
		vpcEndpointID: convert.ToValue(ep.VpcEndpointId),
	}
	if o := ep.VpcOptions; o != nil {
		net.subnetIDs = o.SubnetIds
		net.securityGroupIDs = o.SecurityGroupIds
		net.endpointManagement = nonEmptyEnum(o.VpcEndpointManagement)
		attach := false
		if o.VpcAttachmentOptions != nil {
			attach = convert.ToValue(o.VpcAttachmentOptions.AttachToVpc)
			if attach {
				net.attachmentCidr = convert.ToValue(o.VpcAttachmentOptions.CidrBlock)
			}
		}
		net.attachToVpc = &attach
	}
	return net
}

func (a *mqlAwsOsisPipeline) network() (osisPipelineNetwork, error) {
	p, err := a.fetchDetail()
	if err != nil {
		return osisPipelineNetwork{}, err
	}
	return osisNetwork(p), nil
}

func (a *mqlAwsOsisPipeline) ingestEndpointUrls() ([]any, error) {
	p, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return convert.SliceAnyToInterface(p.IngestEndpointUrls), nil
}

func (a *mqlAwsOsisPipeline) iamRole() (*mqlAwsIamRole, error) {
	p, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	roleArn := convert.ToValue(p.PipelineRoleArn)
	if roleArn == "" {
		a.IamRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsIamRole, map[string]*llx.RawData{"arn": llx.StringData(roleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsOsisPipeline) kmsKey() (*mqlAwsKmsKey, error) {
	p, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	var keyArn *string
	if p.EncryptionAtRestOptions != nil {
		keyArn = p.EncryptionAtRestOptions.KmsKeyArn
	}
	if convert.ToValue(keyArn) == "" {
		a.KmsKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveKmsKeyRef(a.MqlRuntime, keyArn, a.Region.Data, &a.KmsKey.State)
}

func (a *mqlAwsOsisPipeline) persistentBufferEnabled() (bool, error) {
	p, err := a.fetchDetail()
	if err != nil {
		return false, err
	}
	return p.BufferOptions != nil && convert.ToValue(p.BufferOptions.PersistentBufferEnabled), nil
}

// osisLogGroupName returns the CloudWatch log group a pipeline logs to, or
// empty when logging is off.
func osisLogGroupName(o *osistypes.LogPublishingOptions) string {
	if o == nil || !convert.ToValue(o.IsLoggingEnabled) || o.CloudWatchLogDestination == nil {
		return ""
	}
	return convert.ToValue(o.CloudWatchLogDestination.LogGroup)
}

func (a *mqlAwsOsisPipeline) loggingEnabled() (bool, error) {
	p, err := a.fetchDetail()
	if err != nil {
		return false, err
	}
	return p.LogPublishingOptions != nil && convert.ToValue(p.LogPublishingOptions.IsLoggingEnabled), nil
}

func (a *mqlAwsOsisPipeline) logGroup() (*mqlAwsCloudwatchLoggroup, error) {
	p, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	groupArn := mqLogGroupArn(a.Region.Data, conn.AccountId(), osisLogGroupName(p.LogPublishingOptions))
	if groupArn == "" {
		a.LogGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsCloudwatchLoggroup, map[string]*llx.RawData{"arn": llx.StringData(groupArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsCloudwatchLoggroup), nil
}

func (a *mqlAwsOsisPipeline) isPublic() (bool, error) {
	net, err := a.network()
	if err != nil {
		return false, err
	}
	return net.public, nil
}

// osisVpcRef resolves a VPC by ID in the region, leaving the field null when
// there is none.
func osisVpcRef(runtime *plugin.Runtime, region, vpcID string, field *plugin.TValue[*mqlAwsVpc]) (*mqlAwsVpc, error) {
	if vpcID == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := runtime.Connection.(*connection.AwsConnection)
	res, err := NewResource(runtime, ResourceAwsVpc, map[string]*llx.RawData{
		"arn": llx.StringData(fmt.Sprintf(vpcArnPattern, region, conn.AccountId(), vpcID)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsVpc), nil
}

func (a *mqlAwsOsisPipeline) vpc() (*mqlAwsVpc, error) {
	net, err := a.network()
	if err != nil {
		return nil, err
	}
	return osisVpcRef(a.MqlRuntime, a.Region.Data, net.vpcID, &a.Vpc)
}

func (a *mqlAwsOsisPipeline) subnets() ([]any, error) {
	net, err := a.network()
	if err != nil {
		return nil, err
	}
	return resolvePipeSubnetsByID(a.MqlRuntime, a.Region.Data, net.subnetIDs)
}

func (a *mqlAwsOsisPipeline) securityGroups() ([]any, error) {
	net, err := a.network()
	if err != nil {
		return nil, err
	}
	return resolvePipeSecurityGroupsByID(a.MqlRuntime, a.Region.Data, net.securityGroupIDs)
}

func (a *mqlAwsOsisPipeline) vpcEndpoint() (*mqlAwsVpcEndpoint, error) {
	net, err := a.network()
	if err != nil {
		return nil, err
	}
	if net.vpcEndpointID == "" {
		a.VpcEndpoint.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	eps, err := vpcEndpointsByIds(a.MqlRuntime, a.Region.Data, []string{net.vpcEndpointID})
	if err != nil {
		return nil, err
	}
	if len(eps) == 0 {
		a.VpcEndpoint.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return eps[0].(*mqlAwsVpcEndpoint), nil
}

func (a *mqlAwsOsisPipeline) vpcEndpointManagement() (string, error) {
	net, err := a.network()
	if err != nil {
		return "", err
	}
	if net.endpointManagement == nil {
		a.VpcEndpointManagement.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *net.endpointManagement, nil
}

func (a *mqlAwsOsisPipeline) vpcEndpointService() (string, error) {
	p, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(p.VpcEndpointService), nil
}

func (a *mqlAwsOsisPipeline) vpcAttachmentEnabled() (bool, error) {
	net, err := a.network()
	if err != nil {
		return false, err
	}
	if net.attachToVpc == nil {
		a.VpcAttachmentEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *net.attachToVpc, nil
}

func (a *mqlAwsOsisPipeline) vpcAttachmentCidrBlock() (string, error) {
	net, err := a.network()
	if err != nil {
		return "", err
	}
	return net.attachmentCidr, nil
}

// osisServiceVpcEndpointIDs returns the IDs of the OpenSearch Serverless VPC
// endpoints a pipeline writes through.
func osisServiceVpcEndpointIDs(eps []osistypes.ServiceVpcEndpoint) []string {
	res := []string{}
	for _, ep := range eps {
		if ep.ServiceName != osistypes.VpcEndpointServiceNameOpensearchServerless {
			continue
		}
		if id := convert.ToValue(ep.VpcEndpointId); id != "" {
			res = append(res, id)
		}
	}
	return res
}

func (a *mqlAwsOsisPipeline) serviceVpcEndpoints() ([]any, error) {
	p, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return aossVpcEndpointsByID(a.MqlRuntime, a.Region.Data, osisServiceVpcEndpointIDs(p.ServiceVpcEndpoints))
}

func (a *mqlAwsOsisPipeline) resourcePolicy() (string, error) {
	a.policyLock.Lock()
	defer a.policyLock.Unlock()
	if a.policyFetched {
		return a.policy, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Osis(a.Region.Data)
	pipelineArn := a.Arn.Data
	out, err := svc.GetResourcePolicy(context.Background(), &osis.GetResourcePolicyInput{ResourceArn: &pipelineArn})
	if err != nil {
		switch {
		case isResourceNotFoundError(err):
			// A pipeline without a resource policy answers not found.
			a.policyFetched = true
			return "", nil
		case Is400AccessDeniedError(err):
			return "", llx.Forbidden(err, llx.WithPermissions("osis:GetResourcePolicy"))
		}
		return "", err
	}
	a.policy = convert.ToValue(out.Policy)
	a.policyFetched = true
	return a.policy, nil
}

func (a *mqlAwsOsisPipeline) policyStatements() ([]any, error) {
	return policyStatementsFromString(a.MqlRuntime, a.Arn.Data, a.GetResourcePolicy())
}

func (a *mqlAwsOsisPipeline) endpointConnections() ([]any, error) {
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsOsis, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	conns := obj.(*mqlAwsOsis).GetPipelineEndpointConnections()
	if conns.Error != nil {
		return nil, conns.Error
	}
	res := []any{}
	for _, raw := range conns.Data {
		c, ok := raw.(*mqlAwsOsisPipelineEndpointConnection)
		if ok && c.cachePipelineArn == a.Arn.Data {
			res = append(res, c)
		}
	}
	return res, nil
}

// osisPipelineByArn finds a pipeline of the account in the already-listed
// pipelines. It returns nil for a pipeline of another account.
func osisPipelineByArn(runtime *plugin.Runtime, pipelineArn string) (*mqlAwsOsisPipeline, error) {
	if pipelineArn == "" {
		return nil, nil
	}
	obj, err := CreateResource(runtime, ResourceAwsOsis, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	pipelines := obj.(*mqlAwsOsis).GetPipelines()
	if pipelines.Error != nil {
		return nil, pipelines.Error
	}
	for _, raw := range pipelines.Data {
		if p, ok := raw.(*mqlAwsOsisPipeline); ok && p.Arn.Data == pipelineArn {
			return p, nil
		}
	}
	return nil, nil
}

// --- pipeline endpoints ---

func (a *mqlAwsOsis) pipelineEndpoints() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "osis", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Osis(region)
		res := []any{}
		paginator := osis.NewListPipelineEndpointsPaginator(svc, &osis.ListPipelineEndpointsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, ep := range page.PipelineEndpoints {
				mqlEp, err := CreateResource(a.MqlRuntime, ResourceAwsOsisPipelineEndpoint, map[string]*llx.RawData{
					"__id":              llx.StringData("aws.osis.pipelineEndpoint/" + region + "/" + convert.ToValue(ep.EndpointId)),
					"id":                llx.StringDataPtr(ep.EndpointId),
					"region":            llx.StringData(region),
					"status":            llx.StringDataPtr(nonEmptyEnum(ep.Status)),
					"ingestEndpointUrl": llx.StringDataPtr(ep.IngestEndpointUrl),
					"pipelineArn":       llx.StringDataPtr(ep.PipelineArn),
				})
				if err != nil {
					return nil, err
				}
				e := mqlEp.(*mqlAwsOsisPipelineEndpoint)
				e.cacheVpcID = convert.ToValue(ep.VpcId)
				if ep.VpcOptions != nil {
					e.cacheSubnetIDs = ep.VpcOptions.SubnetIds
					e.cacheSecurityGroupIDs = ep.VpcOptions.SecurityGroupIds
				}
				res = append(res, e)
			}
		}
		return res, nil
	})
}

type mqlAwsOsisPipelineEndpointInternal struct {
	cacheVpcID            string
	cacheSubnetIDs        []string
	cacheSecurityGroupIDs []string
}

func (a *mqlAwsOsisPipelineEndpoint) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsOsisPipelineEndpoint) pipeline() (*mqlAwsOsisPipeline, error) {
	p, err := osisPipelineByArn(a.MqlRuntime, a.PipelineArn.Data)
	if err != nil {
		return nil, err
	}
	if p == nil {
		a.Pipeline.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return p, nil
}

func (a *mqlAwsOsisPipelineEndpoint) vpc() (*mqlAwsVpc, error) {
	return osisVpcRef(a.MqlRuntime, a.Region.Data, a.cacheVpcID, &a.Vpc)
}

func (a *mqlAwsOsisPipelineEndpoint) subnets() ([]any, error) {
	return resolvePipeSubnetsByID(a.MqlRuntime, a.Region.Data, a.cacheSubnetIDs)
}

func (a *mqlAwsOsisPipelineEndpoint) securityGroups() ([]any, error) {
	return resolvePipeSecurityGroupsByID(a.MqlRuntime, a.Region.Data, a.cacheSecurityGroupIDs)
}

// --- pipeline endpoint connections ---

func (a *mqlAwsOsis) pipelineEndpointConnections() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "osis", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Osis(region)
		res := []any{}
		paginator := osis.NewListPipelineEndpointConnectionsPaginator(svc, &osis.ListPipelineEndpointConnectionsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, c := range page.PipelineEndpointConnections {
				pipelineArn := convert.ToValue(c.PipelineArn)
				endpointID := convert.ToValue(c.EndpointId)
				mqlConn, err := CreateResource(a.MqlRuntime, ResourceAwsOsisPipelineEndpointConnection, map[string]*llx.RawData{
					"__id":             llx.StringData(pipelineArn + "/endpointConnection/" + endpointID),
					"endpointId":       llx.StringData(endpointID),
					"region":           llx.StringData(region),
					"status":           llx.StringDataPtr(nonEmptyEnum(c.Status)),
					"vpcEndpointOwner": llx.StringDataPtr(c.VpcEndpointOwner),
				})
				if err != nil {
					return nil, err
				}
				mc := mqlConn.(*mqlAwsOsisPipelineEndpointConnection)
				mc.cachePipelineArn = pipelineArn
				res = append(res, mc)
			}
		}
		return res, nil
	})
}

type mqlAwsOsisPipelineEndpointConnectionInternal struct {
	cachePipelineArn string
}

func (a *mqlAwsOsisPipelineEndpointConnection) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsOsisPipelineEndpointConnection) pipeline() (*mqlAwsOsisPipeline, error) {
	p, err := osisPipelineByArn(a.MqlRuntime, a.cachePipelineArn)
	if err != nil {
		return nil, err
	}
	if p == nil {
		a.Pipeline.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return p, nil
}
