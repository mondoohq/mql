// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/transfer"
	transfertypes "github.com/aws/aws-sdk-go-v2/service/transfer/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsTransfer) id() (string, error) {
	return "aws.transfer", nil
}

func (a *mqlAwsTransfer) servers() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getServers(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsTransfer) getServers(conn *connection.AwsConnection) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)
	regions, err := conn.Regions()
	if err != nil {
		return []*jobpool.Job{{Err: err}}
	}

	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			log.Debug().Msgf("transfer>getServers>calling aws with region %s", region)

			svc := conn.Transfer(region)
			ctx := context.Background()
			res := []any{}

			paginator := transfer.NewListServersPaginator(svc, &transfer.ListServersInput{})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					if Is400AccessDeniedError(err) {
						log.Warn().Str("region", region).Msg("error accessing region for AWS API")
						return res, nil
					}
					if IsServiceNotAvailableInRegionError(err) {
						log.Warn().Str("region", region).Msg("Transfer Family is not available in region")
						return res, nil
					}
					return nil, err
				}

				for _, server := range page.Servers {
					mqlServer, err := CreateResource(a.MqlRuntime, "aws.transfer.server",
						map[string]*llx.RawData{
							"__id":         llx.StringDataPtr(server.Arn),
							"arn":          llx.StringDataPtr(server.Arn),
							"serverId":     llx.StringDataPtr(server.ServerId),
							"region":       llx.StringData(region),
							"endpointType": llx.StringData(string(server.EndpointType)),
							"state":        llx.StringData(string(server.State)),
							"userCount":    llx.IntData(int64(convert.ToValue(server.UserCount))),
						})
					if err != nil {
						return nil, err
					}
					res = append(res, mqlServer)
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func (a *mqlAwsTransferServer) id() (string, error) {
	return a.Arn.Data, nil
}

func initAwsTransferServer(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	// During a discovered-asset scan the resource is queried with no args; recover
	// the server's region and id from the ARN carried on the asset.
	if len(args) == 0 {
		if assetArn := getAssetIdentifier(runtime, connection.PlatformTransferServer); assetArn != "" {
			args["arn"] = llx.StringData(assetArn)
		}
	}
	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to fetch transfer server")
	}

	arnVal := args["arn"].Value.(string)

	if cached := cachedByArn(runtime, ResourceAwsTransferServer, arnVal); cached != nil {
		return args, cached, nil
	}

	parsed, err := arn.Parse(arnVal)
	if err != nil {
		return nil, nil, err
	}
	region := parsed.Region
	serverId := strings.TrimPrefix(parsed.Resource, "server/")

	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.Transfer(region)
	ctx := context.Background()
	resp, err := svc.DescribeServer(ctx, &transfer.DescribeServerInput{ServerId: &serverId})
	if err != nil {
		return nil, nil, err
	}
	if resp == nil || resp.Server == nil {
		return nil, nil, errors.New("aws transfer server not found: " + serverId)
	}

	s := resp.Server
	mqlServer, err := CreateResource(runtime, "aws.transfer.server",
		map[string]*llx.RawData{
			"__id":         llx.StringData(arnVal),
			"arn":          llx.StringData(arnVal),
			"serverId":     llx.StringDataPtr(s.ServerId),
			"region":       llx.StringData(region),
			"endpointType": llx.StringData(string(s.EndpointType)),
			"state":        llx.StringData(string(s.State)),
			"userCount":    llx.IntData(int64(convert.ToValue(s.UserCount))),
		})
	if err != nil {
		return nil, nil, err
	}

	// Pre-populate the DescribeServer cache so the computed fields (protocols,
	// logging role, certificate, etc.) don't trigger a second API call.
	server := mqlServer.(*mqlAwsTransferServer)
	server.fetched = true
	server.descResp = resp
	return nil, server, nil
}

type mqlAwsTransferServerInternal struct {
	fetched  bool
	lock     sync.Mutex
	descResp *transfer.DescribeServerOutput
}

func (a *mqlAwsTransferServer) fetchDetail() (*transfer.DescribeServerOutput, error) {
	if a.fetched {
		return a.descResp, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched {
		return a.descResp, nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	region := a.Region.Data
	svc := conn.Transfer(region)
	ctx := context.Background()

	serverId := a.ServerId.Data
	resp, err := svc.DescribeServer(ctx, &transfer.DescribeServerInput{
		ServerId: &serverId,
	})
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Server == nil {
		return nil, fmt.Errorf("describe server returned empty response for %q", serverId)
	}
	a.fetched = true
	a.descResp = resp
	return resp, nil
}

func (a *mqlAwsTransferServer) domain() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return string(resp.Server.Domain), nil
}

func (a *mqlAwsTransferServer) identityProviderType() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return string(resp.Server.IdentityProviderType), nil
}

func (a *mqlAwsTransferServer) loggingRole() (*mqlAwsIamRole, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if resp.Server.LoggingRole == nil || *resp.Server.LoggingRole == "" {
		a.LoggingRole.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	mqlRole, err := NewResource(a.MqlRuntime, "aws.iam.role",
		map[string]*llx.RawData{
			"arn": llx.StringDataPtr(resp.Server.LoggingRole),
		})
	if err != nil {
		return nil, err
	}
	return mqlRole.(*mqlAwsIamRole), nil
}

func (a *mqlAwsTransferServer) protocols() ([]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	protocols := make([]any, 0, len(resp.Server.Protocols))
	for _, p := range resp.Server.Protocols {
		protocols = append(protocols, string(p))
	}
	return protocols, nil
}

func (a *mqlAwsTransferServer) sftpPorts() ([]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	var details *transfertypes.ProtocolDetails
	if resp.Server != nil {
		details = resp.Server.ProtocolDetails
	}
	ports := transferSftpPorts(details)
	if ports == nil {
		a.SftpPorts.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return ports, nil
}

// transferSftpPorts renders the server's SFTP port list, or nil when the
// server reports none.
func transferSftpPorts(details *transfertypes.ProtocolDetails) []any {
	if details == nil || len(details.SftpPorts) == 0 {
		return nil
	}
	res := make([]any, 0, len(details.SftpPorts))
	for _, p := range details.SftpPorts {
		var port any
		if p.SftpPort != nil {
			port = int64(*p.SftpPort)
		}
		var mode any
		if p.CommunicationMode != "" {
			mode = string(p.CommunicationMode)
		}
		res = append(res, map[string]any{
			"port":              port,
			"communicationMode": mode,
		})
	}
	return res
}

func (a *mqlAwsTransferServer) ipAddressType() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return string(resp.Server.IpAddressType), nil
}

func (a *mqlAwsTransferServer) securityPolicyName() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(resp.Server.SecurityPolicyName), nil
}

func (a *mqlAwsTransferServer) certificate() (*mqlAwsAcmCertificate, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	certArn := convert.ToValue(resp.Server.Certificate)
	if certArn == "" {
		a.Certificate.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	mqlCert, err := NewResource(a.MqlRuntime, "aws.acm.certificate",
		map[string]*llx.RawData{
			"arn": llx.StringData(certArn),
		})
	if err != nil {
		return nil, err
	}
	return mqlCert.(*mqlAwsAcmCertificate), nil
}

func (a *mqlAwsTransferServer) tags() (map[string]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	tags := make(map[string]any)
	for _, tag := range resp.Server.Tags {
		tags[convert.ToValue(tag.Key)] = convert.ToValue(tag.Value)
	}
	return tags, nil
}

func (a *mqlAwsTransferServer) structuredLogDestinations() ([]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	destinations := make([]any, 0, len(resp.Server.StructuredLogDestinations))
	for _, d := range resp.Server.StructuredLogDestinations {
		destinations = append(destinations, d)
	}
	return destinations, nil
}

func transferTagsToMap(tags []transfertypes.Tag) map[string]any {
	return tagsToMap(tags, func(t transfertypes.Tag) *string { return t.Key }, func(t transfertypes.Tag) *string { return t.Value })
}

// Connectors

type mqlAwsTransferConnectorInternal struct {
	fetched  bool
	lock     sync.Mutex
	descResp *transfer.DescribeConnectorOutput
}

func (a *mqlAwsTransferConnector) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsTransfer) connectors() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getConnectors(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsTransfer) getConnectors(conn *connection.AwsConnection) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)
	regions, err := conn.Regions()
	if err != nil {
		return []*jobpool.Job{{Err: err}}
	}

	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			log.Debug().Msgf("transfer>getConnectors>calling aws with region %s", region)
			svc := conn.Transfer(region)
			ctx := context.Background()
			res := []any{}

			paginator := transfer.NewListConnectorsPaginator(svc, &transfer.ListConnectorsInput{})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					if Is400AccessDeniedError(err) {
						log.Warn().Str("region", region).Msg("error accessing region for AWS Transfer connectors API")
						return res, nil
					}
					if IsServiceNotAvailableInRegionError(err) {
						return res, nil
					}
					return nil, err
				}
				for _, conn := range page.Connectors {
					mqlConn, err := CreateResource(a.MqlRuntime, "aws.transfer.connector",
						map[string]*llx.RawData{
							"__id":        llx.StringDataPtr(conn.Arn),
							"arn":         llx.StringDataPtr(conn.Arn),
							"connectorId": llx.StringDataPtr(conn.ConnectorId),
							"region":      llx.StringData(region),
							"url":         llx.StringDataPtr(conn.Url),
						})
					if err != nil {
						return nil, err
					}
					res = append(res, mqlConn)
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func (a *mqlAwsTransferConnector) fetchDetail() (*transfer.DescribeConnectorOutput, error) {
	if a.fetched {
		return a.descResp, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched {
		return a.descResp, nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	region := a.Region.Data
	svc := conn.Transfer(region)
	connectorId := a.ConnectorId.Data
	resp, err := svc.DescribeConnector(context.Background(), &transfer.DescribeConnectorInput{
		ConnectorId: &connectorId,
	})
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Connector == nil {
		return nil, errors.New("DescribeConnector returned no connector for " + connectorId)
	}
	a.fetched = true
	a.descResp = resp
	return resp, nil
}

func (a *mqlAwsTransferConnector) status() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return string(resp.Connector.Status), nil
}

func (a *mqlAwsTransferConnector) egressType() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return string(resp.Connector.EgressType), nil
}

func (a *mqlAwsTransferConnector) ipAddressType() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return string(resp.Connector.IpAddressType), nil
}

func (a *mqlAwsTransferConnector) errorMessage() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(resp.Connector.ErrorMessage), nil
}

func (a *mqlAwsTransferConnector) securityPolicyName() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(resp.Connector.SecurityPolicyName), nil
}

func (a *mqlAwsTransferConnector) accessRole() (*mqlAwsIamRole, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	roleArn := convert.ToValue(resp.Connector.AccessRole)
	if roleArn == "" {
		a.AccessRole.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	mqlRole, err := NewResource(a.MqlRuntime, "aws.iam.role", map[string]*llx.RawData{"arn": llx.StringData(roleArn)})
	if err != nil {
		return nil, err
	}
	return mqlRole.(*mqlAwsIamRole), nil
}

func (a *mqlAwsTransferConnector) loggingRole() (*mqlAwsIamRole, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	roleArn := convert.ToValue(resp.Connector.LoggingRole)
	if roleArn == "" {
		a.LoggingRole.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	mqlRole, err := NewResource(a.MqlRuntime, "aws.iam.role", map[string]*llx.RawData{"arn": llx.StringData(roleArn)})
	if err != nil {
		return nil, err
	}
	return mqlRole.(*mqlAwsIamRole), nil
}

func (a *mqlAwsTransferConnector) serviceManagedEgressIpAddresses() ([]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(resp.Connector.ServiceManagedEgressIpAddresses))
	for _, ip := range resp.Connector.ServiceManagedEgressIpAddresses {
		out = append(out, ip)
	}
	return out, nil
}

// as2Value reads one AS2 setting of the connector. SFTP connectors carry no
// AS2 configuration, so the field is null for them rather than an empty string.
func (a *mqlAwsTransferConnector) as2Value(field *plugin.TValue[string], get func(*transfertypes.As2ConnectorConfig) string) (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if resp.Connector.As2Config == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return get(resp.Connector.As2Config), nil
}

func (a *mqlAwsTransferConnector) as2EncryptionAlgorithm() (string, error) {
	return a.as2Value(&a.As2EncryptionAlgorithm, func(c *transfertypes.As2ConnectorConfig) string { return string(c.EncryptionAlgorithm) })
}

func (a *mqlAwsTransferConnector) as2SigningAlgorithm() (string, error) {
	return a.as2Value(&a.As2SigningAlgorithm, func(c *transfertypes.As2ConnectorConfig) string { return string(c.SigningAlgorithm) })
}

func (a *mqlAwsTransferConnector) as2MdnSigningAlgorithm() (string, error) {
	return a.as2Value(&a.As2MdnSigningAlgorithm, func(c *transfertypes.As2ConnectorConfig) string { return string(c.MdnSigningAlgorithm) })
}

func (a *mqlAwsTransferConnector) as2MdnResponse() (string, error) {
	return a.as2Value(&a.As2MdnResponse, func(c *transfertypes.As2ConnectorConfig) string { return string(c.MdnResponse) })
}

func (a *mqlAwsTransferConnector) as2Compression() (string, error) {
	return a.as2Value(&a.As2Compression, func(c *transfertypes.As2ConnectorConfig) string { return string(c.Compression) })
}

func (a *mqlAwsTransferConnector) as2LocalProfileId() (string, error) {
	return a.as2Value(&a.As2LocalProfileId, func(c *transfertypes.As2ConnectorConfig) string { return convert.ToValue(c.LocalProfileId) })
}

func (a *mqlAwsTransferConnector) as2PartnerProfileId() (string, error) {
	return a.as2Value(&a.As2PartnerProfileId, func(c *transfertypes.As2ConnectorConfig) string { return convert.ToValue(c.PartnerProfileId) })
}

func (a *mqlAwsTransferConnector) sftpTrustedHostKeys() ([]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if resp.Connector.SftpConfig == nil {
		a.SftpTrustedHostKeys.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return convert.SliceAnyToInterface(resp.Connector.SftpConfig.TrustedHostKeys), nil
}

func (a *mqlAwsTransferConnector) tags() (map[string]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return transferTagsToMap(resp.Connector.Tags), nil
}

// Web Apps

type mqlAwsTransferWebAppInternal struct {
	fetched  bool
	lock     sync.Mutex
	descResp *transfer.DescribeWebAppOutput
}

func (a *mqlAwsTransferWebApp) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsTransfer) webApps() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getWebApps(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsTransfer) getWebApps(conn *connection.AwsConnection) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)
	regions, err := conn.Regions()
	if err != nil {
		return []*jobpool.Job{{Err: err}}
	}

	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			log.Debug().Msgf("transfer>getWebApps>calling aws with region %s", region)
			svc := conn.Transfer(region)
			ctx := context.Background()
			res := []any{}

			paginator := transfer.NewListWebAppsPaginator(svc, &transfer.ListWebAppsInput{})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					if Is400AccessDeniedError(err) {
						log.Warn().Str("region", region).Msg("error accessing region for AWS Transfer web apps API")
						return res, nil
					}
					if IsServiceNotAvailableInRegionError(err) {
						return res, nil
					}
					return nil, err
				}
				for _, app := range page.WebApps {
					mqlApp, err := CreateResource(a.MqlRuntime, "aws.transfer.webApp",
						map[string]*llx.RawData{
							"__id":           llx.StringDataPtr(app.Arn),
							"arn":            llx.StringDataPtr(app.Arn),
							"webAppId":       llx.StringDataPtr(app.WebAppId),
							"region":         llx.StringData(region),
							"endpointType":   llx.StringData(string(app.EndpointType)),
							"accessEndpoint": llx.StringDataPtr(app.AccessEndpoint),
							"webAppEndpoint": llx.StringDataPtr(app.WebAppEndpoint),
						})
					if err != nil {
						return nil, err
					}
					res = append(res, mqlApp)
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func (a *mqlAwsTransferWebApp) fetchDetail() (*transfer.DescribeWebAppOutput, error) {
	if a.fetched {
		return a.descResp, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched {
		return a.descResp, nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	region := a.Region.Data
	svc := conn.Transfer(region)
	webAppId := a.WebAppId.Data
	resp, err := svc.DescribeWebApp(context.Background(), &transfer.DescribeWebAppInput{WebAppId: &webAppId})
	if err != nil {
		return nil, err
	}
	a.fetched = true
	a.descResp = resp
	return resp, nil
}

func (a *mqlAwsTransferWebApp) tags() (map[string]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return transferTagsToMap(resp.WebApp.Tags), nil
}

// Workflows

type mqlAwsTransferWorkflowInternal struct {
	fetched  bool
	lock     sync.Mutex
	descResp *transfer.DescribeWorkflowOutput
}

func (a *mqlAwsTransferWorkflow) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsTransfer) workflows() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getWorkflows(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsTransfer) getWorkflows(conn *connection.AwsConnection) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)
	regions, err := conn.Regions()
	if err != nil {
		return []*jobpool.Job{{Err: err}}
	}

	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			log.Debug().Msgf("transfer>getWorkflows>calling aws with region %s", region)
			svc := conn.Transfer(region)
			ctx := context.Background()
			res := []any{}

			paginator := transfer.NewListWorkflowsPaginator(svc, &transfer.ListWorkflowsInput{})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					if Is400AccessDeniedError(err) {
						log.Warn().Str("region", region).Msg("error accessing region for AWS Transfer workflows API")
						return res, nil
					}
					if IsServiceNotAvailableInRegionError(err) {
						return res, nil
					}
					return nil, err
				}
				for _, wf := range page.Workflows {
					mqlWf, err := CreateResource(a.MqlRuntime, "aws.transfer.workflow",
						map[string]*llx.RawData{
							"__id":        llx.StringDataPtr(wf.Arn),
							"arn":         llx.StringDataPtr(wf.Arn),
							"workflowId":  llx.StringDataPtr(wf.WorkflowId),
							"region":      llx.StringData(region),
							"description": llx.StringDataPtr(wf.Description),
						})
					if err != nil {
						return nil, err
					}
					res = append(res, mqlWf)
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func (a *mqlAwsTransferWorkflow) fetchDetail() (*transfer.DescribeWorkflowOutput, error) {
	if a.fetched {
		return a.descResp, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched {
		return a.descResp, nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	region := a.Region.Data
	svc := conn.Transfer(region)
	workflowId := a.WorkflowId.Data
	resp, err := svc.DescribeWorkflow(context.Background(), &transfer.DescribeWorkflowInput{WorkflowId: &workflowId})
	if err != nil {
		return nil, err
	}
	a.fetched = true
	a.descResp = resp
	return resp, nil
}

func (a *mqlAwsTransferWorkflow) steps() ([]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDictSlice(resp.Workflow.Steps)
}

func (a *mqlAwsTransferWorkflow) onExceptionSteps() ([]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDictSlice(resp.Workflow.OnExceptionSteps)
}

func (a *mqlAwsTransferWorkflow) structuredLogGroups() ([]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := []any{}
	if resp.Workflow == nil {
		return res, nil
	}
	for _, dest := range resp.Workflow.StructuredLogDestinations {
		logGroupArn := transferLogGroupArn(dest)
		if logGroupArn == "" {
			continue
		}
		lg, err := NewResource(a.MqlRuntime, ResourceAwsCloudwatchLoggroup, map[string]*llx.RawData{
			"arn": llx.StringData(logGroupArn),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, lg)
	}
	return res, nil
}

// transferLogGroupArn normalizes a Transfer Family structured log destination
// to the form CloudWatch Logs reports for a log group ARN (with the trailing
// ":*"), so the reference resolves to the cached log group. Empty input stays
// empty.
func transferLogGroupArn(dest string) string {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return ""
	}
	return strings.TrimSuffix(dest, ":*") + ":*"
}

func (a *mqlAwsTransferWorkflow) tags() (map[string]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return transferTagsToMap(resp.Workflow.Tags), nil
}

func (a *mqlAwsTransferServer) endpointDetails() (*transfertypes.EndpointDetails, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return resp.Server.EndpointDetails, nil
}

func (a *mqlAwsTransferServer) identityProviderDetails() (*transfertypes.IdentityProviderDetails, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return resp.Server.IdentityProviderDetails, nil
}

func (a *mqlAwsTransferServer) protocolDetails() (*transfertypes.ProtocolDetails, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return resp.Server.ProtocolDetails, nil
}

func (a *mqlAwsTransferServer) isPublic() (bool, error) {
	ed, err := a.endpointDetails()
	if err != nil {
		return false, err
	}
	return transferServerIsPublic(a.EndpointType.Data, ed), nil
}

// transferServerIsPublic reports whether a Transfer Family server endpoint is
// reachable from the internet. A PUBLIC endpoint always is. A VPC endpoint is
// internet-facing only when Elastic IPs are attached to it (AddressAllocationIds);
// without them, and for the legacy VPC_ENDPOINT type, it is reachable only from
// inside the VPC.
func transferServerIsPublic(endpointType string, ed *transfertypes.EndpointDetails) bool {
	switch transfertypes.EndpointType(endpointType) {
	case transfertypes.EndpointTypePublic:
		return true
	case transfertypes.EndpointTypeVpc:
		return ed != nil && len(ed.AddressAllocationIds) > 0
	default:
		return false
	}
}

func (a *mqlAwsTransferServer) vpc() (*mqlAwsVpc, error) {
	ed, err := a.endpointDetails()
	if err != nil {
		return nil, err
	}
	if ed == nil || convert.ToValue(ed.VpcId) == "" {
		a.Vpc.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	mqlVpc, err := NewResource(a.MqlRuntime, ResourceAwsVpc,
		map[string]*llx.RawData{"arn": llx.StringData(fmt.Sprintf(vpcArnPattern, a.Region.Data, conn.AccountId(), *ed.VpcId))})
	if err != nil {
		return nil, err
	}
	return mqlVpc.(*mqlAwsVpc), nil
}

func (a *mqlAwsTransferServer) subnets() ([]any, error) {
	ed, err := a.endpointDetails()
	if err != nil {
		return nil, err
	}
	if ed == nil {
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return resolveSubnetRefs(a.MqlRuntime, a.Region.Data, conn.AccountId(), ed.SubnetIds), nil
}

func (a *mqlAwsTransferServer) securityGroups() ([]any, error) {
	ed, err := a.endpointDetails()
	if err != nil {
		return nil, err
	}
	if ed == nil {
		return []any{}, nil
	}
	// DescribeServer does not echo the security groups given at creation; they
	// live on the VPC endpoint the service creates for the server.
	if len(ed.SecurityGroupIds) == 0 {
		ep := a.GetVpcEndpoint()
		if ep.Error != nil {
			return nil, ep.Error
		}
		if ep.Data == nil {
			return []any{}, nil
		}
		sgs := ep.Data.GetSecurityGroups()
		if sgs.Error != nil {
			return nil, sgs.Error
		}
		return sgs.Data, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	arns := make([]string, 0, len(ed.SecurityGroupIds))
	for _, id := range ed.SecurityGroupIds {
		arns = append(arns, NewSecurityGroupArn(a.Region.Data, conn.AccountId(), id))
	}
	h := securityGroupIdHandler{}
	h.setSecurityGroupArns(arns)
	return h.newSecurityGroupResources(a.MqlRuntime)
}

func (a *mqlAwsTransferServer) vpcEndpoint() (*mqlAwsVpcEndpoint, error) {
	ed, err := a.endpointDetails()
	if err != nil {
		return nil, err
	}
	if ed == nil || convert.ToValue(ed.VpcEndpointId) == "" {
		a.VpcEndpoint.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	eps, err := vpcEndpointsByIds(a.MqlRuntime, a.Region.Data, []string{*ed.VpcEndpointId})
	if err != nil {
		return nil, err
	}
	if len(eps) == 0 {
		a.VpcEndpoint.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return eps[0].(*mqlAwsVpcEndpoint), nil
}

func (a *mqlAwsTransferServer) identityProviderFunction() (*mqlAwsLambdaFunction, error) {
	idp, err := a.identityProviderDetails()
	if err != nil {
		return nil, err
	}
	if idp == nil || convert.ToValue(idp.Function) == "" {
		a.IdentityProviderFunction.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	fn, err := NewResource(a.MqlRuntime, ResourceAwsLambdaFunction,
		map[string]*llx.RawData{"arn": llx.StringData(*idp.Function)})
	if err != nil {
		return nil, err
	}
	return fn.(*mqlAwsLambdaFunction), nil
}

func (a *mqlAwsTransferServer) invocationRole() (*mqlAwsIamRole, error) {
	idp, err := a.identityProviderDetails()
	if err != nil {
		return nil, err
	}
	if idp == nil || convert.ToValue(idp.InvocationRole) == "" {
		a.InvocationRole.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	role, err := NewResource(a.MqlRuntime, ResourceAwsIamRole,
		map[string]*llx.RawData{"arn": llx.StringData(*idp.InvocationRole)})
	if err != nil {
		return nil, err
	}
	return role.(*mqlAwsIamRole), nil
}

func (a *mqlAwsTransferServer) directory() (*mqlAwsDirectoryserviceDirectory, error) {
	idp, err := a.identityProviderDetails()
	if err != nil {
		return nil, err
	}
	if idp == nil || convert.ToValue(idp.DirectoryId) == "" {
		a.Directory.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	dir, err := NewResource(a.MqlRuntime, ResourceAwsDirectoryserviceDirectory,
		map[string]*llx.RawData{"directoryId": llx.StringData(*idp.DirectoryId)})
	if err != nil {
		return nil, err
	}
	return dir.(*mqlAwsDirectoryserviceDirectory), nil
}

func (a *mqlAwsTransferServer) identityProviderUrl() (string, error) {
	idp, err := a.identityProviderDetails()
	if err != nil || idp == nil {
		return "", err
	}
	return convert.ToValue(idp.Url), nil
}

func (a *mqlAwsTransferServer) sftpAuthenticationMethods() (string, error) {
	idp, err := a.identityProviderDetails()
	if err != nil || idp == nil {
		return "", err
	}
	return string(idp.SftpAuthenticationMethods), nil
}

func (a *mqlAwsTransferServer) hostKeyFingerprint() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(resp.Server.HostKeyFingerprint), nil
}

func (a *mqlAwsTransferServer) preAuthenticationLoginBanner() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(resp.Server.PreAuthenticationLoginBanner), nil
}

func (a *mqlAwsTransferServer) postAuthenticationLoginBanner() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(resp.Server.PostAuthenticationLoginBanner), nil
}

func (a *mqlAwsTransferServer) passiveIp() (string, error) {
	pd, err := a.protocolDetails()
	if err != nil || pd == nil {
		return "", err
	}
	return convert.ToValue(pd.PassiveIp), nil
}

func (a *mqlAwsTransferServer) tlsSessionResumptionMode() (string, error) {
	pd, err := a.protocolDetails()
	if err != nil || pd == nil {
		return "", err
	}
	return string(pd.TlsSessionResumptionMode), nil
}

// transferWorkflowIds returns the ids of the workflows a server runs on full and
// partial uploads, each once, in the order the server lists them.
func transferWorkflowIds(wd *transfertypes.WorkflowDetails) []string {
	if wd == nil {
		return nil
	}
	seen := map[string]struct{}{}
	ids := []string{}
	for _, list := range [][]transfertypes.WorkflowDetail{wd.OnUpload, wd.OnPartialUpload} {
		for _, w := range list {
			id := convert.ToValue(w.WorkflowId)
			if id == "" {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	return ids
}

func (a *mqlAwsTransferServer) workflows() ([]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	ids := transferWorkflowIds(resp.Server.WorkflowDetails)
	if len(ids) == 0 {
		return []any{}, nil
	}
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsTransfer, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	all := obj.(*mqlAwsTransfer).GetWorkflows()
	if all.Error != nil {
		return nil, all.Error
	}
	byId := map[string]*mqlAwsTransferWorkflow{}
	for _, raw := range all.Data {
		w, ok := raw.(*mqlAwsTransferWorkflow)
		if ok && w.Region.Data == a.Region.Data {
			byId[w.WorkflowId.Data] = w
		}
	}
	res := []any{}
	for _, id := range ids {
		if w, ok := byId[id]; ok {
			res = append(res, w)
		}
	}
	return res, nil
}

func (a *mqlAwsTransferServer) securityPolicy() (*mqlAwsTransferSecurityPolicy, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	name := convert.ToValue(resp.Server.SecurityPolicyName)
	if name == "" {
		a.SecurityPolicy.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return transferSecurityPolicy(a.MqlRuntime, a.Region.Data, name)
}

func (a *mqlAwsTransferConnector) securityPolicy() (*mqlAwsTransferSecurityPolicy, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	name := convert.ToValue(resp.Connector.SecurityPolicyName)
	if name == "" {
		a.SecurityPolicy.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return transferSecurityPolicy(a.MqlRuntime, a.Region.Data, name)
}

func (a *mqlAwsTransferSecurityPolicy) id() (string, error) {
	return a.Name.Data, nil
}

// transferSecurityPolicy resolves a security policy by name. AWS defines the
// policies and they are the same in every region, so the resource is keyed on
// the name alone, and servers that share a policy share one
// DescribeSecurityPolicy call.
func transferSecurityPolicy(runtime *plugin.Runtime, region, name string) (*mqlAwsTransferSecurityPolicy, error) {
	if cached := cachedResource(runtime, ResourceAwsTransferSecurityPolicy, name); cached != nil {
		return cached.(*mqlAwsTransferSecurityPolicy), nil
	}
	conn := runtime.Connection.(*connection.AwsConnection)
	resp, err := conn.Transfer(region).DescribeSecurityPolicy(context.Background(), &transfer.DescribeSecurityPolicyInput{
		SecurityPolicyName: &name,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("transfer:DescribeSecurityPolicy"))
		}
		return nil, err
	}
	if resp == nil || resp.SecurityPolicy == nil {
		return nil, fmt.Errorf("aws.transfer.securityPolicy with name %q not found", name)
	}
	res, err := CreateResource(runtime, ResourceAwsTransferSecurityPolicy, transferSecurityPolicyArgs(resp.SecurityPolicy))
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsTransferSecurityPolicy), nil
}

func transferSecurityPolicyArgs(p *transfertypes.DescribedSecurityPolicy) map[string]*llx.RawData {
	protocols := make([]any, 0, len(p.Protocols))
	for _, proto := range p.Protocols {
		protocols = append(protocols, string(proto))
	}
	return map[string]*llx.RawData{
		"name":                 llx.StringDataPtr(p.SecurityPolicyName),
		"type":                 llx.StringData(string(p.Type)),
		"fips":                 llx.BoolDataPtr(p.Fips),
		"protocols":            llx.ArrayData(protocols, types.String),
		"sshKexs":              llx.ArrayData(convert.SliceAnyToInterface(p.SshKexs), types.String),
		"sshCiphers":           llx.ArrayData(convert.SliceAnyToInterface(p.SshCiphers), types.String),
		"sshMacs":              llx.ArrayData(convert.SliceAnyToInterface(p.SshMacs), types.String),
		"sshHostKeyAlgorithms": llx.ArrayData(convert.SliceAnyToInterface(p.SshHostKeyAlgorithms), types.String),
		"tlsCiphers":           llx.ArrayData(convert.SliceAnyToInterface(p.TlsCiphers), types.String),
	}
}

type mqlAwsTransferServerHostKeyInternal struct {
	cacheSecretArn string
}

func (a *mqlAwsTransferServerHostKey) id() (string, error) {
	return a.Arn.Data, nil
}

type mqlAwsTransferServerUserInternal struct {
	cacheRoleArn *string
}

func (a *mqlAwsTransferServer) users() ([]any, error) {
	idp := a.GetIdentityProviderType()
	if idp.Error != nil {
		return nil, idp.Error
	}
	if idp.Data != string(transfertypes.IdentityProviderTypeServiceManaged) {
		a.Users.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Transfer(a.Region.Data)
	serverId := a.ServerId.Data

	res := []any{}
	paginator := transfer.NewListUsersPaginator(svc, &transfer.ListUsersInput{ServerId: &serverId})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return refusedRead(err, "transfer:ListUsers", &a.Users)
			}
			return nil, err
		}
		for _, user := range page.Users {
			mqlUser, err := CreateResource(a.MqlRuntime, "aws.transfer.server.user", map[string]*llx.RawData{
				"__id":              llx.StringDataPtr(user.Arn),
				"arn":               llx.StringDataPtr(user.Arn),
				"name":              llx.StringDataPtr(user.UserName),
				"homeDirectory":     llx.StringDataPtr(user.HomeDirectory),
				"homeDirectoryType": llx.StringData(string(user.HomeDirectoryType)),
				"sshPublicKeyCount": llx.IntDataPtr(user.SshPublicKeyCount),
			})
			if err != nil {
				return nil, err
			}
			mqlUser.(*mqlAwsTransferServerUser).cacheRoleArn = user.Role
			res = append(res, mqlUser)
		}
	}
	return res, nil
}

func (a *mqlAwsTransferServerUser) iamRole() (*mqlAwsIamRole, error) {
	if a.cacheRoleArn == nil || *a.cacheRoleArn == "" {
		a.IamRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.iam.role", map[string]*llx.RawData{"arn": llx.StringDataPtr(a.cacheRoleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsTransferServer) hostKeys() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Transfer(a.Region.Data)
	serverId := a.ServerId.Data

	var keys []transfertypes.ListedHostKey
	var token *string
	for {
		resp, err := svc.ListHostKeys(context.Background(), &transfer.ListHostKeysInput{
			ServerId:  &serverId,
			NextToken: token,
		})
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("transfer:ListHostKeys"))
			}
			return nil, err
		}
		keys = append(keys, resp.HostKeys...)
		if !transferNextToken(token, resp.NextToken) {
			break
		}
		token = resp.NextToken
	}

	res := make([]any, 0, len(keys))
	for i := range keys {
		args, secretArn := transferHostKeyArgs(&keys[i])
		mqlKey, err := CreateResource(a.MqlRuntime, ResourceAwsTransferServerHostKey, args)
		if err != nil {
			return nil, err
		}
		mqlKey.(*mqlAwsTransferServerHostKey).cacheSecretArn = secretArn
		res = append(res, mqlKey)
	}
	return res, nil
}

// transferNextToken reports whether a paged Transfer listing should fetch
// another page: only when the service returned a token that differs from the
// one just sent, so a service that repeats its token cannot loop forever.
func transferNextToken(sent, next *string) bool {
	if next == nil || *next == "" {
		return false
	}
	return sent == nil || *sent != *next
}

func transferHostKeyArgs(k *transfertypes.ListedHostKey) (map[string]*llx.RawData, string) {
	return map[string]*llx.RawData{
		"arn":         llx.StringDataPtr(k.Arn),
		"hostKeyId":   llx.StringDataPtr(k.HostKeyId),
		"type":        llx.StringDataPtr(k.Type),
		"fingerprint": llx.StringDataPtr(k.Fingerprint),
		"description": llx.StringDataPtr(k.Description),
		"storageType": llx.StringData(string(k.StorageType)),
		"importedAt":  llx.TimeDataPtr(k.DateImported),
	}, convert.ToValue(k.SecretId)
}

func (a *mqlAwsTransferServerHostKey) secret() (*mqlAwsSecretsmanagerSecret, error) {
	if a.cacheSecretArn == "" {
		a.Secret.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsSecretsmanagerSecret, map[string]*llx.RawData{
		"arn": llx.StringData(a.cacheSecretArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsSecretsmanagerSecret), nil
}
