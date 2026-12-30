// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/kafkaconnect"
	kctypes "github.com/aws/aws-sdk-go-v2/service/kafkaconnect/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsMsk) connectors() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "kafkaconnect", func(ctx context.Context, region string) ([]any, error) {
		res := []any{}
		paginator := kafkaconnect.NewListConnectorsPaginator(conn.KafkaConnect(region), &kafkaconnect.ListConnectorsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, item := range page.Connectors {
				mqlItem, err := newMqlAwsMskConnector(a.MqlRuntime, region, item)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlItem)
			}
		}
		return res, nil
	})
}

// mskConnectorCluster is what a connector reports about its Kafka cluster.
type mskConnectorCluster struct {
	bootstrapServers []string
	subnetIDs        []string
	securityGroupIDs []string
	encryption       *string
	authentication   *string
}

func newMskConnectorCluster(c kctypes.ConnectorSummary) mskConnectorCluster {
	res := mskConnectorCluster{}
	if c.KafkaCluster != nil && c.KafkaCluster.ApacheKafkaCluster != nil {
		cluster := c.KafkaCluster.ApacheKafkaCluster
		if cluster.BootstrapServers != nil {
			for server := range strings.SplitSeq(*cluster.BootstrapServers, ",") {
				if server = strings.TrimSpace(server); server != "" {
					res.bootstrapServers = append(res.bootstrapServers, server)
				}
			}
		}
		if cluster.Vpc != nil {
			res.subnetIDs = cluster.Vpc.Subnets
			res.securityGroupIDs = cluster.Vpc.SecurityGroups
		}
	}
	if c.KafkaClusterEncryptionInTransit != nil {
		res.encryption = nonEmptyEnum(c.KafkaClusterEncryptionInTransit.EncryptionType)
	}
	if c.KafkaClusterClientAuthentication != nil {
		res.authentication = nonEmptyEnum(c.KafkaClusterClientAuthentication.AuthenticationType)
	}
	return res
}

func newMqlAwsMskConnector(runtime *plugin.Runtime, region string, c kctypes.ConnectorSummary) (plugin.Resource, error) {
	cluster := newMskConnectorCluster(c)
	res, err := CreateResource(runtime, ResourceAwsMskConnector, map[string]*llx.RawData{
		"__id":                 llx.StringDataPtr(c.ConnectorArn),
		"arn":                  llx.StringDataPtr(c.ConnectorArn),
		"name":                 llx.StringDataPtr(c.ConnectorName),
		"description":          llx.StringDataPtr(c.ConnectorDescription),
		"state":                llx.StringDataPtr(nonEmptyEnum(c.ConnectorState)),
		"region":               llx.StringData(region),
		"createdAt":            llx.TimeDataPtr(c.CreationTime),
		"kafkaConnectVersion":  llx.StringDataPtr(c.KafkaConnectVersion),
		"bootstrapServers":     llx.ArrayData(toInterfaceArr(cluster.bootstrapServers), types.String),
		"encryptionInTransit":  llx.StringDataPtr(cluster.encryption),
		"clientAuthentication": llx.StringDataPtr(cluster.authentication),
	})
	if err != nil {
		return nil, err
	}
	mqlConnector := res.(*mqlAwsMskConnector)
	mqlConnector.cacheRoleArn = c.ServiceExecutionRoleArn
	mqlConnector.cacheSubnetIDs = cluster.subnetIDs
	mqlConnector.cacheSecurityGroupIDs = cluster.securityGroupIDs
	return mqlConnector, nil
}

type mqlAwsMskConnectorInternal struct {
	cacheRoleArn          *string
	cacheSubnetIDs        []string
	cacheSecurityGroupIDs []string
}

func (a *mqlAwsMskConnector) serviceExecutionRole() (*mqlAwsIamRole, error) {
	return optionalIamRole(a.MqlRuntime, a.cacheRoleArn, &a.ServiceExecutionRole)
}

func (a *mqlAwsMskConnector) subnets() ([]any, error) {
	return resolvePipeSubnetsByID(a.MqlRuntime, a.Region.Data, a.cacheSubnetIDs)
}

func (a *mqlAwsMskConnector) securityGroups() ([]any, error) {
	return resolvePipeSecurityGroupsByID(a.MqlRuntime, a.Region.Data, a.cacheSecurityGroupIDs)
}
