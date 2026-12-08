// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	osistypes "github.com/aws/aws-sdk-go-v2/service/osis/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOsisDestinations(t *testing.T) {
	// Synthetic: one domain sink and one collection sink.
	got := osisDestinations([]osistypes.PipelineDestination{
		{ServiceName: aws.String("OpenSearch"), Endpoint: aws.String("https://search-logs-abc.us-east-1.es.amazonaws.com")},
		{ServiceName: aws.String("OpenSearch_Serverless"), Endpoint: nil},
	})
	require.Len(t, got, 2)
	assert.Equal(t, map[string]any{"serviceName": "OpenSearch", "endpoint": "https://search-logs-abc.us-east-1.es.amazonaws.com"}, got[0])
	assert.Equal(t, map[string]any{"serviceName": "OpenSearch_Serverless", "endpoint": ""}, got[1])

	// Synthetic: no sinks reported reads as an empty list, not null.
	assert.Equal(t, []any{}, osisDestinations(nil))
}

func TestOsisTags(t *testing.T) {
	// Synthetic: a tag without a key is dropped, a tag without a value keeps its key.
	got := osisTags([]osistypes.Tag{
		{Key: aws.String("team"), Value: aws.String("search")},
		{Key: aws.String("empty"), Value: nil},
		{Key: nil, Value: aws.String("orphan")},
	})
	assert.Equal(t, map[string]any{"team": "search", "empty": ""}, got)
}

func TestOsisNetwork(t *testing.T) {
	t.Run("no VPC endpoint is public", func(t *testing.T) {
		// Synthetic: a pipeline created without VPC options.
		net := osisNetwork(&osistypes.Pipeline{})
		assert.True(t, net.public)
		assert.Empty(t, net.vpcID)
		assert.Nil(t, net.attachToVpc)
		assert.Nil(t, net.endpointManagement)
	})

	t.Run("nil pipeline is public", func(t *testing.T) {
		// Synthetic: guards against a nil detail.
		assert.True(t, osisNetwork(nil).public)
	})

	t.Run("VPC pipeline with attachment", func(t *testing.T) {
		// Synthetic: a service-managed VPC endpoint attached to the VPC.
		net := osisNetwork(&osistypes.Pipeline{
			VpcEndpoints: []osistypes.VpcEndpoint{{
				VpcEndpointId: aws.String("vpce-0abc"),
				VpcId:         aws.String("vpc-0123"),
				VpcOptions: &osistypes.VpcOptions{
					SubnetIds:             []string{"subnet-a", "subnet-b"},
					SecurityGroupIds:      []string{"sg-1"},
					VpcEndpointManagement: osistypes.VpcEndpointManagementService,
					VpcAttachmentOptions: &osistypes.VpcAttachmentOptions{
						AttachToVpc: aws.Bool(true),
						CidrBlock:   aws.String("10.0.0.0/24"),
					},
				},
			}},
		})
		assert.False(t, net.public)
		assert.Equal(t, "vpc-0123", net.vpcID)
		assert.Equal(t, "vpce-0abc", net.vpcEndpointID)
		assert.Equal(t, []string{"subnet-a", "subnet-b"}, net.subnetIDs)
		assert.Equal(t, []string{"sg-1"}, net.securityGroupIDs)
		assert.Equal(t, "SERVICE", *net.endpointManagement)
		require.NotNil(t, net.attachToVpc)
		assert.True(t, *net.attachToVpc)
		assert.Equal(t, "10.0.0.0/24", net.attachmentCidr)
	})

	t.Run("VPC pipeline without attachment hides a stale CIDR", func(t *testing.T) {
		// Synthetic: attachment off while a CIDR is still reported.
		net := osisNetwork(&osistypes.Pipeline{
			VpcEndpoints: []osistypes.VpcEndpoint{{
				VpcId: aws.String("vpc-0123"),
				VpcOptions: &osistypes.VpcOptions{
					VpcAttachmentOptions: &osistypes.VpcAttachmentOptions{
						AttachToVpc: aws.Bool(false),
						CidrBlock:   aws.String("10.0.0.0/24"),
					},
				},
			}},
		})
		assert.False(t, net.public)
		require.NotNil(t, net.attachToVpc)
		assert.False(t, *net.attachToVpc)
		assert.Empty(t, net.attachmentCidr)
	})
}

func TestOsisLogGroupName(t *testing.T) {
	// Synthetic: logging on with a destination.
	assert.Equal(t, "/aws/vendedlogs/OpenSearchIngestion/logs-pipeline/audit-logs", osisLogGroupName(&osistypes.LogPublishingOptions{
		IsLoggingEnabled:         aws.Bool(true),
		CloudWatchLogDestination: &osistypes.CloudWatchLogDestination{LogGroup: aws.String("/aws/vendedlogs/OpenSearchIngestion/logs-pipeline/audit-logs")},
	}))
	// Synthetic: logging off keeps a configured destination from resolving.
	assert.Empty(t, osisLogGroupName(&osistypes.LogPublishingOptions{
		IsLoggingEnabled:         aws.Bool(false),
		CloudWatchLogDestination: &osistypes.CloudWatchLogDestination{LogGroup: aws.String("/aws/vendedlogs/x")},
	}))
	// Synthetic: no logging options at all.
	assert.Empty(t, osisLogGroupName(nil))
}

func TestOsisServiceVpcEndpointIDs(t *testing.T) {
	// Synthetic: only OpenSearch Serverless endpoints with an ID count.
	got := osisServiceVpcEndpointIDs([]osistypes.ServiceVpcEndpoint{
		{ServiceName: osistypes.VpcEndpointServiceNameOpensearchServerless, VpcEndpointId: aws.String("vpce-aoss1")},
		{ServiceName: osistypes.VpcEndpointServiceNameOpensearchServerless, VpcEndpointId: nil},
		{ServiceName: osistypes.VpcEndpointServiceName("OTHER"), VpcEndpointId: aws.String("vpce-other")},
	})
	assert.Equal(t, []string{"vpce-aoss1"}, got)
}
