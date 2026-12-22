// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/memorydb"
	memorydb_types "github.com/aws/aws-sdk-go-v2/service/memorydb/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestMemorydbDataTiering(t *testing.T) {
	assert.Equal(t, true, memorydbDataTiering(memorydb_types.DataTieringStatusTrue).Value)
	assert.Equal(t, false, memorydbDataTiering(memorydb_types.DataTieringStatusFalse).Value)
	// Synthetic: an unreported status is null, not false.
	assert.Nil(t, memorydbDataTiering("").Value)
}

// memorydbAclRuntime serves two regions that each have one ACL, and refuses
// DescribeACLs in the regions named in refused.
func memorydbAclRuntime(t *testing.T, refused map[string]bool) *plugin.Runtime {
	rt := testRuntime()
	rt.Connection = stubRegionalAwsConn(t, func(region string, params any) (any, error) {
		switch params.(type) {
		case *ec2.DescribeRegionsInput:
			return &ec2.DescribeRegionsOutput{Regions: []ec2types.Region{
				{RegionName: aws.String("us-east-1")}, {RegionName: aws.String("eu-west-1")},
			}}, nil
		case *memorydb.DescribeACLsInput:
			if refused[region] {
				return refuseAll(params)
			}
			return &memorydb.DescribeACLsOutput{ACLs: []memorydb_types.ACL{{
				ARN:  aws.String("arn:aws:memorydb:" + region + ":123456789012:acl/open-access"),
				Name: aws.String("open-access"),
			}}}, nil
		}
		return nil, fmt.Errorf("unexpected operation %T", params)
	})
	return rt
}

// Synthetic: DescribeACLs refused in one region or in every region.
func TestMemorydbAclsRefused(t *testing.T) {
	list := func(rt *plugin.Runtime) *plugin.TValue[[]any] {
		return (&mqlAwsMemorydb{MqlRuntime: rt}).GetAcls()
	}
	clusterAcl := func(rt *plugin.Runtime, region string) *plugin.TValue[*mqlAwsMemorydbAcl] {
		c := &mqlAwsMemorydbCluster{MqlRuntime: rt, Region: setString(region), AclName: setString("open-access")}
		return c.GetAcl()
	}
	everywhere := map[string]bool{"us-east-1": true, "eu-west-1": true}
	oneRegion := map[string]bool{"us-east-1": true}

	t.Run("every region, structured errors off", func(t *testing.T) {
		requireStructuredErrorsOff(t)
		got := list(memorydbAclRuntime(t, everywhere))
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
		acl := clusterAcl(memorydbAclRuntime(t, everywhere), "us-east-1")
		require.NoError(t, acl.Error)
		assert.True(t, acl.IsNull())
	})
	t.Run("every region, structured errors on", func(t *testing.T) {
		enableStructuredErrors(t)
		requireForbidden(t, list(memorydbAclRuntime(t, everywhere)).Error, "memorydb:DescribeAcls")
		requireForbidden(t, clusterAcl(memorydbAclRuntime(t, everywhere), "us-east-1").Error, "memorydb:DescribeAcls")
	})
	t.Run("one region keeps the other", func(t *testing.T) {
		enableStructuredErrors(t)
		got := list(memorydbAclRuntime(t, oneRegion))
		require.NoError(t, got.Error)
		require.Len(t, got.Data, 1)
		assert.Equal(t, "eu-west-1", got.Data[0].(*mqlAwsMemorydbAcl).Region.Data)

		rt := memorydbAclRuntime(t, oneRegion)
		requireForbidden(t, clusterAcl(rt, "us-east-1").Error, "memorydb:DescribeAcls")
		acl := clusterAcl(rt, "eu-west-1")
		require.NoError(t, acl.Error)
		require.NotNil(t, acl.Data)
		assert.Equal(t, "open-access", acl.Data.Name.Data)
	})
}
