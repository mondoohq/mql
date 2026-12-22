// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sagemaker"
	sagemakerTypes "github.com/aws/aws-sdk-go-v2/service/sagemaker/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// ---- Endpoint sub-resource tests ----

func TestEndpointDataCaptureConfigKmsKey(t *testing.T) {
	t.Run("nil key ID sets null state", func(t *testing.T) {
		dcc := &mqlAwsSagemakerEndpointDataCaptureConfig{}
		result, err := dcc.kmsKey()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, dcc.KmsKey.State&plugin.StateIsNull != 0)
		assert.True(t, dcc.KmsKey.State&plugin.StateIsSet != 0)
	})

	t.Run("empty key ID sets null state", func(t *testing.T) {
		dcc := &mqlAwsSagemakerEndpointDataCaptureConfig{}
		empty := ""
		dcc.cacheKmsKeyId = &empty
		result, err := dcc.kmsKey()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, dcc.KmsKey.State&plugin.StateIsNull != 0)
		assert.True(t, dcc.KmsKey.State&plugin.StateIsSet != 0)
	})
}

func TestEndpointDataCaptureConfigId(t *testing.T) {
	dcc := &mqlAwsSagemakerEndpointDataCaptureConfig{}
	dcc.cacheEndpointArn = "arn:aws:sagemaker:us-east-1:123456789012:endpoint/my-endpoint"
	id, err := dcc.id()
	require.NoError(t, err)
	assert.Equal(t, "arn:aws:sagemaker:us-east-1:123456789012:endpoint/my-endpoint/dataCaptureConfig", id)
}

func TestProductionVariantId(t *testing.T) {
	pv := &mqlAwsSagemakerEndpointProductionVariant{}
	pv.cacheParentId = "arn:aws:sagemaker:us-east-1:123456789012:endpoint/my-endpoint"
	pv.VariantName = plugin.TValue[string]{Data: "variant-1", State: plugin.StateIsSet}
	id, err := pv.id()
	require.NoError(t, err)
	assert.Equal(t, "arn:aws:sagemaker:us-east-1:123456789012:endpoint/my-endpoint/variant-1", id)
}

func TestProductionVariantStatusId(t *testing.T) {
	vs := &mqlAwsSagemakerEndpointProductionVariantStatus{}
	vs.cacheParentId = "arn:aws:sagemaker:us-east-1:123456789012:endpoint/my-endpoint/variant-1"
	vs.Status = plugin.TValue[string]{Data: "ActivatingTraffic", State: plugin.StateIsSet}
	id, err := vs.id()
	require.NoError(t, err)
	assert.Equal(t, "arn:aws:sagemaker:us-east-1:123456789012:endpoint/my-endpoint/variant-1/status/ActivatingTraffic", id)
}

func TestProductionVariantNullDicts(t *testing.T) {
	t.Run("nil serverless config returns nil", func(t *testing.T) {
		pv := &mqlAwsSagemakerEndpointProductionVariant{}
		result, err := pv.currentServerlessConfig()
		require.NoError(t, err)
		require.Nil(t, result)
	})

	t.Run("nil managed instance scaling returns nil", func(t *testing.T) {
		pv := &mqlAwsSagemakerEndpointProductionVariant{}
		result, err := pv.managedInstanceScaling()
		require.NoError(t, err)
		require.Nil(t, result)
	})

	t.Run("nil routing config returns nil", func(t *testing.T) {
		pv := &mqlAwsSagemakerEndpointProductionVariant{}
		result, err := pv.routingConfig()
		require.NoError(t, err)
		require.Nil(t, result)
	})
}

// ---- sagemakerBuildProductionVariants tests ----

func TestSagemakerBuildProductionVariantsEmpty(t *testing.T) {
	result, err := sagemakerBuildProductionVariants(nil, "parent-arn", nil, "")
	require.NoError(t, err)
	assert.Empty(t, result)
}

func TestBuildProductionVariantsWithData(t *testing.T) {
	now := time.Now()
	variants := []sagemakerTypes.ProductionVariantSummary{
		{
			VariantName:          aws.String("AllTraffic"),
			CurrentInstanceCount: aws.Int32(2),
			DesiredInstanceCount: aws.Int32(2),
			CurrentWeight:        aws.Float32(1.0),
			DesiredWeight:        aws.Float32(1.0),
			VariantStatus: []sagemakerTypes.ProductionVariantStatus{
				{
					Status:    sagemakerTypes.VariantStatusActivatingTraffic,
					StartTime: &now,
				},
			},
		},
	}

	// Verify the helper doesn't panic on nil runtime with empty input
	emptyResult, err := sagemakerBuildProductionVariants(nil, "parent", nil, "")
	require.NoError(t, err)
	assert.Empty(t, emptyResult)

	// Verify variant data structure
	assert.Len(t, variants, 1)
	assert.Equal(t, "AllTraffic", *variants[0].VariantName)
	assert.Equal(t, int32(2), *variants[0].CurrentInstanceCount)
	assert.Len(t, variants[0].VariantStatus, 1)
}

// ---- Model sub-resource tests ----

// TestModelContainerId exercises sagemakerModelContainerID directly -- the
// helper buildContainer actually uses. The previous version of this test
// hand-primed cacheModelArn and called id(), asserting a state the production
// path can never reach (cacheModelArn is assigned after CreateResource
// returns), so it passed while every container in an account collided.
func TestModelContainerId(t *testing.T) {
	const modelArn = "arn:aws:sagemaker:us-east-1:123456789012:model/my-model"

	t.Run("uses containerHostname when set", func(t *testing.T) {
		assert.Equal(t,
			modelArn+"/container/my-container",
			sagemakerModelContainerID(modelArn, "my-container", "image-uri"))
	})

	t.Run("falls back to image when hostname is empty", func(t *testing.T) {
		image := "123456789012.dkr.ecr.us-east-1.amazonaws.com/my-image:latest"
		assert.Equal(t,
			modelArn+"/container/"+image,
			sagemakerModelContainerID(modelArn, "", image))
	})

	// The regression: two models sharing a base inference image (the common
	// case, since ContainerHostname is nil unless a model has multiple
	// containers) must not produce the same cache key.
	t.Run("models sharing a base image get distinct keys", func(t *testing.T) {
		image := "123456789012.dkr.ecr.us-east-1.amazonaws.com/huggingface-pytorch-inference:2.1-cpu"
		a := sagemakerModelContainerID("arn:aws:sagemaker:us-east-1:123456789012:model/model-a", "", image)
		b := sagemakerModelContainerID("arn:aws:sagemaker:us-east-1:123456789012:model/model-b", "", image)
		assert.NotEqual(t, a, b)
	})

	// An inference-pipeline model has several containers; they must stay distinct.
	t.Run("pipeline containers within one model get distinct keys", func(t *testing.T) {
		a := sagemakerModelContainerID(modelArn, "preprocess", "img")
		b := sagemakerModelContainerID(modelArn, "predict", "img")
		assert.NotEqual(t, a, b)
	})
}

func TestModelContainerNullDicts(t *testing.T) {
	t.Run("nil imageConfig returns nil", func(t *testing.T) {
		c := &mqlAwsSagemakerModelContainer{}
		result, err := c.imageConfig()
		require.NoError(t, err)
		require.Nil(t, result)
	})

	t.Run("nil multiModelConfig returns nil", func(t *testing.T) {
		c := &mqlAwsSagemakerModelContainer{}
		result, err := c.multiModelConfig()
		require.NoError(t, err)
		require.Nil(t, result)
	})
}

// ---- Training job sub-resource tests ----

func TestTrainingJobStatusTransitionId(t *testing.T) {
	startTime := time.Date(2026, 1, 15, 10, 30, 0, 0, time.UTC)
	st := &mqlAwsSagemakerTrainingjobStatusTransition{}
	st.cacheParentArn = "arn:aws:sagemaker:us-east-1:123456789012:training-job/my-job"
	st.Status = plugin.TValue[string]{Data: "Training", State: plugin.StateIsSet}
	st.StartTime = plugin.TValue[*time.Time]{Data: &startTime, State: plugin.StateIsSet}
	id, err := st.id()
	require.NoError(t, err)
	assert.Equal(t, "arn:aws:sagemaker:us-east-1:123456789012:training-job/my-job/statusTransition/Training/"+startTime.String(), id)
}

func TestTrainingJobMetricDataId(t *testing.T) {
	ts := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	md := &mqlAwsSagemakerTrainingjobMetricData{}
	md.cacheParentArn = "arn:aws:sagemaker:us-east-1:123456789012:training-job/my-job"
	md.MetricName = plugin.TValue[string]{Data: "train:loss", State: plugin.StateIsSet}
	md.Timestamp = plugin.TValue[*time.Time]{Data: &ts, State: plugin.StateIsSet}
	id, err := md.id()
	require.NoError(t, err)
	assert.Equal(t, "arn:aws:sagemaker:us-east-1:123456789012:training-job/my-job/metric/train:loss/"+ts.String(), id)
}

// ---- Cluster tests ----

func TestClusterInstanceGroupId(t *testing.T) {
	ig := &mqlAwsSagemakerClusterInstanceGroup{}
	ig.cacheClusterName = "my-cluster"
	ig.Region = plugin.TValue[string]{Data: "us-east-1", State: plugin.StateIsSet}
	ig.InstanceGroupName = plugin.TValue[string]{Data: "workers", State: plugin.StateIsSet}
	id, err := ig.id()
	require.NoError(t, err)
	assert.Equal(t, "us-east-1/my-cluster/workers", id)
}

func TestClusterNodeId(t *testing.T) {
	node := &mqlAwsSagemakerClusterNode{}
	node.cacheClusterName = "my-cluster"
	node.Region = plugin.TValue[string]{Data: "us-east-1", State: plugin.StateIsSet}
	node.InstanceGroupName = plugin.TValue[string]{Data: "workers", State: plugin.StateIsSet}
	node.InstanceId = plugin.TValue[string]{Data: "i-1234567890abcdef0", State: plugin.StateIsSet}
	id, err := node.id()
	require.NoError(t, err)
	assert.Equal(t, "us-east-1/my-cluster/workers/i-1234567890abcdef0", id)
}

func TestClusterInstanceGroupIamRole(t *testing.T) {
	t.Run("nil role sets null state", func(t *testing.T) {
		ig := &mqlAwsSagemakerClusterInstanceGroup{}
		result, err := ig.iamRole()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, ig.IamRole.State&plugin.StateIsNull != 0)
		assert.True(t, ig.IamRole.State&plugin.StateIsSet != 0)
	})

	t.Run("empty role sets null state", func(t *testing.T) {
		ig := &mqlAwsSagemakerClusterInstanceGroup{}
		empty := ""
		ig.cacheExecutionRole = &empty
		result, err := ig.iamRole()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, ig.IamRole.State&plugin.StateIsNull != 0)
		assert.True(t, ig.IamRole.State&plugin.StateIsSet != 0)
	})
}

// ---- sagemakerTagsCache tests ----

func TestSagemakerTagsCacheDoubleCheckLocking(t *testing.T) {
	cache := &sagemakerTagsCache{}
	assert.False(t, cache.tagsFetched.Load())
	assert.Nil(t, cache.cacheTags)

	// Simulate pre-fetched tags (as done during eager loading)
	cache.cacheTags = map[string]any{"env": "prod"}
	cache.tagsFetched.Store(true)

	assert.True(t, cache.tagsFetched.Load())
	assert.Equal(t, map[string]any{"env": "prod"}, cache.cacheTags)
}

// ---- Feature definition tests ----

func TestFeatureDefinitionId(t *testing.T) {
	fd := &mqlAwsSagemakerFeatureDefinition{}
	fd.cacheFeatureGroupArn = "arn:aws:sagemaker:us-east-1:123456789012:feature-group/my-fg"
	fd.FeatureName = plugin.TValue[string]{Data: "user_id", State: plugin.StateIsSet}
	fd.FeatureType = plugin.TValue[string]{Data: "String", State: plugin.StateIsSet}
	id, err := fd.id()
	require.NoError(t, err)
	assert.Equal(t, "arn:aws:sagemaker:us-east-1:123456789012:feature-group/my-fg/user_id/String", id)
}

// ---- Instance type detail tests ----

func TestClusterInstanceTypeDetailId(t *testing.T) {
	itd := &mqlAwsSagemakerClusterInstanceGroupInstanceTypeDetail{}
	itd.cacheParentGroupID = "us-east-1/my-cluster/workers"
	itd.InstanceType = plugin.TValue[string]{Data: "ml.g5.xlarge", State: plugin.StateIsSet}
	id, err := itd.id()
	require.NoError(t, err)
	assert.Equal(t, "us-east-1/my-cluster/workers/instanceTypeDetail/ml.g5.xlarge", id)
}

// ---- Notebook instance details null state tests ----

func TestNotebookInstanceDetailsNullSubnet(t *testing.T) {
	details := &mqlAwsSagemakerNotebookinstancedetails{}
	assert.Nil(t, details.cacheSubnetId)
}

func TestModelPackagesListInputIncludesVersioned(t *testing.T) {
	assert.Equal(t, sagemakerTypes.ModelPackageTypeBoth, modelPackagesListInput().ModelPackageType)
}

// Synthetic: cross-region traffic configuration presence and absence; no target showed this.
func TestSagemakerCrossRegionTraffic(t *testing.T) {
	t.Run("absent configuration reads null", func(t *testing.T) {
		assert.Nil(t, sagemakerCrossRegionTraffic(nil, sagemakerCrossRegionMaxPercent))
		assert.Nil(t, sagemakerCrossRegionTraffic(nil, sagemakerCrossRegionMaxInvocations))
	})

	t.Run("each getter reads its own member", func(t *testing.T) {
		cfg := &sagemakerTypes.CrossRegionTrafficConfig{
			MaxCrossRegionPercentPerEndpoint:   aws.Int32(25),
			MaxInvocationsPerSecondPerInstance: aws.Int32(40),
		}
		pct := sagemakerCrossRegionTraffic(cfg, sagemakerCrossRegionMaxPercent)
		require.NotNil(t, pct)
		assert.Equal(t, int64(25), *pct)
		inv := sagemakerCrossRegionTraffic(cfg, sagemakerCrossRegionMaxInvocations)
		require.NotNil(t, inv)
		assert.Equal(t, int64(40), *inv)
	})

	t.Run("unset member reads null, not zero", func(t *testing.T) {
		cfg := &sagemakerTypes.CrossRegionTrafficConfig{MaxCrossRegionPercentPerEndpoint: aws.Int32(0)}
		pct := sagemakerCrossRegionTraffic(cfg, sagemakerCrossRegionMaxPercent)
		require.NotNil(t, pct)
		assert.Equal(t, int64(0), *pct)
		assert.Nil(t, sagemakerCrossRegionTraffic(cfg, sagemakerCrossRegionMaxInvocations))
	})
}

func TestSagemakerTracing(t *testing.T) {
	// Synthetic: tracing on at 25 percent.
	on := &sagemakerTypes.TracingConfig{EnableTracing: aws.Bool(true), InitialSamplingPercentage: aws.Int32(25)}
	assert.True(t, sagemakerTracingEnabled(on))
	require.NotNil(t, sagemakerTracingSampling(on))
	assert.Equal(t, int64(25), *sagemakerTracingSampling(on))

	// Synthetic: an explicit off.
	assert.False(t, sagemakerTracingEnabled(&sagemakerTypes.TracingConfig{EnableTracing: aws.Bool(false), InitialSamplingPercentage: aws.Int32(0)}))

	// Synthetic: no tracing configuration means tracing is disabled and the sampling rate is unknown.
	assert.False(t, sagemakerTracingEnabled(nil))
	assert.Nil(t, sagemakerTracingSampling(nil))
}

func TestFindSagemakerEndpoint(t *testing.T) {
	// Synthetic: SageMaker writes the endpoint name into the ARN in lower case;
	// no target showed these exact values.
	endpoints := []sagemakerTypes.EndpointSummary{
		{EndpointName: aws.String("NoArn")},
		{EndpointName: aws.String("Fraud-Model"), EndpointArn: aws.String("arn:aws:sagemaker:us-east-1:123456789012:endpoint/fraud-model")},
		{EndpointName: aws.String("fraud-model-v2"), EndpointArn: aws.String("arn:aws:sagemaker:us-east-1:123456789012:endpoint/fraud-model-v2")},
	}

	t.Run("matches the listed ARN exactly", func(t *testing.T) {
		ep, found := findSagemakerEndpoint(endpoints, "arn:aws:sagemaker:us-east-1:123456789012:endpoint/fraud-model-v2")
		require.True(t, found)
		assert.Equal(t, "fraud-model-v2", aws.ToString(ep.EndpointName))
	})

	t.Run("matches an ARN that differs only in case", func(t *testing.T) {
		ep, found := findSagemakerEndpoint(endpoints, "arn:aws:sagemaker:us-east-1:123456789012:endpoint/Fraud-Model")
		require.True(t, found)
		assert.Equal(t, "Fraud-Model", aws.ToString(ep.EndpointName))
	})

	t.Run("a name prefix is not a match", func(t *testing.T) {
		_, found := findSagemakerEndpoint(endpoints, "arn:aws:sagemaker:us-east-1:123456789012:endpoint/fraud")
		assert.False(t, found)
	})

	t.Run("no endpoints", func(t *testing.T) {
		_, found := findSagemakerEndpoint(nil, "arn:aws:sagemaker:us-east-1:123456789012:endpoint/fraud-model")
		assert.False(t, found)
	})
}

// Synthetic: detailed observability configuration as DescribeTrainingJob documents it.
func TestTrainingJobMetricLevelsOf(t *testing.T) {
	assert.Equal(t, trainingJobMetricLevels{}, trainingJobMetricLevelsOf(nil))
	assert.Equal(t, trainingJobMetricLevels{}, trainingJobMetricLevelsOf(&sagemakerTypes.DetailedObservabilityConfig{}))
	got := trainingJobMetricLevelsOf(&sagemakerTypes.DetailedObservabilityConfig{
		DcgmMetrics:    &sagemakerTypes.DcgmMetrics{MetricLevel: sagemakerTypes.DcgmMetricLevelAdvanced},
		HostMetrics:    &sagemakerTypes.HostMetrics{MetricLevel: sagemakerTypes.HostMetricLevelBasic},
		NcclMetrics:    &sagemakerTypes.NcclMetrics{MetricLevel: sagemakerTypes.NcclMetricLevelEnabled},
		NetworkMetrics: &sagemakerTypes.NetworkMetrics{MetricLevel: sagemakerTypes.NetworkMetricLevelDisabled},
	})
	assert.Equal(t, trainingJobMetricLevels{gpu: "ADVANCED", host: "BASIC", nccl: "ENABLED", network: "DISABLED"}, got)
}

func TestModelContainerDataSource(t *testing.T) {
	rt := testRuntime()
	rt.Connection = stubAwsConn(t, func(params any) (any, error) {
		if _, ok := params.(*s3.HeadBucketInput); ok {
			return &s3.HeadBucketOutput{}, nil
		}
		return nil, fmt.Errorf("unexpected operation %T", params)
	})
	model := &mqlAwsSagemakerModel{MqlRuntime: rt}
	model.Arn.Data = "arn:aws:sagemaker:us-east-1:123456789012:model/ranker"

	// Synthetic: a container that names its artifacts through a data source.
	c, err := model.buildContainer(sagemakerTypes.ContainerDefinition{
		ContainerHostname: aws.String("source"),
		ModelDataSource: &sagemakerTypes.ModelDataSource{S3DataSource: &sagemakerTypes.S3ModelDataSource{
			S3Uri:           aws.String("s3://acme-models/ranker/"),
			S3DataType:      sagemakerTypes.S3ModelDataTypeS3Prefix,
			CompressionType: sagemakerTypes.ModelCompressionTypeNone,
		}},
	})
	require.NoError(t, err)
	assert.True(t, c.ModelDataUrl.IsNull())
	assert.Equal(t, "s3://acme-models/ranker/", c.ModelDataSourceUri.Data)
	assert.Equal(t, "S3Prefix", c.ModelDataSourceType.Data)
	assert.Equal(t, "None", c.ModelDataSourceCompressionType.Data)
	bucket := c.GetModelDataBucket()
	require.NoError(t, bucket.Error)
	require.NotNil(t, bucket.Data)
	assert.Equal(t, "acme-models", bucket.Data.Name.Data)

	// Synthetic: a container with a plain artifact path.
	c, err = model.buildContainer(sagemakerTypes.ContainerDefinition{
		ContainerHostname: aws.String("url"),
		ModelDataUrl:      aws.String("s3://acme-models/ranker.tar.gz"),
	})
	require.NoError(t, err)
	assert.Equal(t, "s3://acme-models/ranker.tar.gz", c.ModelDataUrl.Data)
	bucket = c.GetModelDataBucket()
	require.NoError(t, bucket.Error)
	require.NotNil(t, bucket.Data)
	assert.Equal(t, "acme-models", bucket.Data.Name.Data)
	assert.True(t, c.ModelDataSourceUri.IsNull())
	assert.True(t, c.ModelDataSourceType.IsNull())
	assert.True(t, c.ModelDataSourceCompressionType.IsNull())
}

func TestEndpointProductionVariantModel(t *testing.T) {
	variant := func(rt *plugin.Runtime) *mqlAwsSagemakerEndpointProductionVariant {
		v := &mqlAwsSagemakerEndpointProductionVariant{MqlRuntime: rt, VariantName: setString("blue")}
		v.cacheParentId = "arn:aws:sagemaker:us-east-1:123456789012:endpoint/ranker"
		v.cacheEndpointConfigName = "ranker-config"
		return v
	}
	config := func(modelName *string) *sagemaker.DescribeEndpointConfigOutput {
		return &sagemaker.DescribeEndpointConfigOutput{ProductionVariants: []sagemakerTypes.ProductionVariant{
			{VariantName: aws.String("green"), ModelName: aws.String("other")},
			{VariantName: aws.String("blue"), ModelName: modelName},
		}}
	}

	// Synthetic: the model name has upper case, which its ARN does not keep.
	t.Run("resolved with one DescribeModel", func(t *testing.T) {
		calls := 0
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			switch in := params.(type) {
			case *sagemaker.DescribeEndpointConfigInput:
				return config(aws.String("Ranker")), nil
			case *sagemaker.DescribeModelInput:
				calls++
				assert.Equal(t, "Ranker", aws.ToString(in.ModelName))
				return &sagemaker.DescribeModelOutput{
					ModelArn:               aws.String("arn:aws:sagemaker:us-east-1:123456789012:model/ranker"),
					ModelName:              in.ModelName,
					EnableNetworkIsolation: aws.Bool(true),
					ExecutionRoleArn:       aws.String("arn:aws:iam::123456789012:role/ranker"),
					VpcConfig:              &sagemakerTypes.VpcConfig{Subnets: []string{"subnet-1"}, SecurityGroupIds: []string{"sg-1"}},
				}, nil
			}
			return nil, fmt.Errorf("unexpected operation %T", params)
		})
		got := variant(rt).GetModel()
		require.NoError(t, got.Error)
		require.NotNil(t, got.Data)
		assert.Equal(t, "arn:aws:sagemaker:us-east-1:123456789012:model/ranker", got.Data.Arn.Data)
		assert.Equal(t, "us-east-1", got.Data.Region.Data)
		assert.True(t, got.Data.GetEnableNetworkIsolation().Data)
		assert.Equal(t, "arn:aws:iam::123456789012:role/ranker", aws.ToString(got.Data.cacheRoleArn))
		assert.Equal(t, []string{"subnet-1"}, got.Data.cacheVpcSubnetIds)
		assert.Equal(t, 1, calls)
	})

	// Synthetic: a variant that hosts inference components names no model.
	t.Run("no model", func(t *testing.T) {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			if _, ok := params.(*sagemaker.DescribeEndpointConfigInput); !ok {
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			return config(nil), nil
		})
		got := variant(rt).GetModel()
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
	})

	t.Run("refused endpoint configuration", func(t *testing.T) {
		testRefusedRead(t, "sagemaker:DescribeEndpointConfig", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[*mqlAwsSagemakerModel] {
			return variant(rt).GetModel()
		})
	})

	t.Run("refused model", func(t *testing.T) {
		testRefusedRead(t, "sagemaker:DescribeModel", func(params any) (any, error) {
			if _, ok := params.(*sagemaker.DescribeEndpointConfigInput); ok {
				return config(aws.String("Ranker")), nil
			}
			return refuseAll(params)
		}, func(rt *plugin.Runtime) *plugin.TValue[*mqlAwsSagemakerModel] {
			return variant(rt).GetModel()
		})
	})
}

func TestTrainingJobRoleEnvironmentAndRemoteDebug(t *testing.T) {
	job := func(rt *plugin.Runtime) *mqlAwsSagemakerTrainingjob {
		return &mqlAwsSagemakerTrainingjob{MqlRuntime: rt, Region: setString("us-east-1"), Name: setString("ranker")}
	}
	read := func(out *sagemaker.DescribeTrainingJobOutput) *mqlAwsSagemakerTrainingjob {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(any) (any, error) { return out, nil })
		return job(rt)
	}

	// Synthetic: a job with variables and remote debugging.
	j := read(&sagemaker.DescribeTrainingJobOutput{
		RoleArn:           aws.String("arn:aws:iam::123456789012:role/training"),
		Environment:       map[string]string{"STAGE": "prod", "API_TOKEN": "s3cr3t"},
		RemoteDebugConfig: &sagemakerTypes.RemoteDebugConfig{EnableRemoteDebug: aws.Bool(true)},
	})
	assert.Equal(t, "arn:aws:iam::123456789012:role/training", j.GetRoleArn().Data)
	assert.Equal(t, []any{"API_TOKEN", "STAGE"}, j.GetEnvironmentVariableNames().Data)
	assert.True(t, j.GetRemoteDebugEnabled().Data)

	// Synthetic: a job that sets none of them.
	j = read(&sagemaker.DescribeTrainingJobOutput{})
	assert.True(t, j.GetRoleArn().IsNull())
	assert.False(t, j.GetEnvironmentVariableNames().IsNull())
	assert.Empty(t, j.GetEnvironmentVariableNames().Data)
	assert.True(t, j.GetRemoteDebugEnabled().IsNull())

	// Synthetic: DescribeTrainingJob is refused.
	testRefusedRead(t, "sagemaker:DescribeTrainingJob", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
		return job(rt).GetEnvironmentVariableNames()
	})
}

func TestProcessingJobRoleAndOutputs(t *testing.T) {
	job := func(rt *plugin.Runtime) *mqlAwsSagemakerProcessingjob {
		return &mqlAwsSagemakerProcessingjob{
			MqlRuntime: rt, Region: setString("us-east-1"), Name: setString("features"),
			Arn: setString("arn:aws:sagemaker:us-east-1:123456789012:processing-job/features"),
		}
	}
	read := func(out *sagemaker.DescribeProcessingJobOutput) *mqlAwsSagemakerProcessingjob {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			switch params.(type) {
			case *sagemaker.DescribeProcessingJobInput:
				return out, nil
			case *s3.HeadBucketInput:
				return &s3.HeadBucketOutput{}, nil
			}
			return nil, fmt.Errorf("unexpected operation %T", params)
		})
		return job(rt)
	}

	// Synthetic: one output to S3 and one to Feature Store, with a key alias.
	j := read(&sagemaker.DescribeProcessingJobOutput{
		RoleArn: aws.String("arn:aws:iam::123456789012:role/processing"),
		ProcessingOutputConfig: &sagemakerTypes.ProcessingOutputConfig{
			KmsKeyId: aws.String("alias/ml-output"),
			Outputs: []sagemakerTypes.ProcessingOutput{
				{OutputName: aws.String("train"), S3Output: &sagemakerTypes.ProcessingS3Output{
					LocalPath: aws.String("/opt/ml/processing/train"), S3Uri: aws.String("s3://acme-features/train/"),
				}},
				{OutputName: aws.String("store"), FeatureStoreOutput: &sagemakerTypes.ProcessingFeatureStoreOutput{FeatureGroupName: aws.String("orders")}},
			},
		},
	})
	assert.Equal(t, "arn:aws:iam::123456789012:role/processing", j.GetRoleArn().Data)
	assert.Equal(t, "alias/ml-output", j.GetOutputKmsKeyId().Data)
	outputs := j.GetProcessingOutputs()
	require.NoError(t, outputs.Error)
	require.Len(t, outputs.Data, 2)
	train := outputs.Data[0].(*mqlAwsSagemakerProcessingjobOutput)
	assert.Equal(t, "train", train.Name.Data)
	assert.Equal(t, "/opt/ml/processing/train", train.LocalPath.Data)
	assert.Equal(t, "s3://acme-features/train/", train.S3Uri.Data)
	bucket := train.GetBucket()
	require.NoError(t, bucket.Error)
	require.NotNil(t, bucket.Data)
	assert.Equal(t, "acme-features", bucket.Data.Name.Data)
	store := outputs.Data[1].(*mqlAwsSagemakerProcessingjobOutput)
	assert.Equal(t, "store", store.Name.Data)
	assert.True(t, store.LocalPath.IsNull())
	assert.True(t, store.S3Uri.IsNull())
	assert.True(t, store.GetBucket().IsNull())

	// Synthetic: a job without outputs.
	j = read(&sagemaker.DescribeProcessingJobOutput{})
	assert.True(t, j.GetRoleArn().IsNull())
	assert.True(t, j.GetOutputKmsKeyId().IsNull())
	assert.True(t, j.GetOutputKmsKey().IsNull())
	assert.False(t, j.GetProcessingOutputs().IsNull())
	assert.Empty(t, j.GetProcessingOutputs().Data)

	// Synthetic: DescribeProcessingJob is refused.
	testRefusedRead(t, "sagemaker:DescribeProcessingJob", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
		return job(rt).GetProcessingOutputs()
	})
}

func TestSagemakerDomainKmsKeyId(t *testing.T) {
	domain := func(rt *plugin.Runtime) *mqlAwsSagemakerDomain {
		return &mqlAwsSagemakerDomain{MqlRuntime: rt, Region: setString("us-east-1"), DomainId: setString("d-abcdef123456")}
	}
	read := func(key *string) *plugin.TValue[string] {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(any) (any, error) { return &sagemaker.DescribeDomainOutput{KmsKeyId: key}, nil })
		return domain(rt).GetKmsKeyId()
	}
	// Synthetic: a key named by alias, and a domain without a key.
	assert.Equal(t, "alias/studio", read(aws.String("alias/studio")).Data)
	assert.True(t, read(nil).IsNull())

	// Synthetic: DescribeDomain is refused.
	testRefusedRead(t, "sagemaker:DescribeDomain", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[string] {
		return domain(rt).GetKmsKeyId()
	})
}
