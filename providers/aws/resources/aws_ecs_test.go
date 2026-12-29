// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	ecsservice "github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/utils/syncx"
)

func TestValidateAndParseARN(t *testing.T) {
	tests := []struct {
		name            string
		arn             string
		expectedService string
		wantErr         bool
	}{
		{
			name:            "valid ecs arn",
			arn:             "arn:aws:ecs:us-east-1:123456789012:cluster/my-cluster",
			expectedService: "ecs",
			wantErr:         false,
		},
		{
			name:            "sts arn instead of ecs arn",
			arn:             "arn:aws:sts::162854405951", // bug #6370
			expectedService: "ecs",
			wantErr:         true,
		},
		{
			name:            "invalid arn format - too short",
			arn:             "arn:aws:ecs",
			expectedService: "ecs",
			wantErr:         true,
		},
		{
			name:            "not an arn",
			arn:             "my-cluster",
			expectedService: "ecs",
			wantErr:         true,
		},
		{
			name:            "wrong service",
			arn:             "arn:aws:s3:::my-bucket",
			expectedService: "ecs",
			wantErr:         true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := validateAndParseARN(tt.arn, tt.expectedService)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.NotNil(t, got)
				require.Equal(t, tt.expectedService, got.Service)
			}
		})
	}
}

// The account used for verification had no GPU container instances or GPU
// task definitions, so these cases are synthetic, shaped after the ECS API
// reference for sharingStrategy and gpuDevices.

func TestEcsGpuSharingArgs(t *testing.T) {
	// Synthetic: a container with exclusive GPUs (or none) has no strategy.
	args := ecsGpuSharingArgs(nil)
	require.Len(t, args, 3)
	for name, v := range args {
		require.Nil(t, v.Value, name)
	}

	// Synthetic: NVIDIA MPS with a memory allocation and a compute cap.
	args = ecsGpuSharingArgs(&ecstypes.SharingStrategyMemberNvidiaMps{Value: ecstypes.NvidiaMpsAllocation{
		Memory:            aws.Int32(4096),
		MaxComputePercent: aws.Int32(50),
	}})
	require.Equal(t, "NVIDIA_MPS", args["gpuSharingStrategy"].Value)
	require.Equal(t, int64(4096), args["gpuSharingMemoryInMiB"].Value)
	require.Equal(t, int64(50), args["gpuSharingMaxComputePercent"].Value)

	// Synthetic: no compute cap set reads null, not 0 percent.
	args = ecsGpuSharingArgs(&ecstypes.SharingStrategyMemberNvidiaMps{Value: ecstypes.NvidiaMpsAllocation{
		Memory: aws.Int32(2048),
	}})
	require.Equal(t, int64(2048), args["gpuSharingMemoryInMiB"].Value)
	require.Nil(t, args["gpuSharingMaxComputePercent"].Value)
}

func TestEcsGpuRequirementSharing(t *testing.T) {
	mps := &ecstypes.SharingStrategyMemberNvidiaMps{Value: ecstypes.NvidiaMpsAllocation{Memory: aws.Int32(1024)}}
	// Synthetic: the sharing strategy sits on the GPU requirement, next to others.
	got := ecsGpuRequirementSharing([]ecstypes.ResourceRequirement{
		{Type: ecstypes.ResourceTypeInferenceAccelerator, Value: aws.String("device_1")},
		{Type: ecstypes.ResourceTypeGpu, SharingStrategy: mps},
	})
	require.Same(t, mps, got)

	// Synthetic: a GPU count without a strategy means exclusive GPUs.
	require.Nil(t, ecsGpuRequirementSharing([]ecstypes.ResourceRequirement{
		{Type: ecstypes.ResourceTypeGpu, Value: aws.String("1")},
	}))
	require.Nil(t, ecsGpuRequirementSharing(nil))
}

func TestEcsGpuDevices(t *testing.T) {
	// Synthetic: one GPU shared by two MPS containers and one idle GPU whose
	// memory counters were not reported.
	got := ecsGpuDevices([]ecstypes.GpuDevice{
		{
			GpuId:                aws.String("GPU-aaaa"),
			SharingMode:          ecstypes.GpuSharingModeNvidiaMps,
			ContainerCount:       aws.Int32(2),
			TotalMemoryInMiB:     aws.Int32(23028),
			RemainingMemoryInMiB: aws.Int32(15028),
		},
		{GpuId: aws.String("GPU-bbbb"), SharingMode: ecstypes.GpuSharingModeIdle},
	})
	require.Equal(t, []any{
		map[string]any{
			"gpuId":                "GPU-aaaa",
			"sharingMode":          "NVIDIA_MPS",
			"containerCount":       int64(2),
			"totalMemoryInMiB":     int64(23028),
			"remainingMemoryInMiB": int64(15028),
		},
		map[string]any{
			"gpuId":                "GPU-bbbb",
			"sharingMode":          "IDLE",
			"containerCount":       nil,
			"totalMemoryInMiB":     nil,
			"remainingMemoryInMiB": nil,
		},
	}, got)

	// Synthetic: an instance without GPU sharing support reports an empty list.
	require.Equal(t, []any{}, ecsGpuDevices(nil))
}

func TestEcsTaskDefinitionIsolationMode(t *testing.T) {
	// Synthetic: no live task definition with trusted execution was available.
	td := &mqlAwsEcsTaskDefinition{}
	td.fetched = true
	td.cachedTD = &ecstypes.TaskDefinition{
		TrustedExecutionConfiguration: &ecstypes.TrustedExecutionConfiguration{IsolationMode: ecstypes.IsolationModeConfidentialSandbox},
	}
	mode, err := td.isolationMode()
	require.NoError(t, err)
	require.Equal(t, "CONFIDENTIAL_SANDBOX", mode)

	// Synthetic: a definition without the configuration reports null, not SHARED.
	plain := &mqlAwsEcsTaskDefinition{}
	plain.fetched = true
	plain.cachedTD = &ecstypes.TaskDefinition{}
	_, err = plain.isolationMode()
	require.NoError(t, err)
	require.True(t, plain.IsolationMode.IsNull())
}

func TestEcsContainerTaskArn(t *testing.T) {
	got, err := ecsContainerTaskArn("arn:aws:ecs:us-east-1:123456789012:container/web/0123456789abcdef0123456789abcdef/1a2b3c4d-1111-2222-3333-444455556666")
	require.NoError(t, err)
	assert.Equal(t, "arn:aws:ecs:us-east-1:123456789012:task/web/0123456789abcdef0123456789abcdef", got)

	got, err = ecsContainerTaskArn("arn:aws-us-gov:ecs:us-gov-west-1:123456789012:container/batch/abc/def")
	require.NoError(t, err)
	assert.Equal(t, "arn:aws-us-gov:ecs:us-gov-west-1:123456789012:task/batch/abc", got)

	// The old format carries neither cluster nor task.
	_, err = ecsContainerTaskArn("arn:aws:ecs:us-east-1:123456789012:container/1a2b3c4d-1111-2222-3333-444455556666")
	assert.Error(t, err)
	_, err = ecsContainerTaskArn("arn:aws:s3:::bucket")
	assert.Error(t, err)
}

// Regression: aws.ecs.instance had no init, so `aws.ecs.instance.tags` on any
// asset that is not an ECS container instance (an account, a bucket, an EC2
// instance...) created an empty resource whose fields were never set, and the
// runtime logged "provider returned no data and no error" for every asset.
// Resolving it outside a container instance asset must fail with an error,
// like every other ARN-keyed resource.
func TestInitAwsEcsInstanceWithoutArn(t *testing.T) {
	for _, platform := range []string{connection.PlatformEcsInstance, "aws-account", "aws-s3-bucket", ""} {
		t.Run(platform, func(t *testing.T) {
			// Synthetic: an asset with no ARN of its own, or one that is not
			// an ECS container instance.
			runtime := testAwsIdentifierRuntime(platform, "asset", []string{"//platformid.api.mondoo.app/runtime/aws/accounts/123456789012"})
			runtime.Resources = &syncx.Map[plugin.Resource]{}
			res, err := NewResource(runtime, ResourceAwsEcsInstance, map[string]*llx.RawData{})
			require.Error(t, err)
			assert.ErrorContains(t, err, "arn required")
			assert.Nil(t, res)
		})
	}
}

func TestEcsContainerInstanceCluster(t *testing.T) {
	cases := map[string]string{
		"arn:aws:ecs:us-west-2:123456789012:container-instance/prod/0a1b2c3d4e5f60718293a4b5c6d7e8f9": "prod",
		"arn:aws:ecs:us-west-2:123456789012:container-instance/0a1b2c3d-1111-2222-3333-444455556666":  "",
		"arn:aws:ecs:us-west-2:123456789012:cluster/prod":                                             "",
	}
	for in, want := range cases {
		parsed, err := arn.Parse(in)
		require.NoError(t, err)
		assert.Equal(t, want, ecsContainerInstanceCluster(parsed), in)
	}
}

// Every non-computed field must be set, including for an instance without
// tags or an EC2 id, so no field reports "no data and no error".
func TestEcsContainerInstanceArgs(t *testing.T) {
	// Synthetic: an external (non-EC2) instance with no tags.
	args, err := ecsContainerInstanceArgs(ecstypes.ContainerInstance{
		ContainerInstanceArn: aws.String("arn:aws:ecs:us-west-2:123456789012:container-instance/prod/0a1b2c3d4e5f60718293a4b5c6d7e8f9"),
		Ec2InstanceId:        aws.String("mi-0123456789abcdef0"),
	}, "us-west-2")
	require.NoError(t, err)

	for _, field := range []string{"arn", "agentConnected", "id", "capacityProvider", "region", "status", "statusReason", "healthStatus", "runningTasksCount", "pendingTasksCount", "registeredAt", "versionInfo", "attributes", "tags", "version", "gpuDevices"} {
		assert.Contains(t, args, field)
	}
	assert.Equal(t, map[string]any{}, args["tags"].Value)
	assert.Equal(t, "us-west-2", args["region"].Value)

	args, err = ecsContainerInstanceArgs(ecstypes.ContainerInstance{
		ContainerInstanceArn: aws.String("arn:aws:ecs:us-west-2:123456789012:container-instance/prod/0a1b2c3d4e5f60718293a4b5c6d7e8f9"),
		Tags:                 []ecstypes.Tag{{Key: aws.String("Owner"), Value: aws.String("team-a")}},
	}, "us-west-2")
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"Owner": "team-a"}, args["tags"].Value)
}

// ec2Instance is computed: when the args pre-set it, the runtime returned that
// value (an aws.ec2.instance built with only its ARN, every other field unset)
// and never resolved the instance.
func TestEcsContainerInstanceArgsLeaveEc2InstanceComputed(t *testing.T) {
	args, err := ecsContainerInstanceArgs(ecstypes.ContainerInstance{
		ContainerInstanceArn: aws.String("arn:aws:ecs:us-west-2:123456789012:container-instance/prod/0a1b2c3d4e5f60718293a4b5c6d7e8f9"),
		Ec2InstanceId:        aws.String("i-0123456789abcdef0"),
	}, "us-west-2")
	require.NoError(t, err)
	assert.NotContains(t, args, "ec2Instance")
}

// External (ECS Anywhere) instances register with an mi- id and have no EC2
// instance, so ec2Instance is null without an API call.
func TestEcsInstanceEc2InstanceExternal(t *testing.T) {
	inst := &mqlAwsEcsInstance{
		Id:     plugin.TValue[string]{Data: "mi-0123456789abcdef0", State: plugin.StateIsSet},
		Region: plugin.TValue[string]{Data: "us-west-2", State: plugin.StateIsSet},
	}
	res, err := inst.ec2Instance()
	require.NoError(t, err)
	assert.Nil(t, res)
	assert.True(t, inst.Ec2Instance.IsNull())
}

// fakeEcsDescriber answers DescribeContainerInstances per cluster: an error,
// the instance, or nothing.
type fakeEcsDescriber struct {
	errs  map[string]error
	holds string
	calls []string
}

func (f *fakeEcsDescriber) DescribeContainerInstances(_ context.Context, in *ecsservice.DescribeContainerInstancesInput, _ ...func(*ecsservice.Options)) (*ecsservice.DescribeContainerInstancesOutput, error) {
	c := *in.Cluster
	f.calls = append(f.calls, c)
	if err := f.errs[c]; err != nil {
		return nil, err
	}
	out := &ecsservice.DescribeContainerInstancesOutput{}
	if c == f.holds {
		out.ContainerInstances = []ecstypes.ContainerInstance{{ContainerInstanceArn: aws.String(in.ContainerInstances[0])}}
	}
	return out, nil
}

func TestFindEcsContainerInstanceSkipsFailingClusters(t *testing.T) {
	ctx := context.Background()
	const arn = "arn:aws:ecs:us-west-2:123456789012:container-instance/0123abcd"
	throttled := errors.New("throttled")

	t.Run("searching skips a failing cluster", func(t *testing.T) {
		f := &fakeEcsDescriber{errs: map[string]error{"a": throttled}, holds: "b"}
		ci, err := findEcsContainerInstance(ctx, f, []string{"a", "b"}, arn, true)
		require.NoError(t, err)
		assert.Equal(t, arn, *ci.ContainerInstanceArn)
		assert.Equal(t, []string{"a", "b"}, f.calls)
	})
	t.Run("searching reports the error when no cluster has it", func(t *testing.T) {
		f := &fakeEcsDescriber{errs: map[string]error{"a": throttled}}
		_, err := findEcsContainerInstance(ctx, f, []string{"a", "b"}, arn, true)
		require.ErrorIs(t, err, throttled)
	})
	t.Run("searching and absent everywhere is not found", func(t *testing.T) {
		_, err := findEcsContainerInstance(ctx, &fakeEcsDescriber{}, []string{"a", "b"}, arn, true)
		require.ErrorContains(t, err, "not found")
	})
	t.Run("a named cluster's error is returned", func(t *testing.T) {
		f := &fakeEcsDescriber{errs: map[string]error{"a": throttled}}
		_, err := findEcsContainerInstance(ctx, f, []string{"a"}, arn, false)
		require.ErrorIs(t, err, throttled)
	})
}

// Synthetic: Managed Instances storage as DescribeCapacityProviders documents it.
func TestEcsManagedInstancesStorage(t *testing.T) {
	empty := ecsManagedInstancesStorage(nil)
	assert.Nil(t, empty.VolumeType)
	assert.Nil(t, empty.Iops)
	assert.Nil(t, ecsManagedInstancesStorage(&ecstypes.ManagedInstancesProvider{}).StorageSizeGiB)
	assert.Nil(t, ecsManagedInstancesStorage(&ecstypes.ManagedInstancesProvider{InstanceLaunchTemplate: &ecstypes.InstanceLaunchTemplate{}}).ThroughputMiBps)

	got := ecsManagedInstancesStorage(&ecstypes.ManagedInstancesProvider{InstanceLaunchTemplate: &ecstypes.InstanceLaunchTemplate{
		StorageConfiguration: &ecstypes.ManagedInstancesStorageConfiguration{
			VolumeType:      aws.String("io2"),
			StorageSizeGiB:  aws.Int32(120),
			Iops:            aws.Int32(6000),
			ThroughputMiBps: aws.Int32(500),
		},
	}})
	assert.Equal(t, "io2", aws.ToString(got.VolumeType))
	assert.Equal(t, int32(120), aws.ToInt32(got.StorageSizeGiB))
	assert.Equal(t, int32(6000), aws.ToInt32(got.Iops))
	assert.Equal(t, int32(500), aws.ToInt32(got.ThroughputMiBps))
}

func TestEcsExecEncryptionNeedsADestination(t *testing.T) {
	// Synthetic: AWS sends both encryption flags as false whether or not the
	// destination they belong to is configured.
	read := func(log *ecstypes.ExecuteCommandLogConfiguration) *mqlAwsEcsClusterExecuteCommandConfiguration {
		res, err := newMqlEcsExecuteCommandConfiguration(testRuntime(),
			"arn:aws:ecs:us-east-1:123456789012:cluster/web", "us-east-1", "123456789012",
			&ecstypes.ClusterConfiguration{ExecuteCommandConfiguration: &ecstypes.ExecuteCommandConfiguration{LogConfiguration: log}})
		require.NoError(t, err)
		return res.(*mqlAwsEcsClusterExecuteCommandConfiguration)
	}

	none := read(nil)
	assert.True(t, none.CloudWatchEncryptionEnabled.IsNull())
	assert.True(t, none.S3EncryptionEnabled.IsNull())

	logs := read(&ecstypes.ExecuteCommandLogConfiguration{CloudWatchLogGroupName: aws.String("exec")})
	assert.False(t, logs.CloudWatchEncryptionEnabled.IsNull())
	assert.False(t, logs.CloudWatchEncryptionEnabled.Data)
	assert.True(t, logs.S3EncryptionEnabled.IsNull())

	bucket := read(&ecstypes.ExecuteCommandLogConfiguration{S3BucketName: aws.String("exec"), S3EncryptionEnabled: true})
	assert.True(t, bucket.CloudWatchEncryptionEnabled.IsNull())
	assert.False(t, bucket.S3EncryptionEnabled.IsNull())
	assert.True(t, bucket.S3EncryptionEnabled.Data)
}

func TestEcsTaskSetIds(t *testing.T) {
	// Synthetic: made-up IDs in the form `ecs-svc/<digits>` that DescribeServices
	// returned for the one task set measured in eu-west-3 on 2026-12-25; entries
	// without an ID were not seen on a target.
	t.Run("a service without task sets yields no IDs", func(t *testing.T) {
		assert.Empty(t, ecsTaskSetIds(nil))
	})

	t.Run("IDs are returned in order and entries without one are skipped", func(t *testing.T) {
		ids := ecsTaskSetIds([]ecstypes.TaskSet{
			{Id: aws.String("ecs-svc/1111111111111111111")},
			{},
			{Id: aws.String("")},
			{Id: aws.String("ecs-svc/2222222222222222222")},
		})
		assert.Equal(t, []string{"ecs-svc/1111111111111111111", "ecs-svc/2222222222222222222"}, ids)
	})
}
