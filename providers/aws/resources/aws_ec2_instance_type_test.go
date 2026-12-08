// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// fakeDescriber records every DescribeInstanceTypes request and answers from a
// fixed catalog. Like the real API, a request naming a type outside the
// catalog fails as a whole.
type fakeDescriber struct {
	mu      sync.Mutex
	catalog map[string]bool
	calls   [][]string
	err     error
}

func (f *fakeDescriber) describe(_ context.Context, _ string, names []string) ([]ec2types.InstanceTypeInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string(nil), names...))
	if f.err != nil {
		return nil, f.err
	}
	res := []ec2types.InstanceTypeInfo{}
	for _, n := range names {
		if !f.catalog[n] {
			return nil, fmt.Errorf("InvalidInstanceType: The following supplied instance types do not exist: [%s]", n)
		}
		res = append(res, ec2types.InstanceTypeInfo{InstanceType: ec2types.InstanceType(n)})
	}
	return res, nil
}

func TestInstanceTypeInfoCache_BatchesNotedTypesPerRegion(t *testing.T) {
	// Synthetic: three instances in one region with two types, one in another.
	f := &fakeDescriber{catalog: map[string]bool{"p5.48xlarge": true, "t3.micro": true, "trn1.32xlarge": true}}
	var c instanceTypeInfoCache
	c.note("us-east-1", "t3.micro")
	c.note("us-east-1", "p5.48xlarge")
	c.note("us-east-1", "t3.micro")
	c.note("us-west-2", "trn1.32xlarge")
	c.note("us-east-1", "")

	info, err := c.lookup(context.Background(), "us-east-1", "t3.micro", f.describe)
	require.NoError(t, err)
	require.NotNil(t, info)
	assert.Equal(t, ec2types.InstanceType("t3.micro"), info.InstanceType)

	info, err = c.lookup(context.Background(), "us-east-1", "p5.48xlarge", f.describe)
	require.NoError(t, err)
	assert.Equal(t, ec2types.InstanceType("p5.48xlarge"), info.InstanceType)

	// One request for the region, carrying both noted types, the asked one first.
	require.Len(t, f.calls, 1)
	assert.Equal(t, []string{"t3.micro", "p5.48xlarge"}, f.calls[0])

	// The other region's type is not in that batch and needs its own request.
	info, err = c.lookup(context.Background(), "us-west-2", "trn1.32xlarge", f.describe)
	require.NoError(t, err)
	assert.Equal(t, ec2types.InstanceType("trn1.32xlarge"), info.InstanceType)
	require.Len(t, f.calls, 2)
	assert.Equal(t, []string{"trn1.32xlarge"}, f.calls[1])
}

func TestInstanceTypeInfoCache_ConcurrentLookupsShareOneRequest(t *testing.T) {
	// Synthetic: many instances of the same type resolved in parallel.
	f := &fakeDescriber{catalog: map[string]bool{"g6.xlarge": true}}
	var c instanceTypeInfoCache
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			info, err := c.lookup(context.Background(), "us-east-1", "g6.xlarge", f.describe)
			assert.NoError(t, err)
			assert.NotNil(t, info)
		})
	}
	wg.Wait()
	assert.Len(t, f.calls, 1)
}

func TestInstanceTypeInfoCache_UnknownTypeInBatchFallsBack(t *testing.T) {
	// Measured: DescribeInstanceTypes in us-east-1, 2026-12-08, rejects a whole
	// request with InvalidInstanceType when one name (trn2.48xlarge) is not
	// offered there.
	f := &fakeDescriber{catalog: map[string]bool{"t3.micro": true}}
	var c instanceTypeInfoCache
	c.note("us-east-1", "trn2.48xlarge")

	info, err := c.lookup(context.Background(), "us-east-1", "t3.micro", f.describe)
	require.NoError(t, err)
	require.NotNil(t, info)
	require.Len(t, f.calls, 2)
	assert.Equal(t, []string{"t3.micro", "trn2.48xlarge"}, f.calls[0])
	assert.Equal(t, []string{"t3.micro"}, f.calls[1])

	// The unknown type stayed pending; asked for alone it fails as the API does.
	_, err = c.lookup(context.Background(), "us-east-1", "trn2.48xlarge", f.describe)
	assert.Error(t, err)
}

func TestInstanceTypeInfoCache_MissingTypeIsCachedAsNil(t *testing.T) {
	// Synthetic: the API answers without the asked-for type.
	calls := 0
	describe := func(context.Context, string, []string) ([]ec2types.InstanceTypeInfo, error) {
		calls++
		return nil, nil
	}
	var c instanceTypeInfoCache
	for range 3 {
		info, err := c.lookup(context.Background(), "us-east-1", "x1.huge", describe)
		require.NoError(t, err)
		assert.Nil(t, info)
	}
	assert.Equal(t, 1, calls)
}

func TestInstanceTypeInfoCache_ErrorIsNotCached(t *testing.T) {
	// Synthetic: a failed request is retried by the next lookup.
	f := &fakeDescriber{catalog: map[string]bool{"t3.micro": true}, err: errors.New("throttled")}
	var c instanceTypeInfoCache
	_, err := c.lookup(context.Background(), "us-east-1", "t3.micro", f.describe)
	require.Error(t, err)

	f.err = nil
	info, err := c.lookup(context.Background(), "us-east-1", "t3.micro", f.describe)
	require.NoError(t, err)
	assert.NotNil(t, info)
	assert.Len(t, f.calls, 2)
}

func TestInstanceTypeInfoCache_EmptyNameMakesNoRequest(t *testing.T) {
	// Synthetic: an instance or reservation without a type.
	f := &fakeDescriber{}
	var c instanceTypeInfoCache
	info, err := c.lookup(context.Background(), "us-east-1", "", f.describe)
	require.NoError(t, err)
	assert.Nil(t, info)
	assert.Empty(t, f.calls)
}

func TestPendingBatch(t *testing.T) {
	// Synthetic: more pending types than one request accepts.
	pending := map[string]struct{}{}
	for i := range 150 {
		pending[fmt.Sprintf("type%03d", i)] = struct{}{}
	}
	batch := pendingBatch(pending, "type149", maxInstanceTypesPerDescribe)
	assert.Len(t, batch, 100)
	assert.Equal(t, "type149", batch[0])
	assert.Equal(t, "type000", batch[1])
	assert.NotContains(t, batch[1:], "type149")
}

// Measured: aws ec2 describe-instance-types, us-east-1, 2026-12-08.
var (
	measuredP5 = ec2types.InstanceTypeInfo{
		InstanceType: "p5.48xlarge",
		Hypervisor:   "nitro",
		BareMetal:    aws.Bool(false),
		VCpuInfo:     &ec2types.VCpuInfo{DefaultVCpus: aws.Int32(192)},
		MemoryInfo:   &ec2types.MemoryInfo{SizeInMiB: aws.Int64(2097152)},
		NetworkInfo:  &ec2types.NetworkInfo{EncryptionInTransitSupported: aws.Bool(true)},
		GpuInfo: &ec2types.GpuInfo{
			Gpus: []ec2types.GpuDeviceInfo{{
				Name: aws.String("H100"), Manufacturer: aws.String("NVIDIA"), Count: aws.Int32(8),
				LogicalGpuCount: aws.Int32(8), GpuPartitionSize: aws.Float64(1.0),
				Workloads:  []string{"ml-ai"},
				MemoryInfo: &ec2types.GpuDeviceMemoryInfo{SizeInMiB: aws.Int32(81920)},
			}},
			TotalGpuMemoryInMiB: aws.Int32(655360),
		},
		NitroEnclavesSupport: "supported",
	}
	measuredTrn1 = ec2types.InstanceTypeInfo{
		InstanceType: "trn1.32xlarge",
		Hypervisor:   "nitro",
		NeuronInfo: &ec2types.NeuronInfo{
			NeuronDevices: []ec2types.NeuronDeviceInfo{{
				Name: aws.String("Trainium"), Count: aws.Int32(16),
				CoreInfo:   &ec2types.NeuronDeviceCoreInfo{Count: aws.Int32(2), Version: aws.Int32(2)},
				MemoryInfo: &ec2types.NeuronDeviceMemoryInfo{SizeInMiB: aws.Int32(32768)},
			}},
			TotalNeuronDeviceMemoryInMiB: aws.Int32(524288),
		},
		NitroEnclavesSupport: "unsupported",
	}
	// inf2 reports its Inferentia2 devices twice: as Neuron devices and as
	// inference accelerators.
	measuredInf2 = ec2types.InstanceTypeInfo{
		InstanceType: "inf2.48xlarge",
		NeuronInfo: &ec2types.NeuronInfo{
			NeuronDevices: []ec2types.NeuronDeviceInfo{{
				Name: aws.String("Inferentia2"), Count: aws.Int32(12),
				CoreInfo:   &ec2types.NeuronDeviceCoreInfo{Count: aws.Int32(2), Version: aws.Int32(2)},
				MemoryInfo: &ec2types.NeuronDeviceMemoryInfo{SizeInMiB: aws.Int32(32768)},
			}},
			TotalNeuronDeviceMemoryInMiB: aws.Int32(393216),
		},
		InferenceAcceleratorInfo: &ec2types.InferenceAcceleratorInfo{
			Accelerators: []ec2types.InferenceDeviceInfo{{
				Name: aws.String("Inferentia2"), Manufacturer: aws.String("AWS"), Count: aws.Int32(12),
				MemoryInfo: &ec2types.InferenceDeviceMemoryInfo{SizeInMiB: aws.Int32(32768)},
			}},
			TotalInferenceMemoryInMiB: aws.Int32(393216),
		},
	}
	measuredT3Micro = ec2types.InstanceTypeInfo{
		InstanceType:         "t3.micro",
		Hypervisor:           "nitro",
		VCpuInfo:             &ec2types.VCpuInfo{DefaultVCpus: aws.Int32(2)},
		MemoryInfo:           &ec2types.MemoryInfo{SizeInMiB: aws.Int64(1024)},
		NetworkInfo:          &ec2types.NetworkInfo{EncryptionInTransitSupported: aws.Bool(false)},
		NitroEnclavesSupport: "unsupported",
	}
)

func TestInstanceTypeAccelerators(t *testing.T) {
	t.Run("gpu", func(t *testing.T) {
		accs := instanceTypeAccelerators(measuredP5)
		require.Len(t, accs, 1)
		a := accs[0]
		assert.Equal(t, "gpu", a.kind)
		assert.Equal(t, "NVIDIA", *a.manufacturer)
		assert.Equal(t, "H100", *a.name)
		assert.Equal(t, int32(8), *a.count)
		assert.Equal(t, int32(81920), *a.memorySizeInMiB)
		assert.Equal(t, int32(8), *a.logicalGpuCount)
		assert.Equal(t, 1.0, *a.gpuPartitionSize)
		assert.Equal(t, []string{"ml-ai"}, a.workloads)
		assert.Nil(t, a.coreCount)
	})

	t.Run("trainium", func(t *testing.T) {
		accs := instanceTypeAccelerators(measuredTrn1)
		require.Len(t, accs, 1)
		a := accs[0]
		assert.Equal(t, "neuron", a.kind)
		assert.Equal(t, "AWS", *a.manufacturer)
		assert.Equal(t, "Trainium", *a.name)
		assert.Equal(t, int32(16), *a.count)
		assert.Equal(t, int32(2), *a.coreCount)
		assert.Equal(t, int32(2), *a.coreVersion)
		assert.Equal(t, int32(32768), *a.memorySizeInMiB)
		assert.Nil(t, a.logicalGpuCount)
	})

	t.Run("inferentia listed once", func(t *testing.T) {
		accs := instanceTypeAccelerators(measuredInf2)
		require.Len(t, accs, 1)
		assert.Equal(t, "neuron", accs[0].kind)
		assert.Equal(t, "Inferentia2", *accs[0].name)
	})

	t.Run("no accelerators", func(t *testing.T) {
		assert.Empty(t, instanceTypeAccelerators(measuredT3Micro))
	})

	t.Run("other kinds", func(t *testing.T) {
		// Synthetic: an Elastic Inference, FPGA and media accelerator on one
		// type; no measured type carries all three.
		info := ec2types.InstanceTypeInfo{
			InferenceAcceleratorInfo: &ec2types.InferenceAcceleratorInfo{Accelerators: []ec2types.InferenceDeviceInfo{
				{Name: aws.String("eia2"), Manufacturer: aws.String("AWS"), Count: aws.Int32(1)},
			}},
			FpgaInfo: &ec2types.FpgaInfo{Fpgas: []ec2types.FpgaDeviceInfo{
				{Name: aws.String("Virtex UltraScale (VU9P)"), Manufacturer: aws.String("Xilinx"), Count: aws.Int32(1),
					MemoryInfo: &ec2types.FpgaDeviceMemoryInfo{SizeInMiB: aws.Int32(65536)}},
			}},
			MediaAcceleratorInfo: &ec2types.MediaAcceleratorInfo{Accelerators: []ec2types.MediaDeviceInfo{
				{Name: aws.String("U30"), Manufacturer: aws.String("Xilinx"), Count: aws.Int32(2)},
			}},
		}
		accs := instanceTypeAccelerators(info)
		require.Len(t, accs, 3)
		assert.Equal(t, []string{"inference", "fpga", "media"}, []string{accs[0].kind, accs[1].kind, accs[2].kind})
		assert.Equal(t, int32(65536), *accs[1].memorySizeInMiB)
		assert.Nil(t, accs[2].memorySizeInMiB)
	})

	t.Run("device without memory or core info", func(t *testing.T) {
		// Synthetic: optional sub-records absent.
		info := ec2types.InstanceTypeInfo{NeuronInfo: &ec2types.NeuronInfo{NeuronDevices: []ec2types.NeuronDeviceInfo{
			{Name: aws.String("Trainium2")},
		}}}
		accs := instanceTypeAccelerators(info)
		require.Len(t, accs, 1)
		assert.Nil(t, accs[0].count)
		assert.Nil(t, accs[0].coreCount)
		assert.Nil(t, accs[0].memorySizeInMiB)
	})
}

func TestAcceleratorCounts(t *testing.T) {
	gpus, devs, cores := acceleratorCounts(instanceTypeAccelerators(measuredP5))
	assert.Equal(t, [3]int64{8, 0, 0}, [3]int64{gpus, devs, cores})

	gpus, devs, cores = acceleratorCounts(instanceTypeAccelerators(measuredTrn1))
	assert.Equal(t, [3]int64{0, 16, 32}, [3]int64{gpus, devs, cores})

	// The duplicate inference record of inf2 must not count twice.
	gpus, devs, cores = acceleratorCounts(instanceTypeAccelerators(measuredInf2))
	assert.Equal(t, [3]int64{0, 12, 24}, [3]int64{gpus, devs, cores})

	// Synthetic: two GPU models, one without a count.
	two := ec2types.InstanceTypeInfo{GpuInfo: &ec2types.GpuInfo{Gpus: []ec2types.GpuDeviceInfo{
		{Name: aws.String("A"), Count: aws.Int32(2)},
		{Name: aws.String("B")},
	}}}
	gpus, _, _ = acceleratorCounts(instanceTypeAccelerators(two))
	assert.Equal(t, int64(2), gpus)
}

func TestSupportedEnum(t *testing.T) {
	assert.Equal(t, true, supportedEnum(ec2types.NitroEnclavesSupport("supported")).Value)
	assert.Equal(t, false, supportedEnum(ec2types.NitroEnclavesSupport("unsupported")).Value)
	assert.Equal(t, llx.NilData, supportedEnum(ec2types.NitroEnclavesSupport("")))
}

func TestInstanceTypeArgs(t *testing.T) {
	t.Run("gpu type", func(t *testing.T) {
		args := instanceTypeArgs("us-east-1", measuredP5)
		assert.Equal(t, "aws.ec2.instanceType/us-east-1/p5.48xlarge", args["__id"].Value)
		assert.Equal(t, true, args["hasGpu"].Value)
		assert.Equal(t, false, args["hasNeuronAccelerator"].Value)
		assert.Equal(t, int64(8), args["gpuCount"].Value)
		assert.Equal(t, int64(655360), args["totalGpuMemoryInMiB"].Value)
		assert.Nil(t, args["totalNeuronDeviceMemoryInMiB"].Value)
		assert.Equal(t, int64(192), args["defaultVCpus"].Value)
		assert.Equal(t, int64(2097152), args["memorySizeInMiB"].Value)
		assert.Equal(t, "nitro", args["hypervisor"].Value)
		assert.Equal(t, true, args["nitroEnclavesSupported"].Value)
		assert.Equal(t, true, args["encryptionInTransitSupported"].Value)
	})

	t.Run("trainium type", func(t *testing.T) {
		args := instanceTypeArgs("us-east-1", measuredTrn1)
		assert.Equal(t, false, args["hasGpu"].Value)
		assert.Equal(t, true, args["hasNeuronAccelerator"].Value)
		assert.Equal(t, int64(16), args["neuronDeviceCount"].Value)
		assert.Equal(t, int64(32), args["neuronCoreCount"].Value)
		assert.Equal(t, int64(524288), args["totalNeuronDeviceMemoryInMiB"].Value)
		assert.Nil(t, args["totalGpuMemoryInMiB"].Value)
		assert.Equal(t, false, args["nitroEnclavesSupported"].Value)
	})

	t.Run("plain type", func(t *testing.T) {
		args := instanceTypeArgs("us-east-1", measuredT3Micro)
		assert.Equal(t, false, args["hasGpu"].Value)
		assert.Equal(t, false, args["hasNeuronAccelerator"].Value)
		assert.Equal(t, int64(0), args["gpuCount"].Value)
		assert.Equal(t, false, args["encryptionInTransitSupported"].Value)
		// Absent sub-records read as null, not zero.
		assert.Nil(t, args["instanceStorageTotalSizeInGB"].Value)
		assert.Nil(t, args["ebsEncryptionSupported"].Value)
		assert.Nil(t, args["processorManufacturer"].Value)
	})

	t.Run("bare metal has no hypervisor", func(t *testing.T) {
		// Synthetic: bare metal types report an empty hypervisor.
		args := instanceTypeArgs("us-east-1", ec2types.InstanceTypeInfo{InstanceType: "m5.metal", BareMetal: aws.Bool(true)})
		assert.Nil(t, args["hypervisor"].Value)
		assert.Equal(t, true, args["bareMetal"].Value)
	})
}
