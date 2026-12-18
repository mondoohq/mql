// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

// maxInstanceTypesPerDescribe is the most instance types one
// DescribeInstanceTypes request accepts in its InstanceTypes filter.
const maxInstanceTypesPerDescribe = 100

// instanceTypeDescriber answers DescribeInstanceTypes for the named types in
// one region, following every page.
type instanceTypeDescriber func(ctx context.Context, region string, names []string) ([]ec2types.InstanceTypeInfo, error)

// instanceTypeInfoCache holds DescribeInstanceTypes answers per region.
//
// Many instances share a type, and an account usually runs a handful of types
// per region, so the types seen while listing instances are noted and the
// first lookup in a region describes all of them in one batched request. A
// type nobody noted (an instance resolved on its own, a capacity reservation)
// joins the next batch. Lookups never cost one call per instance.
type instanceTypeInfoCache struct {
	mu      sync.Mutex
	regions map[string]*regionInstanceTypes
}

type regionInstanceTypes struct {
	mu sync.Mutex
	// known maps a described type to its info; nil records a type the API
	// did not return, so it is not asked for again.
	known   map[string]*ec2types.InstanceTypeInfo
	pending map[string]struct{}
}

func (c *instanceTypeInfoCache) region(region string) *regionInstanceTypes {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.regions == nil {
		c.regions = map[string]*regionInstanceTypes{}
	}
	rt, ok := c.regions[region]
	if !ok {
		rt = &regionInstanceTypes{
			known:   map[string]*ec2types.InstanceTypeInfo{},
			pending: map[string]struct{}{},
		}
		c.regions[region] = rt
	}
	return rt
}

// note registers a type in use in a region, to be described with the next
// batch.
func (c *instanceTypeInfoCache) note(region, name string) {
	if name == "" {
		return
	}
	rt := c.region(region)
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if _, ok := rt.known[name]; !ok {
		rt.pending[name] = struct{}{}
	}
}

// lookup returns the info of one type in a region, describing it together with
// every other pending type of that region on a miss. It returns nil, nil for a
// type the API does not know in that region.
func (c *instanceTypeInfoCache) lookup(ctx context.Context, region, name string, describe instanceTypeDescriber) (*ec2types.InstanceTypeInfo, error) {
	if name == "" {
		return nil, nil
	}
	rt := c.region(region)
	// Held across the request so concurrent lookups in a region wait for the
	// batch already in flight instead of sending their own.
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if info, ok := rt.known[name]; ok {
		return info, nil
	}
	rt.pending[name] = struct{}{}

	batch := pendingBatch(rt.pending, name, maxInstanceTypesPerDescribe)
	infos, err := describe(ctx, region, batch)
	if err != nil && len(batch) > 1 && !Is400AccessDeniedError(err) {
		// One name the region does not offer fails the whole request
		// (InvalidInstanceType). Answer the type that was asked for; the rest
		// stay pending for their own lookups.
		batch = []string{name}
		infos, err = describe(ctx, region, batch)
	}
	if err != nil {
		return nil, err
	}

	byName := make(map[string]*ec2types.InstanceTypeInfo, len(infos))
	for i := range infos {
		byName[string(infos[i].InstanceType)] = &infos[i]
	}
	for _, n := range batch {
		rt.known[n] = byName[n]
		delete(rt.pending, n)
	}
	return rt.known[name], nil
}

// pendingBatch returns up to limit pending names in a stable order, always
// including want.
func pendingBatch(pending map[string]struct{}, want string, limit int) []string {
	batch := []string{want}
	others := make([]string, 0, len(pending))
	for n := range pending {
		if n != want {
			others = append(others, n)
		}
	}
	sort.Strings(others)
	for _, n := range others {
		if len(batch) >= limit {
			break
		}
		batch = append(batch, n)
	}
	return batch
}

func describeInstanceTypesWith(conn *connection.AwsConnection) instanceTypeDescriber {
	return func(ctx context.Context, region string, names []string) ([]ec2types.InstanceTypeInfo, error) {
		filter := make([]ec2types.InstanceType, 0, len(names))
		for _, n := range names {
			filter = append(filter, ec2types.InstanceType(n))
		}
		svc := conn.Ec2(region)
		paginator := ec2.NewDescribeInstanceTypesPaginator(svc, &ec2.DescribeInstanceTypesInput{InstanceTypes: filter})
		res := []ec2types.InstanceTypeInfo{}
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			res = append(res, page.InstanceTypes...)
		}
		return res, nil
	}
}

// lookupInstanceTypeInfo reads one type's info through the runtime's shared
// aws.ec2 cache.
func lookupInstanceTypeInfo(runtime *plugin.Runtime, region, name string) (*ec2types.InstanceTypeInfo, error) {
	if name == "" {
		return nil, nil
	}
	obj, err := CreateResource(runtime, ResourceAwsEc2, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	conn := runtime.Connection.(*connection.AwsConnection)
	return obj.(*mqlAwsEc2).instanceTypes.lookup(context.Background(), region, name, describeInstanceTypesWith(conn))
}

func classifyInstanceTypeError(err error) error {
	if Is400AccessDeniedError(err) {
		return llx.Forbidden(err, llx.WithPermissions("ec2:DescribeInstanceTypes"))
	}
	return err
}

func instanceTypeResourceID(region, name string) string {
	return "aws.ec2.instanceType/" + region + "/" + name
}

func initAwsEc2InstanceType(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if args["name"] == nil || args["region"] == nil {
		return nil, nil, errors.New("name and region required to fetch aws.ec2.instanceType")
	}
	name, _ := args["name"].Value.(string)
	region, _ := args["region"].Value.(string)
	info, err := lookupInstanceTypeInfo(runtime, region, name)
	if err != nil {
		return nil, nil, classifyInstanceTypeError(err)
	}
	if info == nil {
		return nil, nil, fmt.Errorf("aws.ec2.instanceType %q not found in region %s", name, region)
	}
	res, err := newMqlAwsEc2InstanceType(runtime, region, *info)
	if err != nil {
		return nil, nil, err
	}
	return args, res, nil
}

// instanceTypeDetailsFor resolves the instance type resource for an accessor.
// It returns nil, nil when the type is empty or unknown in the region.
func instanceTypeDetailsFor(runtime *plugin.Runtime, region, name string) (*mqlAwsEc2InstanceType, error) {
	info, err := lookupInstanceTypeInfo(runtime, region, name)
	if err != nil {
		return nil, classifyInstanceTypeError(err)
	}
	if info == nil {
		return nil, nil
	}
	return newMqlAwsEc2InstanceType(runtime, region, *info)
}

func (i *mqlAwsEc2Instance) instanceTypeDetails() (*mqlAwsEc2InstanceType, error) {
	res, err := instanceTypeDetailsFor(i.MqlRuntime, i.Region.Data, i.InstanceType.Data)
	if err != nil {
		return nil, err
	}
	if res == nil {
		i.InstanceTypeDetails.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlAwsEc2CapacityReservation) instanceTypeDetails() (*mqlAwsEc2InstanceType, error) {
	res, err := instanceTypeDetailsFor(a.MqlRuntime, a.Region.Data, a.InstanceType.Data)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.InstanceTypeDetails.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

// Accelerator kinds, one per accelerator list DescribeInstanceTypes reports.
const (
	acceleratorKindGpu       = "gpu"
	acceleratorKindNeuron    = "neuron"
	acceleratorKindInference = "inference"
	acceleratorKindFpga      = "fpga"
	acceleratorKindMedia     = "media"
)

// instanceTypeAccelerator is one device model of an instance type, whatever
// its kind.
type instanceTypeAccelerator struct {
	kind             string
	manufacturer     *string
	name             *string
	count            *int32
	memorySizeInMiB  *int32
	coreCount        *int32
	coreVersion      *int32
	logicalGpuCount  *int32
	gpuPartitionSize *float64
	workloads        []string
}

// neuronManufacturer names the maker of Trainium and Inferentia devices. The
// API's Neuron device record carries no manufacturer field.
const neuronManufacturer = "AWS"

// instanceTypeAccelerators flattens the GPU, Neuron, inference, FPGA and media
// accelerator lists of an instance type into one list, in that order.
func instanceTypeAccelerators(info ec2types.InstanceTypeInfo) []instanceTypeAccelerator {
	res := []instanceTypeAccelerator{}
	if info.GpuInfo != nil {
		for _, d := range info.GpuInfo.Gpus {
			a := instanceTypeAccelerator{
				kind:             acceleratorKindGpu,
				manufacturer:     d.Manufacturer,
				name:             d.Name,
				count:            d.Count,
				logicalGpuCount:  d.LogicalGpuCount,
				gpuPartitionSize: d.GpuPartitionSize,
				workloads:        d.Workloads,
			}
			if d.MemoryInfo != nil {
				a.memorySizeInMiB = d.MemoryInfo.SizeInMiB
			}
			res = append(res, a)
		}
	}
	if info.NeuronInfo != nil {
		for _, d := range info.NeuronInfo.NeuronDevices {
			m := neuronManufacturer
			a := instanceTypeAccelerator{
				kind:         acceleratorKindNeuron,
				manufacturer: &m,
				name:         d.Name,
				count:        d.Count,
			}
			if d.MemoryInfo != nil {
				a.memorySizeInMiB = d.MemoryInfo.SizeInMiB
			}
			if d.CoreInfo != nil {
				a.coreCount = d.CoreInfo.Count
				a.coreVersion = d.CoreInfo.Version
			}
			res = append(res, a)
		}
	}
	if info.InferenceAcceleratorInfo != nil {
		// Inferentia devices appear both as Neuron devices and as inference
		// accelerators; list each device model once.
		neuronNames := map[string]bool{}
		if info.NeuronInfo != nil {
			for _, d := range info.NeuronInfo.NeuronDevices {
				if d.Name != nil {
					neuronNames[*d.Name] = true
				}
			}
		}
		for _, d := range info.InferenceAcceleratorInfo.Accelerators {
			if d.Name != nil && neuronNames[*d.Name] {
				continue
			}
			a := instanceTypeAccelerator{
				kind:         acceleratorKindInference,
				manufacturer: d.Manufacturer,
				name:         d.Name,
				count:        d.Count,
			}
			if d.MemoryInfo != nil {
				a.memorySizeInMiB = d.MemoryInfo.SizeInMiB
			}
			res = append(res, a)
		}
	}
	if info.FpgaInfo != nil {
		for _, d := range info.FpgaInfo.Fpgas {
			a := instanceTypeAccelerator{
				kind:         acceleratorKindFpga,
				manufacturer: d.Manufacturer,
				name:         d.Name,
				count:        d.Count,
			}
			if d.MemoryInfo != nil {
				a.memorySizeInMiB = d.MemoryInfo.SizeInMiB
			}
			res = append(res, a)
		}
	}
	if info.MediaAcceleratorInfo != nil {
		for _, d := range info.MediaAcceleratorInfo.Accelerators {
			a := instanceTypeAccelerator{
				kind:         acceleratorKindMedia,
				manufacturer: d.Manufacturer,
				name:         d.Name,
				count:        d.Count,
			}
			if d.MemoryInfo != nil {
				a.memorySizeInMiB = d.MemoryInfo.SizeInMiB
			}
			res = append(res, a)
		}
	}
	return res
}

// acceleratorCounts sums the device counts of the GPUs and Neuron devices, and
// the NeuronCores across the Neuron devices.
func acceleratorCounts(accs []instanceTypeAccelerator) (gpus, neuronDevices, neuronCores int64) {
	for _, a := range accs {
		var n int64
		if a.count != nil {
			n = int64(*a.count)
		}
		switch a.kind {
		case acceleratorKindGpu:
			gpus += n
		case acceleratorKindNeuron:
			neuronDevices += n
			if a.coreCount != nil {
				neuronCores += n * int64(*a.coreCount)
			}
		}
	}
	return gpus, neuronDevices, neuronCores
}

// supportedEnum maps a supported/unsupported enum to a bool, and an unset one
// to null.
func supportedEnum[T ~string](v T) *llx.RawData {
	if v == "" {
		return llx.NilData
	}
	return llx.BoolData(string(v) == "supported")
}

func enumStrings[T ~string](vals []T) []any {
	res := make([]any, 0, len(vals))
	for _, v := range vals {
		res = append(res, string(v))
	}
	return res
}

func int32Slice(vals []int32) []any {
	res := make([]any, 0, len(vals))
	for _, v := range vals {
		res = append(res, int64(v))
	}
	return res
}

// instanceTypeArgs maps an instance type's info to its resource fields,
// accelerators excluded.
func instanceTypeArgs(region string, info ec2types.InstanceTypeInfo) map[string]*llx.RawData {
	name := string(info.InstanceType)
	accs := instanceTypeAccelerators(info)
	gpus, neuronDevices, neuronCores := acceleratorCounts(accs)

	args := map[string]*llx.RawData{
		"__id":                          llx.StringData(instanceTypeResourceID(region, name)),
		"name":                          llx.StringData(name),
		"region":                        llx.StringData(region),
		"currentGeneration":             llx.BoolDataPtr(info.CurrentGeneration),
		"freeTierEligible":              llx.BoolDataPtr(info.FreeTierEligible),
		"bareMetal":                     llx.BoolDataPtr(info.BareMetal),
		"burstablePerformanceSupported": llx.BoolDataPtr(info.BurstablePerformanceSupported),
		"hibernationSupported":          llx.BoolDataPtr(info.HibernationSupported),
		"autoRecoverySupported":         llx.BoolDataPtr(info.AutoRecoverySupported),
		"dedicatedHostsSupported":       llx.BoolDataPtr(info.DedicatedHostsSupported),
		"hypervisor":                    llx.StringDataPtr(nonEmptyEnum(info.Hypervisor)),
		"supportedUsageClasses":         llx.ArrayData(enumStrings(info.SupportedUsageClasses), types.String),
		"supportedRootDeviceTypes":      llx.ArrayData(enumStrings(info.SupportedRootDeviceTypes), types.String),
		"supportedVirtualizationTypes":  llx.ArrayData(enumStrings(info.SupportedVirtualizationTypes), types.String),
		"supportedBootModes":            llx.ArrayData(enumStrings(info.SupportedBootModes), types.String),
		"nitroEnclavesSupported":        supportedEnum(info.NitroEnclavesSupport),
		"nitroTpmSupported":             supportedEnum(info.NitroTpmSupport),
		"phcSupported":                  supportedEnum(info.PhcSupport),
		"rebootMigrationSupported":      supportedEnum(info.RebootMigrationSupport),
		"instanceStorageSupported":      llx.BoolDataPtr(info.InstanceStorageSupported),
		"hasGpu":                        llx.BoolData(gpus > 0),
		"hasNeuronAccelerator":          llx.BoolData(neuronDevices > 0),
		"gpuCount":                      llx.IntData(gpus),
		"neuronDeviceCount":             llx.IntData(neuronDevices),
		"neuronCoreCount":               llx.IntData(neuronCores),
	}

	strategies := []any{}
	if info.PlacementGroupInfo != nil {
		strategies = enumStrings(info.PlacementGroupInfo.SupportedStrategies)
	}
	args["supportedPlacementStrategies"] = llx.ArrayData(strategies, types.String)

	if p := info.ProcessorInfo; p != nil {
		args["processorManufacturer"] = llx.StringDataPtr(p.Manufacturer)
		args["supportedArchitectures"] = llx.ArrayData(enumStrings(p.SupportedArchitectures), types.String)
		args["supportedProcessorFeatures"] = llx.ArrayData(enumStrings(p.SupportedFeatures), types.String)
		args["sustainedClockSpeedInGhz"] = llx.FloatDataPtr(p.SustainedClockSpeedInGhz)
	} else {
		args["processorManufacturer"] = llx.NilData
		args["supportedArchitectures"] = llx.ArrayData([]any{}, types.String)
		args["supportedProcessorFeatures"] = llx.ArrayData([]any{}, types.String)
		args["sustainedClockSpeedInGhz"] = llx.NilData
	}

	if v := info.VCpuInfo; v != nil {
		args["defaultVCpus"] = llx.IntDataPtr(v.DefaultVCpus)
		args["defaultCores"] = llx.IntDataPtr(v.DefaultCores)
		args["defaultThreadsPerCore"] = llx.IntDataPtr(v.DefaultThreadsPerCore)
		args["validCores"] = llx.ArrayData(int32Slice(v.ValidCores), types.Int)
		args["validThreadsPerCore"] = llx.ArrayData(int32Slice(v.ValidThreadsPerCore), types.Int)
	} else {
		args["defaultVCpus"] = llx.NilData
		args["defaultCores"] = llx.NilData
		args["defaultThreadsPerCore"] = llx.NilData
		args["validCores"] = llx.ArrayData([]any{}, types.Int)
		args["validThreadsPerCore"] = llx.ArrayData([]any{}, types.Int)
	}

	if info.MemoryInfo != nil {
		args["memorySizeInMiB"] = llx.IntDataPtr(info.MemoryInfo.SizeInMiB)
	} else {
		args["memorySizeInMiB"] = llx.NilData
	}

	tpmVersions := []any{}
	if info.NitroTpmInfo != nil {
		tpmVersions = enumStrings(info.NitroTpmInfo.SupportedVersions)
	}
	args["nitroTpmSupportedVersions"] = llx.ArrayData(tpmVersions, types.String)

	if e := info.EbsInfo; e != nil {
		args["ebsOptimizedSupport"] = llx.StringDataPtr(nonEmptyEnum(e.EbsOptimizedSupport))
		args["ebsEncryptionSupported"] = supportedEnum(e.EncryptionSupport)
		args["ebsNvmeSupport"] = llx.StringDataPtr(nonEmptyEnum(e.NvmeSupport))
		args["maximumEbsAttachments"] = llx.IntDataPtr(e.MaximumEbsAttachments)
	} else {
		args["ebsOptimizedSupport"] = llx.NilData
		args["ebsEncryptionSupported"] = llx.NilData
		args["ebsNvmeSupport"] = llx.NilData
		args["maximumEbsAttachments"] = llx.NilData
	}

	if s := info.InstanceStorageInfo; s != nil {
		args["instanceStorageTotalSizeInGB"] = llx.IntDataPtr(s.TotalSizeInGB)
		args["instanceStorageEncryptionSupport"] = llx.StringDataPtr(nonEmptyEnum(s.EncryptionSupport))
		args["instanceStorageNvmeSupport"] = llx.StringDataPtr(nonEmptyEnum(s.NvmeSupport))
	} else {
		args["instanceStorageTotalSizeInGB"] = llx.NilData
		args["instanceStorageEncryptionSupport"] = llx.NilData
		args["instanceStorageNvmeSupport"] = llx.NilData
	}

	if n := info.NetworkInfo; n != nil {
		args["networkPerformance"] = llx.StringDataPtr(n.NetworkPerformance)
		args["enaSupport"] = llx.StringDataPtr(nonEmptyEnum(n.EnaSupport))
		args["enaSrdSupported"] = llx.BoolDataPtr(n.EnaSrdSupported)
		args["efaSupported"] = llx.BoolDataPtr(n.EfaSupported)
		if n.EfaInfo != nil {
			args["maximumEfaInterfaces"] = llx.IntDataPtr(n.EfaInfo.MaximumEfaInterfaces)
		} else {
			args["maximumEfaInterfaces"] = llx.NilData
		}
		args["encryptionInTransitSupported"] = llx.BoolDataPtr(n.EncryptionInTransitSupported)
		args["ipv6Supported"] = llx.BoolDataPtr(n.Ipv6Supported)
		args["maximumNetworkInterfaces"] = llx.IntDataPtr(n.MaximumNetworkInterfaces)
		args["maximumNetworkCards"] = llx.IntDataPtr(n.MaximumNetworkCards)
		args["ipv4AddressesPerInterface"] = llx.IntDataPtr(n.Ipv4AddressesPerInterface)
		args["ipv6AddressesPerInterface"] = llx.IntDataPtr(n.Ipv6AddressesPerInterface)
	} else {
		for _, f := range []string{
			"networkPerformance", "enaSupport", "enaSrdSupported", "efaSupported", "maximumEfaInterfaces",
			"encryptionInTransitSupported", "ipv6Supported", "maximumNetworkInterfaces", "maximumNetworkCards",
			"ipv4AddressesPerInterface", "ipv6AddressesPerInterface",
		} {
			args[f] = llx.NilData
		}
	}

	var gpuMem, neuronMem, inferenceMem, fpgaMem, mediaMem *int32
	if info.GpuInfo != nil {
		gpuMem = info.GpuInfo.TotalGpuMemoryInMiB
	}
	if info.NeuronInfo != nil {
		neuronMem = info.NeuronInfo.TotalNeuronDeviceMemoryInMiB
	}
	if info.InferenceAcceleratorInfo != nil {
		inferenceMem = info.InferenceAcceleratorInfo.TotalInferenceMemoryInMiB
	}
	if info.FpgaInfo != nil {
		fpgaMem = info.FpgaInfo.TotalFpgaMemoryInMiB
	}
	if info.MediaAcceleratorInfo != nil {
		mediaMem = info.MediaAcceleratorInfo.TotalMediaMemoryInMiB
	}
	args["totalGpuMemoryInMiB"] = llx.IntDataPtr(gpuMem)
	args["totalNeuronDeviceMemoryInMiB"] = llx.IntDataPtr(neuronMem)
	args["totalInferenceMemoryInMiB"] = llx.IntDataPtr(inferenceMem)
	args["totalFpgaMemoryInMiB"] = llx.IntDataPtr(fpgaMem)
	args["totalMediaMemoryInMiB"] = llx.IntDataPtr(mediaMem)
	return args
}

func newMqlAwsEc2InstanceType(runtime *plugin.Runtime, region string, info ec2types.InstanceTypeInfo) (*mqlAwsEc2InstanceType, error) {
	args := instanceTypeArgs(region, info)
	parentID := instanceTypeResourceID(region, string(info.InstanceType))

	accs := instanceTypeAccelerators(info)
	mqlAccs := make([]any, 0, len(accs))
	for idx, a := range accs {
		workloads := make([]any, 0, len(a.workloads))
		for _, w := range a.workloads {
			workloads = append(workloads, w)
		}
		r, err := CreateResource(runtime, ResourceAwsEc2InstanceTypeAccelerator, map[string]*llx.RawData{
			"__id":             llx.StringData(parentID + "/" + a.kind + "/" + strconv.Itoa(idx)),
			"kind":             llx.StringData(a.kind),
			"manufacturer":     llx.StringDataPtr(a.manufacturer),
			"name":             llx.StringDataPtr(a.name),
			"count":            llx.IntDataPtr(a.count),
			"memorySizeInMiB":  llx.IntDataPtr(a.memorySizeInMiB),
			"coreCount":        llx.IntDataPtr(a.coreCount),
			"coreVersion":      llx.IntDataPtr(a.coreVersion),
			"logicalGpuCount":  llx.IntDataPtr(a.logicalGpuCount),
			"gpuPartitionSize": llx.FloatDataPtr(a.gpuPartitionSize),
			"workloads":        llx.ArrayData(workloads, types.String),
		})
		if err != nil {
			return nil, err
		}
		mqlAccs = append(mqlAccs, r)
	}
	args["accelerators"] = llx.ArrayData(mqlAccs, types.Resource(ResourceAwsEc2InstanceTypeAccelerator))

	r, err := CreateResource(runtime, ResourceAwsEc2InstanceType, args)
	if err != nil {
		return nil, err
	}
	return r.(*mqlAwsEc2InstanceType), nil
}
