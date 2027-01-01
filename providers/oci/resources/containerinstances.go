// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sort"
	"time"

	"github.com/oracle/oci-go-sdk/v65/containerinstances"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/oci/connection"
	"go.mondoo.com/mql/types"
)

// ociContainerSecurityView is the flattened Linux security context of a
// container.
type ociContainerSecurityView struct {
	runAsUser        *int
	runAsGroup       *int
	nonRootUserCheck bool
	readonlyRootFs   bool
	added            []any
	dropped          []any
}

// ociContainerSecurityContext flattens a container's polymorphic security
// context. The booleans resolve to false when there is no security context,
// because false is the insecure reading for both and MQL's three-valued logic
// makes `a && b` over two nulls evaluate to true - a container with no security
// context would otherwise pass a hardening check it was never measured for.
//
// runAsUser and runAsGroup stay null instead: OCI falls back to whatever the
// image declares, so reporting 0 would assert the container runs as root when
// that is simply unknown.
func ociContainerSecurityContext(sc containerinstances.SecurityContext) ociContainerSecurityView {
	view := ociContainerSecurityView{added: []any{}, dropped: []any{}}

	linux, ok := sc.(containerinstances.LinuxSecurityContext)
	if !ok {
		return view
	}
	view.runAsUser = linux.RunAsUser
	view.runAsGroup = linux.RunAsGroup
	view.nonRootUserCheck = boolValue(linux.IsNonRootUserCheckEnabled)
	view.readonlyRootFs = boolValue(linux.IsRootFileSystemReadonly)

	if linux.Capabilities != nil {
		for _, c := range linux.Capabilities.AddCapabilities {
			view.added = append(view.added, string(c))
		}
		for _, c := range linux.Capabilities.DropCapabilities {
			view.dropped = append(view.dropped, string(c))
		}
	}
	return view
}

func (o *mqlOciContainerInstances) id() (string, error) {
	return "oci.containerInstances", nil
}

func (o *mqlOciContainerInstances) instances() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.OciConnection)

	return ociCollect(o.MqlRuntime, ociScopeAllCompartments,
		func(ctx context.Context, region string, compartmentID string) ([]any, error) {
			log.Debug().Msgf("calling oci container instances with region %s", region)

			svc, err := conn.ContainerInstanceClient(region)
			if err != nil {
				return nil, err
			}

			items, err := ociPaginate(ctx, func(ctx context.Context, page *string) ([]containerinstances.ContainerInstanceSummary, *string, error) {
				response, err := svc.ListContainerInstances(ctx, containerinstances.ListContainerInstancesRequest{
					CompartmentId: new(compartmentID),
					Page:          page,
				})
				if err != nil {
					return nil, nil, err
				}
				return response.Items, response.OpcNextPage, nil
			})
			if err != nil {
				return nil, err
			}

			var res []any
			for i := range items {
				ci := items[i]

				var created *time.Time
				if ci.TimeCreated != nil {
					created = &ci.TimeCreated.Time
				}
				var timeUpdated *time.Time
				if ci.TimeUpdated != nil {
					timeUpdated = &ci.TimeUpdated.Time
				}

				shapeConfig, err := convert.JsonToDict(ci.ShapeConfig)
				if err != nil {
					return nil, err
				}

				mqlInstance, err := createOciResourceInCompartment(o.MqlRuntime, "oci.containerInstances.instance", stringValue(ci.CompartmentId), map[string]*llx.RawData{
					"id":                               llx.StringDataPtr(ci.Id),
					"name":                             llx.StringDataPtr(ci.DisplayName),
					"availabilityDomain":               llx.StringDataPtr(ci.AvailabilityDomain),
					"state":                            llx.StringData(string(ci.LifecycleState)),
					"shape":                            llx.StringDataPtr(ci.Shape),
					"shapeConfig":                      llx.DictData(shapeConfig),
					"containerCount":                   llx.IntData(intValue(ci.ContainerCount)),
					"containerRestartPolicy":           llx.StringData(string(ci.ContainerRestartPolicy)),
					"faultDomain":                      llx.StringDataPtr(ci.FaultDomain),
					"gracefulShutdownTimeoutInSeconds": llx.IntData(int64Value(ci.GracefulShutdownTimeoutInSeconds)),
					"volumeCount":                      llx.IntData(intValue(ci.VolumeCount)),
					"created":                          llx.TimeDataPtr(created),
					"timeUpdated":                      llx.TimeDataPtr(timeUpdated),
					"freeformTags":                     llx.MapData(strMapToAny(ci.FreeformTags), types.String),
					"definedTags":                      llx.MapData(definedTagsToAny(ci.DefinedTags), types.Any),
					"systemTags":                       llx.MapData(definedTagsToAny(ci.SystemTags), types.Dict),
				})
				if err != nil {
					return nil, err
				}
				mqlCI := mqlInstance.(*mqlOciContainerInstancesInstance)
				mqlCI.cacheRegion = region
				mqlCI.cacheShapeConfig = ci.ShapeConfig
				res = append(res, mqlCI)
			}

			return res, nil
		})
}

type mqlOciContainerInstancesInstanceInternal struct {
	ociCompartmentRef
	cacheRegion string

	cacheShapeConfig *containerinstances.ContainerInstanceShapeConfig
	detail           ociLazy[*containerinstances.ContainerInstance]
}

// ociContainerVolumes maps the volumes of a container instance onto dicts.
//
// A config file volume carries the contents of every file inline. Only the
// file name and path are kept: the contents are where credentials end up.
// A volume of a type this SDK version does not know decodes to nil and is
// skipped, since not even its name is available.
func ociContainerVolumes(volumes []containerinstances.ContainerVolume) []any {
	res := make([]any, 0, len(volumes))
	for _, raw := range volumes {
		switch v := raw.(type) {
		case containerinstances.ContainerEmptyDirVolume:
			res = append(res, map[string]any{
				"name":         stringValue(v.Name),
				"type":         string(containerinstances.ContainerVolumeTypeEmptydir),
				"backingStore": string(v.BackingStore),
			})
		case containerinstances.ContainerConfigFileVolume:
			files := make([]any, 0, len(v.Configs))
			for _, f := range v.Configs {
				files = append(files, map[string]any{
					"fileName": stringValue(f.FileName),
					"path":     stringValue(f.Path),
				})
			}
			res = append(res, map[string]any{
				"name":        stringValue(v.Name),
				"type":        string(containerinstances.ContainerVolumeTypeConfigfile),
				"configFiles": files,
			})
		case containerinstances.ContainerOciFssVolume:
			entry := map[string]any{
				"name":                 stringValue(v.Name),
				"type":                 string(containerinstances.ContainerVolumeTypeOciFssFileSystem),
				"isEncryptedInTransit": nil,
			}
			if v.Security != nil && v.Security.GetIsEncryptedInTransit() != nil {
				entry["isEncryptedInTransit"] = *v.Security.GetIsEncryptedInTransit()
			}
			res = append(res, entry)
		}
	}
	return res
}

// volumes reads the instance with GetContainerInstance, once per instance:
// the listing returns only a volume count.
func (o *mqlOciContainerInstancesInstance) volumes() ([]any, error) {
	if o.cacheRegion == "" {
		return []any{}, nil
	}
	detail, err := o.detail.get(func() (*containerinstances.ContainerInstance, error) {
		conn := o.MqlRuntime.Connection.(*connection.OciConnection)
		svc, err := conn.ContainerInstanceClient(o.cacheRegion)
		if err != nil {
			return nil, err
		}
		resp, err := svc.GetContainerInstance(context.Background(), containerinstances.GetContainerInstanceRequest{
			ContainerInstanceId: new(o.Id.Data),
		})
		if err != nil {
			return nil, classifyOciRefusal(err)
		}
		return &resp.ContainerInstance, nil
	})
	if err != nil {
		return nil, err
	}
	return ociContainerVolumes(detail.Volumes), nil
}

// sizing builds the compute, memory and network the instance is sized to.
//
// Null when the instance reports no shape configuration, rather than an
// instance that reads as sized to zero OCPUs.
func (o *mqlOciContainerInstancesInstance) sizing() (*mqlOciContainerInstancesShapeConfig, error) {
	shape := o.cacheShapeConfig
	if shape == nil {
		o.Sizing.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	res, err := CreateResource(o.MqlRuntime, "oci.containerInstances.shapeConfig", map[string]*llx.RawData{
		"__id":                      llx.StringData(o.Id.Data + "/shapeConfig"),
		"ocpus":                     llx.FloatDataPtr(shape.Ocpus),
		"memoryInGBs":               llx.FloatDataPtr(shape.MemoryInGBs),
		"processorDescription":      llx.StringDataPtr(shape.ProcessorDescription),
		"networkingBandwidthInGbps": llx.FloatDataPtr(shape.NetworkingBandwidthInGbps),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOciContainerInstancesShapeConfig), nil
}

func (o *mqlOciContainerInstancesInstance) id() (string, error) {
	return "oci.containerInstances.instance/" + o.Id.Data, nil
}

func (o *mqlOciContainerInstancesInstance) containers() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.OciConnection)
	ctx := context.Background()

	svc, err := conn.ContainerInstanceClient(o.cacheRegion)
	if err != nil {
		return nil, err
	}

	items, err := ociPaginate(ctx, func(ctx context.Context, page *string) ([]containerinstances.ContainerSummary, *string, error) {
		response, err := svc.ListContainers(ctx, containerinstances.ListContainersRequest{
			CompartmentId:       new(o.cacheCompartmentID),
			ContainerInstanceId: new(o.Id.Data),
			Page:                page,
		})
		if err != nil {
			return nil, nil, err
		}
		return response.Items, response.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(items))
	for i := range items {
		c := items[i]

		var created *time.Time
		if c.TimeCreated != nil {
			created = &c.TimeCreated.Time
		}
		var timeUpdated *time.Time
		if c.TimeUpdated != nil {
			timeUpdated = &c.TimeUpdated.Time
		}
		resourceConfig, err := convert.JsonToDict(c.ResourceConfig)
		if err != nil {
			return nil, err
		}

		sec := ociContainerSecurityContext(c.SecurityContext)

		mqlInstance, err := createOciResourceInCompartment(o.MqlRuntime, "oci.containerInstances.container", stringValue(c.CompartmentId), map[string]*llx.RawData{
			"id":                          llx.StringDataPtr(c.Id),
			"name":                        llx.StringDataPtr(c.DisplayName),
			"availabilityDomain":          llx.StringDataPtr(c.AvailabilityDomain),
			"state":                       llx.StringData(string(c.LifecycleState)),
			"containerInstanceId":         llx.StringDataPtr(c.ContainerInstanceId),
			"imageUrl":                    llx.StringDataPtr(c.ImageUrl),
			"isResourcePrincipalDisabled": llx.BoolDataPtr(c.IsResourcePrincipalDisabled),
			"resourceConfig":              llx.DictData(resourceConfig),
			"runAsUser":                   llx.IntDataPtr(sec.runAsUser),
			"runAsGroup":                  llx.IntDataPtr(sec.runAsGroup),
			"isNonRootUserCheckEnabled":   llx.BoolData(sec.nonRootUserCheck),
			"isRootFileSystemReadonly":    llx.BoolData(sec.readonlyRootFs),
			"addedCapabilities":           llx.ArrayData(sec.added, types.String),
			"droppedCapabilities":         llx.ArrayData(sec.dropped, types.String),
			"created":                     llx.TimeDataPtr(created),
			"timeUpdated":                 llx.TimeDataPtr(timeUpdated),
			"freeformTags":                llx.MapData(strMapToAny(c.FreeformTags), types.String),
			"definedTags":                 llx.MapData(definedTagsToAny(c.DefinedTags), types.Any),
			"systemTags":                  llx.MapData(definedTagsToAny(c.SystemTags), types.Dict),
		})
		if err != nil {
			return nil, err
		}
		mqlContainer := mqlInstance.(*mqlOciContainerInstancesContainer)
		mqlContainer.cacheResourceConfig = c.ResourceConfig
		mqlContainer.cacheRegion = o.cacheRegion
		res = append(res, mqlContainer)
	}

	return res, nil
}

func (o *mqlOciContainerInstancesContainer) id() (string, error) {
	return "oci.containerInstances.container/" + o.Id.Data, nil
}

type mqlOciContainerInstancesContainerInternal struct {
	ociCompartmentRef
	cacheRegion string

	cacheResourceConfig *containerinstances.ContainerResourceConfig
	detail              ociLazy[*containerinstances.Container]
}

// getDetail reads the container with GetContainer, once per container. The
// listing returns a summary without the process configuration: environment
// variables, command, arguments, working directory and volume mounts.
//
// Nil without an error when the container was not built from a listing, so
// there is no region to ask.
func (o *mqlOciContainerInstancesContainer) getDetail() (*containerinstances.Container, error) {
	if o.cacheRegion == "" {
		return nil, nil
	}
	return o.detail.get(func() (*containerinstances.Container, error) {
		conn := o.MqlRuntime.Connection.(*connection.OciConnection)
		svc, err := conn.ContainerInstanceClient(o.cacheRegion)
		if err != nil {
			return nil, err
		}
		resp, err := svc.GetContainer(context.Background(), containerinstances.GetContainerRequest{
			ContainerId: new(o.Id.Data),
		})
		if err != nil {
			return nil, classifyOciRefusal(err)
		}
		return &resp.Container, nil
	})
}

// ociEnvironmentVariableNames returns the names of a container's environment
// variables, sorted so the list is stable between scans.
//
// Only the names leave this function. The values are where passwords and API
// keys end up, so they are never copied into a resource field.
func ociEnvironmentVariableNames(env map[string]string) []any {
	names := make([]string, 0, len(env))
	for name := range env {
		names = append(names, name)
	}
	sort.Strings(names)
	return stringsToAny(names)
}

// ociContainerVolumeMounts maps a container's volume mounts onto dicts.
// isReadOnly, subPath and partition stay null when the service leaves them
// unset: an unset isReadOnly mounts with write access, which a false would
// state as a setting somebody chose.
func ociContainerVolumeMounts(mounts []containerinstances.VolumeMount) []any {
	res := make([]any, 0, len(mounts))
	for _, m := range mounts {
		entry := map[string]any{
			"mountPath":  stringValue(m.MountPath),
			"volumeName": stringValue(m.VolumeName),
			"subPath":    nil,
			"isReadOnly": nil,
			"partition":  nil,
		}
		if m.SubPath != nil {
			entry["subPath"] = *m.SubPath
		}
		if m.IsReadOnly != nil {
			entry["isReadOnly"] = *m.IsReadOnly
		}
		if m.Partition != nil {
			entry["partition"] = int64(*m.Partition)
		}
		res = append(res, entry)
	}
	return res
}

func (o *mqlOciContainerInstancesContainer) environmentVariableNames() ([]any, error) {
	detail, err := o.getDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return []any{}, nil
	}
	return ociEnvironmentVariableNames(detail.EnvironmentVariables), nil
}

func (o *mqlOciContainerInstancesContainer) command() ([]any, error) {
	detail, err := o.getDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return []any{}, nil
	}
	return stringsToAny(detail.Command), nil
}

func (o *mqlOciContainerInstancesContainer) arguments() ([]any, error) {
	detail, err := o.getDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return []any{}, nil
	}
	return stringsToAny(detail.Arguments), nil
}

func (o *mqlOciContainerInstancesContainer) workingDirectory() (string, error) {
	detail, err := o.getDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || detail.WorkingDirectory == nil {
		o.WorkingDirectory.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *detail.WorkingDirectory, nil
}

func (o *mqlOciContainerInstancesContainer) volumeMounts() ([]any, error) {
	detail, err := o.getDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return []any{}, nil
	}
	return ociContainerVolumeMounts(detail.VolumeMounts), nil
}

// resourceLimits builds the ceilings on what the container's process may
// consume.
//
// Null when the container declares no resource configuration: it then inherits
// the instance defaults, which is unbounded rather than a limit of zero.
func (o *mqlOciContainerInstancesContainer) resourceLimits() (*mqlOciContainerInstancesResourceConfig, error) {
	limits := o.cacheResourceConfig
	if limits == nil {
		o.ResourceLimits.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	res, err := CreateResource(o.MqlRuntime, "oci.containerInstances.resourceConfig", map[string]*llx.RawData{
		"__id":             llx.StringData(o.Id.Data + "/resourceConfig"),
		"vcpusLimit":       llx.FloatDataPtr(limits.VcpusLimit),
		"memoryLimitInGBs": llx.FloatDataPtr(limits.MemoryLimitInGBs),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOciContainerInstancesResourceConfig), nil
}
