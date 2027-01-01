// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"google.golang.org/api/compute/v1"
)

// computeProject returns the Compute Engine record of the service's project,
// or nil when the service has no project ID. The record is the one the
// project caches for commonInstanceMetadata, so these fields cost no call of
// their own.
func (g *mqlGcpProjectComputeService) computeProject() (*compute.Project, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	proj, err := projectRefById(g.MqlRuntime, g.ProjectId.Data)
	if err != nil || proj == nil {
		return nil, err
	}
	p, err := proj.fetchComputeProject()
	if err != nil {
		if rerr := classifyRefusal(err, "compute.projects.get"); rerr != nil {
			return nil, rerr
		}
		return nil, err
	}
	return p, nil
}

// computeProjectString reads one string setting of the Compute Engine project
// record. The field is null when there is no record to read it from.
func (g *mqlGcpProjectComputeService) computeProjectString(field *plugin.TValue[string], read func(*compute.Project) string) (string, error) {
	p, err := g.computeProject()
	if err != nil {
		return "", err
	}
	if p == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return read(p), nil
}

func (g *mqlGcpProjectComputeService) defaultNetworkTier() (string, error) {
	return g.computeProjectString(&g.DefaultNetworkTier, func(p *compute.Project) string { return p.DefaultNetworkTier })
}

func (g *mqlGcpProjectComputeService) vmDnsSetting() (string, error) {
	return g.computeProjectString(&g.VmDnsSetting, func(p *compute.Project) string { return p.VmDnsSetting })
}

func (g *mqlGcpProjectComputeService) cloudArmorTier() (string, error) {
	return g.computeProjectString(&g.CloudArmorTier, func(p *compute.Project) string { return p.CloudArmorTier })
}

func (g *mqlGcpProjectComputeService) defaultServiceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	p, err := g.computeProject()
	if err != nil {
		return nil, err
	}
	if p == nil || p.DefaultServiceAccount == "" {
		g.DefaultServiceAccount.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	sa, err := resolveServiceAccountRef(g.MqlRuntime, p.DefaultServiceAccount, g.ProjectId.Data)
	if err != nil {
		return nil, err
	}
	if sa == nil {
		g.DefaultServiceAccount.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return sa, nil
}

func (g *mqlGcpProjectComputeService) usageExportBucket() (*mqlGcpProjectStorageServiceBucket, error) {
	p, err := g.computeProject()
	if err != nil {
		return nil, err
	}
	name := ""
	if p != nil && p.UsageExportLocation != nil {
		name = usageExportBucketName(p.UsageExportLocation.BucketName)
	}
	if name == "" {
		g.UsageExportBucket.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	// The storage bucket init keys on "name". The project ID lets it reuse the
	// bucket that the project's own bucket list already built.
	res, err := NewResource(g.MqlRuntime, ResourceGcpProjectStorageServiceBucket, map[string]*llx.RawData{
		"name":      llx.StringData(name),
		"projectId": llx.StringData(g.ProjectId.Data),
	})
	if err != nil {
		if rerr := classifyRefusal(err, "storage.buckets.get"); rerr != nil {
			return nil, rerr
		}
		return nil, err
	}
	return res.(*mqlGcpProjectStorageServiceBucket), nil
}

// usageExportBucketName returns the bare bucket name of a usage export
// location. Compute Engine accepts the name by itself, or with gs:// or
// https://storage.googleapis.com/ in front of it.
func usageExportBucketName(raw string) string {
	name := strings.TrimPrefix(strings.TrimSpace(raw), "https://storage.googleapis.com/")
	return gcsBucketFromURI(name)
}

func (g *mqlGcpProjectComputeService) projectOsLoginTwoFactorEnabled() (bool, error) {
	md, err := g.projectMetadata()
	if err != nil {
		return false, err
	}
	enabled := metadataBoolFlagIfRead(md, "enable-oslogin-2fa")
	if enabled == nil {
		g.ProjectOsLoginTwoFactorEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *enabled, nil
}

// metadataBoolFlagIfRead reports whether a boolean metadata key is switched
// on, or nil when there is no metadata to read it from. A key that is absent
// from metadata that was read is a measured false.
func metadataBoolFlagIfRead(metadata map[string]any, key string) *bool {
	if metadata == nil {
		return nil
	}
	enabled := metadataBoolFlag(metadata, key)
	return &enabled
}
