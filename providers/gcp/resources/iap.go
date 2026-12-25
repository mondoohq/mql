// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"sync"

	iampb "cloud.google.com/go/iam/apiv1/iampb"
	iap "cloud.google.com/go/iap/apiv1"
	"cloud.google.com/go/iap/apiv1/iappb"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
)

func (g *mqlGcpProject) iap() (*mqlGcpProjectIapService, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	res, err := CreateResource(g.MqlRuntime, "gcp.project.iapService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.Id.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectIapService), nil
}

type mqlGcpProjectIapServiceInternal struct {
	cloudRunRegionsLock sync.Mutex
	// policies on the IAP resource above all Cloud Run services of a region, by
	// region
	cloudRunRegions map[string]*iapCloudRunRegion
}

func (g *mqlGcpProjectIapService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/iapService", g.ProjectId.Data), nil
}

// iamPolicy returns the IAM bindings on the project-wide IAP web resource,
// which governs who is allowed to pass through Identity-Aware Proxy to the
// project's IAP-secured web resources.
func (g *mqlGcpProjectIapService) iamPolicy() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(iap.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := iap.NewIdentityAwareProxyAdminClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	resource := fmt.Sprintf("projects/%s/iap_web", projectId)
	policy, err := client.GetIamPolicy(ctx, &iampb.GetIamPolicyRequest{Resource: resource, Options: &iampb.GetPolicyOptions{RequestedPolicyVersion: 3}})
	if err != nil {
		return nil, err
	}

	return iampbBindingsToMql(g.MqlRuntime, resource, policy.Bindings)
}

// iapCloudRunRegion is the IAP resource above all Cloud Run services of one
// region of a project. Its policy is read once and shared by those services.
type iapCloudRunRegion struct {
	runtime   *plugin.Runtime
	projectId string
	region    string

	lock   sync.Mutex
	policy plugin.TValue[[]any]
}

// cloudRunRegion returns the region's IAP resource, the same one on every call.
func (g *mqlGcpProjectIapService) cloudRunRegion(region string) *iapCloudRunRegion {
	g.cloudRunRegionsLock.Lock()
	defer g.cloudRunRegionsLock.Unlock()
	r, ok := g.cloudRunRegions[region]
	if !ok {
		if g.cloudRunRegions == nil {
			g.cloudRunRegions = map[string]*iapCloudRunRegion{}
		}
		r = &iapCloudRunRegion{runtime: g.MqlRuntime, projectId: g.ProjectId.Data, region: region}
		g.cloudRunRegions[region] = r
	}
	return r
}

// cached returns the region's IAM bindings, calling read the first time only. A
// failed read is kept as well.
func (r *iapCloudRunRegion) cached(read func() ([]any, error)) *plugin.TValue[[]any] {
	r.lock.Lock()
	defer r.lock.Unlock()
	return plugin.GetOrCompute(&r.policy, read)
}

func (r *iapCloudRunRegion) readIapPolicy() ([]any, error) {
	conn := r.runtime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(iap.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := iap.NewIdentityAwareProxyAdminClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	resource := fmt.Sprintf("projects/%s/iap_web/cloud_run-%s", r.projectId, r.region)
	policy, err := client.GetIamPolicy(ctx, &iampb.GetIamPolicyRequest{Resource: resource, Options: &iampb.GetPolicyOptions{RequestedPolicyVersion: 3}})
	if err != nil {
		return nil, err
	}
	return iampbBindingsToMql(r.runtime, resource, policy.Bindings)
}

// readIapPolicy returns the IAM bindings on the service's own IAP resource.
// Grants on the region's and the project's IAP resources apply to the service
// as well and are not part of it.
func (g *mqlGcpProjectCloudRunServiceService) readIapPolicy() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	if g.Region.Error != nil {
		return nil, g.Region.Error
	}
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(iap.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := iap.NewIdentityAwareProxyAdminClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	resource := fmt.Sprintf("projects/%s/iap_web/cloud_run-%s/services/%s", g.ProjectId.Data, g.Region.Data, g.Name.Data)
	policy, err := client.GetIamPolicy(ctx, &iampb.GetIamPolicyRequest{Resource: resource, Options: &iampb.GetPolicyOptions{RequestedPolicyVersion: 3}})
	if err != nil {
		return nil, err
	}
	return iampbBindingsToMql(g.MqlRuntime, resource, policy.Bindings)
}

// publicThroughIap answers publicInvocable for a service behind Identity-Aware
// Proxy: whether the proxy's IAM policy, on the service, its region or the
// project, lets the public through. A public grant in one settles it. Without
// one, all must have been read.
func (g *mqlGcpProjectCloudRunServiceService) publicThroughIap() (bool, error) {
	if g.ProjectId.Error != nil {
		return false, g.ProjectId.Error
	}
	if g.Region.Error != nil {
		return false, g.Region.Error
	}
	obj, err := CreateResource(g.MqlRuntime, "gcp.project.iapService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.ProjectId.Data),
	})
	if err != nil {
		return false, err
	}
	project := obj.(*mqlGcpProjectIapService)
	region := project.cloudRunRegion(g.Region.Data)

	var unread error
	var permission string
	for _, policy := range []struct {
		permission string
		read       func() *plugin.TValue[[]any]
	}{
		{"iap.webServices.getIamPolicy", func() *plugin.TValue[[]any] {
			return plugin.GetOrCompute(&g.iapPolicy, g.readIapPolicy)
		}},
		{"iap.webTypes.getIamPolicy", func() *plugin.TValue[[]any] {
			return region.cached(region.readIapPolicy)
		}},
		{"iap.web.getIamPolicy", project.GetIamPolicy},
	} {
		bindings := policy.read()
		if bindings.Error != nil {
			// A failure that is not a refusal is the one to report.
			if unread == nil || classifyRefusal(unread) != nil {
				unread, permission = bindings.Error, policy.permission
			}
			continue
		}
		public, err := iamPolicyHasPublicMember(bindings.Data)
		if err != nil || public {
			return public, err
		}
	}
	if unread != nil {
		return refusedRead(unread, &g.PublicInvocable, "could not read Identity-Aware Proxy IAM policy", permission)
	}
	return false, nil
}

func (g *mqlGcpProjectIapService) public() (bool, error) {
	return publicFromIamPolicy(&g.Public, g.GetIamPolicy())
}

// settings returns the access and application settings for the project-wide
// iap_web resource, including the reauth policy used to audit whether
// IAP-fronted apps require periodic re-authentication.
func (g *mqlGcpProjectIapService) settings() (any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(iap.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := iap.NewIdentityAwareProxyAdminClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	settings, err := client.GetIapSettings(ctx, &iappb.GetIapSettingsRequest{
		Name: fmt.Sprintf("projects/%s/iap_web", projectId),
	})
	if err != nil {
		return nil, err
	}
	return protoToDict(settings)
}

func (g *mqlGcpProjectIapService) brands() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(iap.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := iap.NewIdentityAwareProxyOAuthClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	// ListBrands is not paginated — returns all brands at once
	resp, err := client.ListBrands(ctx, &iappb.ListBrandsRequest{
		Parent: fmt.Sprintf("projects/%s", projectId),
	})
	if err != nil {
		return nil, err
	}

	var res []any
	for _, brand := range resp.Brands {
		mqlBrand, err := CreateResource(g.MqlRuntime, "gcp.project.iapService.brand", map[string]*llx.RawData{
			"projectId":        llx.StringData(projectId),
			"name":             llx.StringData(brand.Name),
			"applicationTitle": llx.StringData(brand.ApplicationTitle),
			"supportEmail":     llx.StringData(brand.SupportEmail),
			"orgInternalOnly":  llx.BoolData(brand.OrgInternalOnly),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlBrand)
	}

	return res, nil
}

func (g *mqlGcpProjectIapServiceBrand) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	if g.Name.Error != nil {
		return "", g.Name.Error
	}
	return fmt.Sprintf("gcp.project/%s/iapService.brand/%s", g.ProjectId.Data, g.Name.Data), nil
}

func (g *mqlGcpProjectIapServiceIdentityAwareProxyClient) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// clients lists the OAuth clients registered under this brand. The client
// secret is intentionally not exposed; only the identity (name, displayName)
// is surfaced for credential-hygiene audits.
func (g *mqlGcpProjectIapServiceBrand) clients() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	brandName := g.Name.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(iap.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := iap.NewIdentityAwareProxyOAuthClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	it := client.ListIdentityAwareProxyClients(ctx, &iappb.ListIdentityAwareProxyClientsRequest{
		Parent: brandName,
	})

	var res []any
	for {
		c, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, err
		}
		mqlClient, err := CreateResource(g.MqlRuntime, "gcp.project.iapService.identityAwareProxyClient", map[string]*llx.RawData{
			"name":        llx.StringData(c.GetName()),
			"displayName": llx.StringData(c.GetDisplayName()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlClient)
	}
	return res, nil
}

func (g *mqlGcpProjectIapService) tunnelDestGroups() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(iap.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := iap.NewIdentityAwareProxyAdminClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	it := client.ListTunnelDestGroups(ctx, &iappb.ListTunnelDestGroupsRequest{
		Parent: fmt.Sprintf("projects/%s/iap_tunnel/locations/-", projectId),
	})

	var res []any
	for {
		group, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, err
		}

		cidrs := make([]any, len(group.Cidrs))
		for i, c := range group.Cidrs {
			cidrs[i] = c
		}
		fqdns := make([]any, len(group.Fqdns))
		for i, f := range group.Fqdns {
			fqdns[i] = f
		}

		mqlGroup, err := CreateResource(g.MqlRuntime, "gcp.project.iapService.tunnelDestGroup", map[string]*llx.RawData{
			"projectId": llx.StringData(projectId),
			"name":      llx.StringData(group.Name),
			"cidrs":     llx.ArrayData(cidrs, types.String),
			"fqdns":     llx.ArrayData(fqdns, types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlGroup)
	}

	return res, nil
}

func (g *mqlGcpProjectIapServiceTunnelDestGroup) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	if g.Name.Error != nil {
		return "", g.Name.Error
	}
	return fmt.Sprintf("gcp.project/%s/iapService.tunnelDestGroup/%s", g.ProjectId.Data, g.Name.Data), nil
}
