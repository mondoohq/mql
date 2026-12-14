// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/opensearchserverless"
	"github.com/aws/aws-sdk-go-v2/service/opensearchserverless/document"
	aosstypes "github.com/aws/aws-sdk-go-v2/service/opensearchserverless/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

// aossBatchGetLimit is the most IDs the BatchGetVpcEndpoint and
// BatchGetCollectionGroup calls accept in one request.
const aossBatchGetLimit = 100

// --- security configurations ---

func (a *mqlAwsOpensearchserverless) securityConfigs() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "opensearchserverless", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.OpenSearchServerless(region)
		res := []any{}
		// The list call requires a type, so each type is listed on its own.
		for _, configType := range aosstypes.SecurityConfigType("").Values() {
			paginator := opensearchserverless.NewListSecurityConfigsPaginator(svc, &opensearchserverless.ListSecurityConfigsInput{
				Type: configType,
			})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					return nil, err
				}
				for _, c := range page.SecurityConfigSummaries {
					id := convert.ToValue(c.Id)
					t := string(c.Type)
					if t == "" {
						t = string(configType)
					}
					mqlConfig, err := CreateResource(a.MqlRuntime, ResourceAwsOpensearchserverlessSecurityConfig, map[string]*llx.RawData{
						"__id":          llx.StringData("aws.opensearchserverless.securityConfig/" + region + "/" + id),
						"id":            llx.StringData(id),
						"type":          llx.StringData(t),
						"region":        llx.StringData(region),
						"description":   llx.StringDataPtr(c.Description),
						"configVersion": llx.StringDataPtr(c.ConfigVersion),
						"createdAt":     llx.TimeDataPtr(aossTime(c.CreatedDate)),
						"updatedAt":     llx.TimeDataPtr(aossTime(c.LastModifiedDate)),
					})
					if err != nil {
						return nil, err
					}
					res = append(res, mqlConfig)
				}
			}
		}
		return res, nil
	})
}

type mqlAwsOpensearchserverlessSecurityConfigInternal struct {
	detailLock    sync.Mutex
	detailFetched bool
	detail        aossSecurityConfigDetail
}

func (a *mqlAwsOpensearchserverlessSecurityConfig) id() (string, error) {
	return a.__id, nil
}

// aossSecurityConfigDetail is what the type-specific fields read from a
// security configuration. Every member is nil when the configuration does not
// report it, which includes every member that belongs to another type.
type aossSecurityConfigDetail struct {
	samlSessionTimeout   *int32
	samlUserAttribute    *string
	samlGroupAttribute   *string
	samlEntityID         *string
	idcInstanceArn       *string
	idcApplicationArn    *string
	idcUserAttribute     *string
	idcGroupAttribute    *string
	iamFedUserAttribute  *string
	iamFedGroupAttribute *string
}

func decodeAossSecurityConfig(d *aosstypes.SecurityConfigDetail) aossSecurityConfigDetail {
	res := aossSecurityConfigDetail{}
	if d == nil {
		return res
	}
	if s := d.SamlOptions; s != nil {
		res.samlSessionTimeout = s.SessionTimeout
		res.samlUserAttribute = s.UserAttribute
		res.samlGroupAttribute = s.GroupAttribute
		res.samlEntityID = s.OpenSearchServerlessEntityId
	}
	if idc := d.IamIdentityCenterOptions; idc != nil {
		res.idcInstanceArn = idc.InstanceArn
		res.idcApplicationArn = idc.ApplicationArn
		res.idcUserAttribute = nonEmptyEnum(idc.UserAttribute)
		res.idcGroupAttribute = nonEmptyEnum(idc.GroupAttribute)
	}
	if f := d.IamFederationOptions; f != nil {
		res.iamFedUserAttribute = f.UserAttribute
		res.iamFedGroupAttribute = f.GroupAttribute
	}
	return res
}

func (a *mqlAwsOpensearchserverlessSecurityConfig) fetchDetail() (*aossSecurityConfigDetail, error) {
	a.detailLock.Lock()
	defer a.detailLock.Unlock()
	if a.detailFetched {
		return &a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.OpenSearchServerless(a.Region.Data)
	id := a.Id.Data
	out, err := svc.GetSecurityConfig(context.Background(), &opensearchserverless.GetSecurityConfigInput{Id: &id})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("aoss:GetSecurityConfig"))
		}
		return nil, err
	}
	a.detail = decodeAossSecurityConfig(out.SecurityConfigDetail)
	a.detailFetched = true
	return &a.detail, nil
}

// securityConfigString reads one optional string of the configuration's
// detail into field, null when the configuration does not report it.
func (a *mqlAwsOpensearchserverlessSecurityConfig) securityConfigString(field *plugin.TValue[string], pick func(*aossSecurityConfigDetail) *string) (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	v := pick(d)
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *v, nil
}

func (a *mqlAwsOpensearchserverlessSecurityConfig) samlSessionTimeout() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if d.samlSessionTimeout == nil {
		a.SamlSessionTimeout.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*d.samlSessionTimeout), nil
}

func (a *mqlAwsOpensearchserverlessSecurityConfig) samlUserAttribute() (string, error) {
	return a.securityConfigString(&a.SamlUserAttribute, func(d *aossSecurityConfigDetail) *string { return d.samlUserAttribute })
}

func (a *mqlAwsOpensearchserverlessSecurityConfig) samlGroupAttribute() (string, error) {
	return a.securityConfigString(&a.SamlGroupAttribute, func(d *aossSecurityConfigDetail) *string { return d.samlGroupAttribute })
}

func (a *mqlAwsOpensearchserverlessSecurityConfig) samlEntityId() (string, error) {
	return a.securityConfigString(&a.SamlEntityId, func(d *aossSecurityConfigDetail) *string { return d.samlEntityID })
}

func (a *mqlAwsOpensearchserverlessSecurityConfig) identityCenterUserAttribute() (string, error) {
	return a.securityConfigString(&a.IdentityCenterUserAttribute, func(d *aossSecurityConfigDetail) *string { return d.idcUserAttribute })
}

func (a *mqlAwsOpensearchserverlessSecurityConfig) identityCenterGroupAttribute() (string, error) {
	return a.securityConfigString(&a.IdentityCenterGroupAttribute, func(d *aossSecurityConfigDetail) *string { return d.idcGroupAttribute })
}

func (a *mqlAwsOpensearchserverlessSecurityConfig) iamFederationUserAttribute() (string, error) {
	return a.securityConfigString(&a.IamFederationUserAttribute, func(d *aossSecurityConfigDetail) *string { return d.iamFedUserAttribute })
}

func (a *mqlAwsOpensearchserverlessSecurityConfig) iamFederationGroupAttribute() (string, error) {
	return a.securityConfigString(&a.IamFederationGroupAttribute, func(d *aossSecurityConfigDetail) *string { return d.iamFedGroupAttribute })
}

// identitycenterInstanceByArn finds an Identity Center instance in the
// already-listed instances, nil when the account cannot see it.
func identitycenterInstanceByArn(runtime *plugin.Runtime, instanceArn string) (*mqlAwsIdentitycenterInstance, error) {
	if instanceArn == "" {
		return nil, nil
	}
	obj, err := CreateResource(runtime, ResourceAwsIdentitycenter, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	instances := obj.(*mqlAwsIdentitycenter).GetInstances()
	if instances.Error != nil {
		return nil, instances.Error
	}
	for _, raw := range instances.Data {
		if inst, ok := raw.(*mqlAwsIdentitycenterInstance); ok && inst.Arn.Data == instanceArn {
			return inst, nil
		}
	}
	return nil, nil
}

func (a *mqlAwsOpensearchserverlessSecurityConfig) identityCenterInstance() (*mqlAwsIdentitycenterInstance, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	inst, err := identitycenterInstanceByArn(a.MqlRuntime, convert.ToValue(d.idcInstanceArn))
	if err != nil {
		return nil, err
	}
	if inst == nil {
		a.IdentityCenterInstance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return inst, nil
}

func (a *mqlAwsOpensearchserverlessSecurityConfig) identityCenterApplication() (*mqlAwsIdentitycenterApplication, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	appArn := convert.ToValue(d.idcApplicationArn)
	var inst *mqlAwsIdentitycenterInstance
	if appArn != "" {
		inst, err = identitycenterInstanceByArn(a.MqlRuntime, convert.ToValue(d.idcInstanceArn))
		if err != nil {
			return nil, err
		}
	}
	if inst != nil {
		apps := inst.GetApplications()
		if apps.Error != nil {
			return nil, apps.Error
		}
		for _, raw := range apps.Data {
			if app, ok := raw.(*mqlAwsIdentitycenterApplication); ok && app.Arn.Data == appArn {
				return app, nil
			}
		}
	}
	a.IdentityCenterApplication.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// --- lifecycle policies ---

func (a *mqlAwsOpensearchserverless) lifecyclePolicies() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "opensearchserverless", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.OpenSearchServerless(region)
		res := []any{}
		for _, policyType := range aosstypes.LifecyclePolicyType("").Values() {
			paginator := opensearchserverless.NewListLifecyclePoliciesPaginator(svc, &opensearchserverless.ListLifecyclePoliciesInput{
				Type: policyType,
			})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					return nil, err
				}
				for _, p := range page.LifecyclePolicySummaries {
					name := convert.ToValue(p.Name)
					t := string(p.Type)
					if t == "" {
						t = string(policyType)
					}
					mqlPolicy, err := CreateResource(a.MqlRuntime, ResourceAwsOpensearchserverlessLifecyclePolicy, map[string]*llx.RawData{
						"__id":          llx.StringData("aws.opensearchserverless.lifecyclePolicy/" + region + "/" + t + "/" + name),
						"name":          llx.StringData(name),
						"type":          llx.StringData(t),
						"region":        llx.StringData(region),
						"description":   llx.StringDataPtr(p.Description),
						"policyVersion": llx.StringDataPtr(p.PolicyVersion),
						"createdAt":     llx.TimeDataPtr(aossTime(p.CreatedDate)),
						"updatedAt":     llx.TimeDataPtr(aossTime(p.LastModifiedDate)),
					})
					if err != nil {
						return nil, err
					}
					res = append(res, mqlPolicy)
				}
			}
		}
		return res, nil
	})
}

type mqlAwsOpensearchserverlessLifecyclePolicyInternal struct {
	policyCache aossPolicyCache
}

func (a *mqlAwsOpensearchserverlessLifecyclePolicy) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsOpensearchserverlessLifecyclePolicy) fetchPolicy() (any, *aossPolicySummary, error) {
	return a.policyCache.load("aoss:BatchGetLifecyclePolicy", func() (document.Interface, error) {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		svc := conn.OpenSearchServerless(a.Region.Data)
		name := a.Name.Data
		out, err := svc.BatchGetLifecyclePolicy(context.Background(), &opensearchserverless.BatchGetLifecyclePolicyInput{
			Identifiers: []aosstypes.LifecyclePolicyIdentifier{{
				Name: &name,
				Type: aosstypes.LifecyclePolicyType(a.Type.Data),
			}},
		})
		if err != nil {
			return nil, err
		}
		for _, d := range out.LifecyclePolicyDetails {
			if convert.ToValue(d.Name) == name {
				return d.Policy, nil
			}
		}
		return nil, nil
	})
}

func (a *mqlAwsOpensearchserverlessLifecyclePolicy) policy() (any, error) {
	doc, _, err := a.fetchPolicy()
	if err != nil {
		return nil, err
	}
	if doc == nil {
		a.Policy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return doc, nil
}

func (a *mqlAwsOpensearchserverlessLifecyclePolicy) resources() ([]any, error) {
	_, sum, err := a.fetchPolicy()
	if err != nil {
		return nil, err
	}
	if sum == nil {
		a.Resources.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return sum.resources, nil
}

// --- VPC endpoints ---

func (a *mqlAwsOpensearchserverless) vpcEndpoints() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "opensearchserverless", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.OpenSearchServerless(region)
		ids := []string{}
		paginator := opensearchserverless.NewListVpcEndpointsPaginator(svc, &opensearchserverless.ListVpcEndpointsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, ep := range page.VpcEndpointSummaries {
				if id := convert.ToValue(ep.Id); id != "" {
					ids = append(ids, id)
				}
			}
		}

		res := []any{}
		for _, batch := range chunkStrings(ids, aossBatchGetLimit) {
			out, err := svc.BatchGetVpcEndpoint(ctx, &opensearchserverless.BatchGetVpcEndpointInput{Ids: batch})
			if err != nil {
				return nil, err
			}
			for _, d := range out.VpcEndpointDetails {
				mqlEp, err := CreateResource(a.MqlRuntime, ResourceAwsOpensearchserverlessVpcEndpoint, map[string]*llx.RawData{
					"__id":           llx.StringData("aws.opensearchserverless.vpcEndpoint/" + region + "/" + convert.ToValue(d.Id)),
					"id":             llx.StringDataPtr(d.Id),
					"name":           llx.StringDataPtr(d.Name),
					"region":         llx.StringData(region),
					"status":         llx.StringDataPtr(nonEmptyEnum(d.Status)),
					"createdAt":      llx.TimeDataPtr(aossTime(d.CreatedDate)),
					"failureCode":    llx.StringData(convert.ToValue(d.FailureCode)),
					"failureMessage": llx.StringData(convert.ToValue(d.FailureMessage)),
				})
				if err != nil {
					return nil, err
				}
				e := mqlEp.(*mqlAwsOpensearchserverlessVpcEndpoint)
				e.cacheVpcID = convert.ToValue(d.VpcId)
				e.cacheSubnetIDs = d.SubnetIds
				e.cacheSecurityGroupIDs = d.SecurityGroupIds
				res = append(res, e)
			}
		}
		return res, nil
	})
}

type mqlAwsOpensearchserverlessVpcEndpointInternal struct {
	cacheVpcID            string
	cacheSubnetIDs        []string
	cacheSecurityGroupIDs []string
}

func (a *mqlAwsOpensearchserverlessVpcEndpoint) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsOpensearchserverlessVpcEndpoint) vpc() (*mqlAwsVpc, error) {
	return osisVpcRef(a.MqlRuntime, a.Region.Data, a.cacheVpcID, &a.Vpc)
}

func (a *mqlAwsOpensearchserverlessVpcEndpoint) subnets() ([]any, error) {
	return resolvePipeSubnetsByID(a.MqlRuntime, a.Region.Data, a.cacheSubnetIDs)
}

func (a *mqlAwsOpensearchserverlessVpcEndpoint) securityGroups() ([]any, error) {
	return resolvePipeSecurityGroupsByID(a.MqlRuntime, a.Region.Data, a.cacheSecurityGroupIDs)
}

// aossVpcEndpointsByID resolves OpenSearch Serverless VPC endpoint IDs in a
// region against the already-listed endpoints. IDs naming no listed endpoint
// are skipped.
func aossVpcEndpointsByID(runtime *plugin.Runtime, region string, ids []string) ([]any, error) {
	res := []any{}
	if len(ids) == 0 {
		return res, nil
	}
	obj, err := CreateResource(runtime, ResourceAwsOpensearchserverless, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	eps := obj.(*mqlAwsOpensearchserverless).GetVpcEndpoints()
	if eps.Error != nil {
		return nil, eps.Error
	}
	byID := map[string]any{}
	for _, raw := range eps.Data {
		if ep, ok := raw.(*mqlAwsOpensearchserverlessVpcEndpoint); ok && ep.Region.Data == region {
			byID[ep.Id.Data] = ep
		}
	}
	for _, id := range ids {
		if ep, ok := byID[id]; ok {
			res = append(res, ep)
		}
	}
	return res, nil
}

// anyStrings keeps the strings of a []any.
func anyStrings(in []any) []string {
	res := make([]string, 0, len(in))
	for _, v := range in {
		if s, ok := v.(string); ok {
			res = append(res, s)
		}
	}
	return res
}

func (a *mqlAwsOpensearchserverlessCollection) sourceVpcEndpoints() ([]any, error) {
	net, err := a.fetchNetwork()
	if err != nil {
		return nil, err
	}
	if net.unknown {
		a.SourceVpcEndpoints.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return aossVpcEndpointsByID(a.MqlRuntime, a.Region.Data, anyStrings(net.sourceVpces))
}

func (a *mqlAwsOpensearchserverlessSecurityPolicy) sourceVpcEndpoints() ([]any, error) {
	if !a.isNetwork() {
		a.SourceVpcEndpoints.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	_, sum, err := a.fetchPolicy()
	if err != nil {
		return nil, err
	}
	if sum == nil {
		a.SourceVpcEndpoints.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return aossVpcEndpointsByID(a.MqlRuntime, a.Region.Data, anyStrings(sum.sourceVpces))
}

// --- collection groups ---

func (a *mqlAwsOpensearchserverless) collectionGroups() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "opensearchserverless", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.OpenSearchServerless(region)
		ids := []string{}
		paginator := opensearchserverless.NewListCollectionGroupsPaginator(svc, &opensearchserverless.ListCollectionGroupsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, g := range page.CollectionGroupSummaries {
				if id := convert.ToValue(g.Id); id != "" {
					ids = append(ids, id)
				}
			}
		}

		res := []any{}
		for _, batch := range chunkStrings(ids, aossBatchGetLimit) {
			out, err := svc.BatchGetCollectionGroup(ctx, &opensearchserverless.BatchGetCollectionGroupInput{Ids: batch})
			if err != nil {
				return nil, err
			}
			for _, g := range out.CollectionGroupDetails {
				mqlGroup, err := CreateResource(a.MqlRuntime, ResourceAwsOpensearchserverlessCollectionGroup, aossCollectionGroupArgs(region, g))
				if err != nil {
					return nil, err
				}
				res = append(res, mqlGroup)
			}
		}
		return res, nil
	})
}

// aossCapacity reads one capacity value, nil when absent.
func aossCapacity(v *float32) *llx.RawData {
	return llx.FloatDataPtr(v)
}

func aossCollectionGroupArgs(region string, g aosstypes.CollectionGroupDetail) map[string]*llx.RawData {
	limits := g.CapacityLimits
	if limits == nil {
		limits = &aosstypes.CollectionGroupCapacityLimits{}
	}
	var indexing, search *aosstypes.CapacityDetails
	if g.CurrentCapacity != nil {
		indexing = g.CurrentCapacity.Indexing
		search = g.CurrentCapacity.Search
	}
	var indexingCapacity, searchCapacity *float32
	var indexingStatus, searchStatus *string
	if indexing != nil {
		indexingCapacity = indexing.CapacityInOcu
		indexingStatus = nonEmptyEnum(indexing.AutoscalingStatus)
	}
	if search != nil {
		searchCapacity = search.CapacityInOcu
		searchStatus = nonEmptyEnum(search.AutoscalingStatus)
	}
	tags := map[string]any{}
	for _, t := range g.Tags {
		if t.Key != nil {
			tags[*t.Key] = convert.ToValue(t.Value)
		}
	}
	return map[string]*llx.RawData{
		"__id":                      llx.StringDataPtr(g.Arn),
		"arn":                       llx.StringDataPtr(g.Arn),
		"id":                        llx.StringDataPtr(g.Id),
		"name":                      llx.StringDataPtr(g.Name),
		"region":                    llx.StringData(region),
		"description":               llx.StringData(convert.ToValue(g.Description)),
		"generation":                llx.StringDataPtr(nonEmptyEnum(g.Generation)),
		"standbyReplicasEnabled":    llx.BoolData(g.StandbyReplicas == aosstypes.StandbyReplicasEnabled),
		"numberOfCollections":       llx.IntDataPtr(g.NumberOfCollections),
		"minIndexingCapacity":       aossCapacity(limits.MinIndexingCapacityInOCU),
		"maxIndexingCapacity":       aossCapacity(limits.MaxIndexingCapacityInOCU),
		"minSearchCapacity":         aossCapacity(limits.MinSearchCapacityInOCU),
		"maxSearchCapacity":         aossCapacity(limits.MaxSearchCapacityInOCU),
		"currentIndexingCapacity":   aossCapacity(indexingCapacity),
		"currentSearchCapacity":     aossCapacity(searchCapacity),
		"indexingAutoscalingStatus": llx.StringDataPtr(indexingStatus),
		"searchAutoscalingStatus":   llx.StringDataPtr(searchStatus),
		"createdAt":                 llx.TimeDataPtr(aossTime(g.CreatedDate)),
		"tags":                      llx.MapData(tags, types.String),
	}
}

func (a *mqlAwsOpensearchserverlessCollectionGroup) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsOpensearchserverlessCollectionGroup) collections() ([]any, error) {
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsOpensearchserverless, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	cols := obj.(*mqlAwsOpensearchserverless).GetCollections()
	if cols.Error != nil {
		return nil, cols.Error
	}
	res := []any{}
	for _, raw := range cols.Data {
		c, ok := raw.(*mqlAwsOpensearchserverlessCollection)
		if ok && c.Region.Data == a.Region.Data && c.CollectionGroupName.Data != "" && c.CollectionGroupName.Data == a.Name.Data {
			res = append(res, c)
		}
	}
	return res, nil
}

func (a *mqlAwsOpensearchserverlessCollection) collectionGroup() (*mqlAwsOpensearchserverlessCollectionGroup, error) {
	name := a.CollectionGroupName.Data
	if name != "" {
		obj, err := CreateResource(a.MqlRuntime, ResourceAwsOpensearchserverless, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}
		groups := obj.(*mqlAwsOpensearchserverless).GetCollectionGroups()
		if groups.Error != nil {
			return nil, groups.Error
		}
		for _, raw := range groups.Data {
			g, ok := raw.(*mqlAwsOpensearchserverlessCollectionGroup)
			if ok && g.Region.Data == a.Region.Data && g.Name.Data == name {
				return g, nil
			}
		}
	}
	a.CollectionGroup.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// --- account settings ---

func (a *mqlAwsOpensearchserverless) accountSettings() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "opensearchserverless", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.OpenSearchServerless(region)
		out, err := svc.GetAccountSettings(ctx, &opensearchserverless.GetAccountSettingsInput{})
		if err != nil {
			return nil, err
		}
		var maxIndexing, maxSearch *int32
		if out.AccountSettingsDetail != nil && out.AccountSettingsDetail.CapacityLimits != nil {
			maxIndexing = out.AccountSettingsDetail.CapacityLimits.MaxIndexingCapacityInOCU
			maxSearch = out.AccountSettingsDetail.CapacityLimits.MaxSearchCapacityInOCU
		}
		res, err := CreateResource(a.MqlRuntime, ResourceAwsOpensearchserverlessAccountSetting, map[string]*llx.RawData{
			"__id":                llx.StringData(fmt.Sprintf("aws.opensearchserverless.accountSetting/%s", region)),
			"region":              llx.StringData(region),
			"maxIndexingCapacity": llx.IntDataPtr(maxIndexing),
			"maxSearchCapacity":   llx.IntDataPtr(maxSearch),
		})
		if err != nil {
			return nil, err
		}
		return []any{res}, nil
	})
}

func (a *mqlAwsOpensearchserverlessAccountSetting) id() (string, error) {
	return a.__id, nil
}
