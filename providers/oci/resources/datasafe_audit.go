// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/oracle/oci-go-sdk/v65/datasafe"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/oci/connection"
	"go.mondoo.com/mql/types"
)

// ociDataSafeTargetGroupType is the target type Data Safe reports for an audit
// profile or a security policy deployment that belongs to a target database
// group rather than to one target database. The audit profile and the
// deployment each have their own enum type, but both use this value.
const ociDataSafeTargetGroupType = "TARGET_DATABASE_GROUP"

// ociDataSafeSplitTarget sorts a targetId into the target database it names or
// the target database group it names, according to targetType.
//
// Both resources carry one targetId whose meaning depends on targetType.
// Target database groups are not modeled, so a group OCID passed to the
// targetDatabase accessor would never match and would read as "the target is
// not readable" instead of "this profile is for a group". An empty targetType
// is read as a target database: the field is optional and predates groups.
func ociDataSafeSplitTarget(targetType string, targetID *string) (databaseID string, groupID *string) {
	if targetType == ociDataSafeTargetGroupType {
		return "", targetID
	}
	return stringValue(targetID), nil
}

// ociDataSafeOverrideConditions maps the policy conditions a deployment lets
// the target override onto strings. An absent list is an empty one: the
// deployment then enforces the policy as defined.
func ociDataSafeOverrideConditions(conds []datasafe.SecurityPolicyDeploymentOverridePolicyConditionEnum) []any {
	res := make([]any, 0, len(conds))
	for _, c := range conds {
		res = append(res, string(c))
	}
	return res
}

// resolveOciDataSafeTargetDatabase finds a target database in the
// already-fetched target listing.
//
// Matched against the listing rather than through NewResource: the target has
// no init, and a per-item lookup would cost one call per profile, deployment or
// trail for records already in hand.
func resolveOciDataSafeTargetDatabase(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlOciDataSafeTargetDatabase]) (*mqlOciDataSafeTargetDatabase, error) {
	if id == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	obj, err := CreateResource(runtime, "oci.dataSafe", nil)
	if err != nil {
		return nil, err
	}
	targets := obj.(*mqlOciDataSafe).GetTargetDatabases()
	if targets.Error != nil {
		return nil, targets.Error
	}
	for _, raw := range targets.Data {
		if t, ok := raw.(*mqlOciDataSafeTargetDatabase); ok && t.Id.Data == id {
			return t, nil
		}
	}

	// A target in a compartment the caller cannot read or the filters exclude,
	// or one deregistered since, lands here.
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// ============================================================================
// auditProfiles — per-region ListAuditProfiles
// ============================================================================

type mqlOciDataSafeAuditProfileInternal struct {
	ociCompartmentRef
	cacheTargetDatabaseID string

	// One GetAuditProfile feeds every field the list summary lacks. ociLazy so
	// a profile we may not read is asked for once, not once per field.
	detail ociLazy[*datasafe.AuditProfile]
}

func (o *mqlOciDataSafeAuditProfile) id() (string, error) {
	return o.Id.Data, nil
}

func (o *mqlOciDataSafeAuditProfile) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.cacheCompartmentID, &o.Compartment)
}

// auditProfiles is one subtree call per region for the whole tenancy, narrowed
// to the compartments the filters admit.
func (o *mqlOciDataSafe) auditProfiles() ([]any, error) {
	items, err := o.listAuditProfiles()
	return ociKeepAdmitted(o.MqlRuntime, items, err)
}

func (o *mqlOciDataSafe) listAuditProfiles() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.OciConnection)
	regions, err := o.regionsList()
	if err != nil {
		return nil, err
	}

	tasks := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		regionId := region.Id.Data
		f := func() (jobpool.JobResult, error) {
			svc, err := conn.DataSafeClient(regionId)
			if err != nil {
				return nil, err
			}
			compartmentId, subtree := dataSafeFromTenantSubtree(conn.TenantID())
			items, err := ociPaginate(context.Background(), func(ctx context.Context, page *string) ([]datasafe.AuditProfileSummary, *string, error) {
				resp, err := svc.ListAuditProfiles(ctx, datasafe.ListAuditProfilesRequest{
					CompartmentId:          new(compartmentId),
					CompartmentIdInSubtree: subtree,
					Page:                   page,
				})
				if err != nil {
					return nil, nil, err
				}
				return resp.Items, resp.OpcNextPage, nil
			})
			if err != nil {
				log.Debug().Err(err).Str("region", regionId).Msg("could not list Data Safe audit profiles")
				return jobpool.JobResult([]any{}), nil
			}

			res := make([]any, 0, len(items))
			for i := range items {
				p := items[i]
				databaseID, groupID := ociDataSafeSplitTarget(string(p.TargetType), p.TargetId)
				mql, err := createOciResourceInCompartment(o.MqlRuntime, "oci.dataSafe.auditProfile", stringValue(p.CompartmentId), ociDataSafeAuditProfileArgs(regionId, &p, groupID))
				if err != nil {
					return nil, err
				}
				profile := mql.(*mqlOciDataSafeAuditProfile)
				profile.cacheTargetDatabaseID = databaseID
				res = append(res, profile)
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return o.gatherResults(tasks, nil)
}

// ociDataSafeAuditProfileArgs maps an audit profile summary onto its resource
// fields. Optional values stay null when the summary omits them: an absent
// paid-usage override or collected volume is not the same as false or zero.
func ociDataSafeAuditProfileArgs(region string, p *datasafe.AuditProfileSummary, groupID *string) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"id":                               llx.StringDataPtr(p.Id),
		"region":                           llx.StringData(region),
		"displayName":                      llx.StringDataPtr(p.DisplayName),
		"description":                      llx.StringDataPtr(p.Description),
		"targetType":                       llx.StringData(string(p.TargetType)),
		"targetDatabaseGroupId":            llx.StringDataPtr(groupID),
		"isPaidUsageEnabled":               llx.BoolDataPtr(p.IsPaidUsageEnabled),
		"isOverrideGlobalPaidUsage":        llx.BoolDataPtr(p.IsOverrideGlobalPaidUsage),
		"onlineMonths":                     llx.IntDataPtr(intPtrToInt64(p.OnlineMonths)),
		"offlineMonths":                    llx.IntDataPtr(intPtrToInt64(p.OfflineMonths)),
		"isOverrideGlobalRetentionSetting": llx.BoolDataPtr(p.IsOverrideGlobalRetentionSetting),
		"auditCollectedVolume":             llx.IntDataPtr(p.AuditCollectedVolume),
		"lifecycleState":                   llx.StringData(string(p.LifecycleState)),
		"lifecycleDetails":                 llx.StringDataPtr(p.LifecycleDetails),
		"created":                          sdkTimeData(p.TimeCreated),
		"timeUpdated":                      sdkTimeData(p.TimeUpdated),
		"freeformTags":                     llx.MapData(strMapToAny(p.FreeformTags), types.String),
		"definedTags":                      llx.MapData(definedTagsToAny(p.DefinedTags), types.Any),
	}
}

func (o *mqlOciDataSafeAuditProfile) targetDatabase() (*mqlOciDataSafeTargetDatabase, error) {
	return resolveOciDataSafeTargetDatabase(o.MqlRuntime, o.cacheTargetDatabaseID, &o.TargetDatabase)
}

func (o *mqlOciDataSafeAuditProfile) getDetail() (*datasafe.AuditProfile, error) {
	return o.detail.get(func() (*datasafe.AuditProfile, error) {
		conn := o.MqlRuntime.Connection.(*connection.OciConnection)
		svc, err := conn.DataSafeClient(o.Region.Data)
		if err != nil {
			return nil, err
		}
		resp, err := svc.GetAuditProfile(context.Background(), datasafe.GetAuditProfileRequest{
			AuditProfileId: new(o.Id.Data),
		})
		if err != nil {
			return nil, err
		}
		return &resp.AuditProfile, nil
	})
}

// ociStringOrNull answers a computed string field with the value, or marks the
// field null when the API left it out.
func ociStringOrNull(v *string, field *plugin.TValue[string]) (string, error) {
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *v, nil
}

func (o *mqlOciDataSafeAuditProfile) onlineMonthsSource() (string, error) {
	d, err := o.getDetail()
	if err != nil {
		return "", err
	}
	return ociStringOrNull(d.OnlineMonthsSource, &o.OnlineMonthsSource)
}

func (o *mqlOciDataSafeAuditProfile) offlineMonthsSource() (string, error) {
	d, err := o.getDetail()
	if err != nil {
		return "", err
	}
	return ociStringOrNull(d.OfflineMonthsSource, &o.OfflineMonthsSource)
}

func (o *mqlOciDataSafeAuditProfile) paidUsageSource() (string, error) {
	d, err := o.getDetail()
	if err != nil {
		return "", err
	}
	return ociStringOrNull(d.PaidUsageSource, &o.PaidUsageSource)
}

// isAuditTrailCollectionContinuedAfterMemberRemoval applies only to target
// database group profiles, and the API omits it elsewhere. Absent is null, not
// false: false would claim collection stops for a profile the setting does not
// apply to.
func (o *mqlOciDataSafeAuditProfile) isAuditTrailCollectionContinuedAfterMemberRemoval() (bool, error) {
	d, err := o.getDetail()
	if err != nil {
		return false, err
	}
	if d.IsAuditTrailCollectionContinuedAfterMemberRemoval == nil {
		o.IsAuditTrailCollectionContinuedAfterMemberRemoval.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *d.IsAuditTrailCollectionContinuedAfterMemberRemoval, nil
}

// auditTrails comes with the profile detail, so the trails cost no call beyond
// the one the other detail fields share.
func (o *mqlOciDataSafeAuditProfile) auditTrails() ([]any, error) {
	d, err := o.getDetail()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(d.AuditTrails))
	for i := range d.AuditTrails {
		t := d.AuditTrails[i]
		mql, err := CreateResource(o.MqlRuntime, "oci.dataSafe.auditTrail", ociDataSafeAuditTrailArgs(&t))
		if err != nil {
			return nil, err
		}
		trail := mql.(*mqlOciDataSafeAuditTrail)
		trail.cacheTargetDatabaseID = stringValue(t.TargetId)
		res = append(res, trail)
	}
	return res, nil
}

// ============================================================================
// auditTrail
// ============================================================================

type mqlOciDataSafeAuditTrailInternal struct {
	cacheTargetDatabaseID string
}

func (o *mqlOciDataSafeAuditTrail) id() (string, error) {
	return o.Id.Data, nil
}

// ociDataSafeAuditTrailArgs maps an audit trail onto its resource fields.
func ociDataSafeAuditTrailArgs(t *datasafe.AuditTrail) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"id":                   llx.StringDataPtr(t.Id),
		"displayName":          llx.StringDataPtr(t.DisplayName),
		"description":          llx.StringDataPtr(t.Description),
		"status":               llx.StringData(string(t.Status)),
		"trailLocation":        llx.StringDataPtr(t.TrailLocation),
		"trailSource":          llx.StringData(string(t.TrailSource)),
		"isAutoPurgeEnabled":   llx.BoolDataPtr(t.IsAutoPurgeEnabled),
		"auditCollectionStart": sdkTimeData(t.AuditCollectionStartTime),
		"lastCollected":        sdkTimeData(t.TimeLastCollected),
		"lifecycleState":       llx.StringData(string(t.LifecycleState)),
		"lifecycleDetails":     llx.StringDataPtr(t.LifecycleDetails),
		"created":              sdkTimeData(t.TimeCreated),
		"timeUpdated":          sdkTimeData(t.TimeUpdated),
	}
}

func (o *mqlOciDataSafeAuditTrail) targetDatabase() (*mqlOciDataSafeTargetDatabase, error) {
	return resolveOciDataSafeTargetDatabase(o.MqlRuntime, o.cacheTargetDatabaseID, &o.TargetDatabase)
}

// ============================================================================
// securityPolicyDeployments — per-region ListSecurityPolicyDeployments
// ============================================================================

type mqlOciDataSafeSecurityPolicyDeploymentInternal struct {
	ociCompartmentRef
	cacheTargetDatabaseID string
}

func (o *mqlOciDataSafeSecurityPolicyDeployment) id() (string, error) {
	return o.Id.Data, nil
}

func (o *mqlOciDataSafeSecurityPolicyDeployment) compartment() (*mqlOciCompartment, error) {
	return resolveOciCompartment(o.MqlRuntime, o.cacheCompartmentID, &o.Compartment)
}

func (o *mqlOciDataSafeSecurityPolicyDeployment) targetDatabase() (*mqlOciDataSafeTargetDatabase, error) {
	return resolveOciDataSafeTargetDatabase(o.MqlRuntime, o.cacheTargetDatabaseID, &o.TargetDatabase)
}

// securityPolicyDeployments is one subtree call per region for the whole
// tenancy, narrowed to the compartments the filters admit.
func (o *mqlOciDataSafe) securityPolicyDeployments() ([]any, error) {
	items, err := o.listSecurityPolicyDeployments()
	return ociKeepAdmitted(o.MqlRuntime, items, err)
}

func (o *mqlOciDataSafe) listSecurityPolicyDeployments() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.OciConnection)
	regions, err := o.regionsList()
	if err != nil {
		return nil, err
	}

	tasks := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		regionId := region.Id.Data
		f := func() (jobpool.JobResult, error) {
			svc, err := conn.DataSafeClient(regionId)
			if err != nil {
				return nil, err
			}
			compartmentId, subtree := dataSafeFromTenantSubtree(conn.TenantID())
			items, err := ociPaginate(context.Background(), func(ctx context.Context, page *string) ([]datasafe.SecurityPolicyDeploymentSummary, *string, error) {
				resp, err := svc.ListSecurityPolicyDeployments(ctx, datasafe.ListSecurityPolicyDeploymentsRequest{
					CompartmentId:          new(compartmentId),
					CompartmentIdInSubtree: subtree,
					Page:                   page,
				})
				if err != nil {
					return nil, nil, err
				}
				return resp.Items, resp.OpcNextPage, nil
			})
			if err != nil {
				log.Debug().Err(err).Str("region", regionId).Msg("could not list Data Safe security policy deployments")
				return jobpool.JobResult([]any{}), nil
			}
			if len(items) == 0 {
				return jobpool.JobResult([]any{}), nil
			}

			// The deployment summary names its policy by OCID only. One policy
			// listing per region gives every deployment its policy name; a
			// failure leaves the names null rather than dropping the
			// deployments.
			policyNames, err := ociDataSafeSecurityPolicyNames(svc, compartmentId, subtree)
			if err != nil {
				log.Debug().Err(err).Str("region", regionId).Msg("could not list Data Safe security policies")
			}

			res := make([]any, 0, len(items))
			for i := range items {
				d := items[i]
				databaseID, groupID := ociDataSafeSplitTarget(string(d.TargetType), d.TargetId)
				args := ociDataSafeSecurityPolicyDeploymentArgs(regionId, &d, groupID, policyNames)
				mql, err := createOciResourceInCompartment(o.MqlRuntime, "oci.dataSafe.securityPolicyDeployment", stringValue(d.CompartmentId), args)
				if err != nil {
					return nil, err
				}
				dep := mql.(*mqlOciDataSafeSecurityPolicyDeployment)
				dep.cacheTargetDatabaseID = databaseID
				res = append(res, dep)
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return o.gatherResults(tasks, nil)
}

func ociDataSafeSecurityPolicyNames(svc *datasafe.DataSafeClient, compartmentId string, subtree *bool) (map[string]string, error) {
	items, err := ociPaginate(context.Background(), func(ctx context.Context, page *string) ([]datasafe.SecurityPolicySummary, *string, error) {
		resp, err := svc.ListSecurityPolicies(ctx, datasafe.ListSecurityPoliciesRequest{
			CompartmentId:          new(compartmentId),
			CompartmentIdInSubtree: subtree,
			Page:                   page,
		})
		if err != nil {
			return nil, nil, err
		}
		return resp.Items, resp.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(items))
	for _, p := range items {
		if p.Id != nil && p.DisplayName != nil {
			names[*p.Id] = *p.DisplayName
		}
	}
	return names, nil
}

// ociDataSafeSecurityPolicyDeploymentArgs maps a deployment summary onto its
// resource fields. policyNames may be nil when the policy listing failed; the
// policy name is then null, not empty.
func ociDataSafeSecurityPolicyDeploymentArgs(region string, d *datasafe.SecurityPolicyDeploymentSummary, groupID *string, policyNames map[string]string) map[string]*llx.RawData {
	policyName := llx.NilData
	if name, ok := policyNames[stringValue(d.SecurityPolicyId)]; ok {
		policyName = llx.StringData(name)
	}
	return map[string]*llx.RawData{
		"id":                       llx.StringDataPtr(d.Id),
		"region":                   llx.StringData(region),
		"displayName":              llx.StringDataPtr(d.DisplayName),
		"description":              llx.StringDataPtr(d.Description),
		"targetType":               llx.StringData(string(d.TargetType)),
		"targetDatabaseGroupId":    llx.StringDataPtr(groupID),
		"securityPolicyId":         llx.StringDataPtr(d.SecurityPolicyId),
		"securityPolicyName":       policyName,
		"overridePolicyConditions": llx.ArrayData(ociDataSafeOverrideConditions(d.OverridePolicyConditions), types.String),
		"lifecycleState":           llx.StringData(string(d.LifecycleState)),
		"lifecycleDetails":         llx.StringDataPtr(d.LifecycleDetails),
		"deployed":                 sdkTimeData(d.TimeDeployed),
		"created":                  sdkTimeData(d.TimeCreated),
		"timeUpdated":              sdkTimeData(d.TimeUpdated),
		"freeformTags":             llx.MapData(strMapToAny(d.FreeformTags), types.String),
		"definedTags":              llx.MapData(definedTagsToAny(d.DefinedTags), types.Any),
	}
}
