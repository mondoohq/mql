// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cf_types "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
)

func (a *mqlAwsCloudformation) extensions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	regions, err := conn.Regions()
	if err != nil {
		return nil, err
	}

	tasks := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			svc := conn.CloudFormation(region)
			ctx := context.Background()
			summaries := []cf_types.TypeSummary{}
			// ListTypes lists one kind of extension per call, so each kind
			// the SDK knows is listed in turn.
			for _, kind := range cf_types.RegistryType("").Values() {
				paginator := cloudformation.NewListTypesPaginator(svc, &cloudformation.ListTypesInput{
					Visibility: cf_types.VisibilityPrivate,
					Type:       kind,
				})
				for paginator.HasMorePages() {
					page, err := paginator.NextPage(ctx)
					if err != nil {
						if Is400AccessDeniedError(err) || IsServiceNotAvailableInRegionError(err) {
							log.Debug().Str("region", region).Err(err).Msg("cloudformation>extensions>skipping region")
							return jobpool.JobResult(regionTypeSummaries{region: region, summaries: dedupeTypeSummaries(summaries)}), nil
						}
						return nil, err
					}
					summaries = append(summaries, page.TypeSummaries...)
				}
			}
			return jobpool.JobResult(regionTypeSummaries{region: region, summaries: dedupeTypeSummaries(summaries)}), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}

	poolOfJobs := jobpool.CreatePool(tasks, 5)
	poolOfJobs.Run()
	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}

	res := []any{}
	for i := range poolOfJobs.Jobs {
		result, ok := poolOfJobs.Jobs[i].Result.(regionTypeSummaries)
		if !ok {
			continue
		}
		for _, t := range result.summaries {
			mqlExt, err := newMqlAwsCloudformationExtension(a.MqlRuntime, result.region, t)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlExt)
		}
	}
	return res, nil
}

// regionTypeSummaries carries the extensions listed in one region.
type regionTypeSummaries struct {
	region    string
	summaries []cf_types.TypeSummary
}

// dedupeTypeSummaries drops repeated extensions and those without an ARN,
// keeping the first occurrence.
func dedupeTypeSummaries(summaries []cf_types.TypeSummary) []cf_types.TypeSummary {
	seen := map[string]struct{}{}
	res := make([]cf_types.TypeSummary, 0, len(summaries))
	for _, t := range summaries {
		arn := convert.ToValue(t.TypeArn)
		if arn == "" {
			continue
		}
		if _, ok := seen[arn]; ok {
			continue
		}
		seen[arn] = struct{}{}
		res = append(res, t)
	}
	return res
}

func newMqlAwsCloudformationExtension(runtime *plugin.Runtime, region string, t cf_types.TypeSummary) (*mqlAwsCloudformationExtension, error) {
	res, err := CreateResource(runtime, ResourceAwsCloudformationExtension, map[string]*llx.RawData{
		"__id":                llx.StringDataPtr(t.TypeArn),
		"arn":                 llx.StringDataPtr(t.TypeArn),
		"name":                llx.StringDataPtr(t.TypeName),
		"type":                llx.StringDataPtr(nonEmptyEnum(t.Type)),
		"region":              llx.StringData(region),
		"description":         llx.StringDataPtr(t.Description),
		"defaultVersionId":    llx.StringDataPtr(t.DefaultVersionId),
		"activated":           llx.BoolDataPtr(t.IsActivated),
		"publisherId":         llx.StringDataPtr(t.PublisherId),
		"publisherName":       llx.StringDataPtr(t.PublisherName),
		"originalTypeName":    llx.StringDataPtr(t.OriginalTypeName),
		"publicVersionNumber": llx.StringDataPtr(t.PublicVersionNumber),
		"lastUpdatedAt":       llx.TimeDataPtr(t.LastUpdated),
	})
	if err != nil {
		return nil, err
	}
	ext := res.(*mqlAwsCloudformationExtension)
	ext.privateResourceType = isPrivateResourceType(t)
	return ext, nil
}

// isPrivateResourceType reports whether an extension is a resource type the
// account registered itself, the only kind a type policy can share. The
// registry reports a default version only for private extensions.
func isPrivateResourceType(t cf_types.TypeSummary) bool {
	return t.Type == cf_types.RegistryTypeResource && convert.ToValue(t.DefaultVersionId) != ""
}

type mqlAwsCloudformationExtensionInternal struct {
	privateResourceType bool

	policyLock    sync.Mutex
	policyFetched atomic.Bool
	policyErr     error
	policy        map[string]any
	policyUpdated *time.Time
}

func (a *mqlAwsCloudformationExtension) id() (string, error) {
	return a.Arn.Data, nil
}

// loadTypePolicy reads the type policy once for both policy fields. A missing
// policy leaves policy nil.
func (a *mqlAwsCloudformationExtension) loadTypePolicy() error {
	if a.policyFetched.Load() {
		return a.policyErr
	}
	a.policyLock.Lock()
	defer a.policyLock.Unlock()
	if a.policyFetched.Load() {
		return a.policyErr
	}
	defer a.policyFetched.Store(true)

	if !a.privateResourceType {
		return nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	typeName := a.Name.Data
	out, err := conn.CloudFormation(a.Region.Data).GetTypePolicy(context.Background(), &cloudformation.GetTypePolicyInput{
		Type:     cf_types.RegistryTypeResource,
		TypeName: &typeName,
	})
	if err != nil {
		var notFound *cf_types.TypePolicyNotFoundException
		switch {
		case errors.As(err, &notFound):
			return nil
		case Is400AccessDeniedError(err):
			a.policyErr = llx.Forbidden(err, llx.WithPermissions("cloudformation:GetTypePolicy"))
		default:
			a.policyErr = err
		}
		return a.policyErr
	}

	policy, err := parseTypePolicyDocument(convert.ToValue(out.PolicyDocument))
	if err != nil {
		a.policyErr = llx.MalformedData(fmt.Errorf("type policy of %s: %w", a.Arn.Data, err))
		return a.policyErr
	}
	a.policy = policy
	if policy != nil {
		a.policyUpdated = out.UpdatedAt
	}
	return nil
}

// parseTypePolicyDocument decodes a type policy document, nil when the
// document is empty.
func parseTypePolicyDocument(doc string) (map[string]any, error) {
	if strings.TrimSpace(doc) == "" {
		return nil, nil
	}
	var policy map[string]any
	if err := json.Unmarshal([]byte(doc), &policy); err != nil {
		return nil, err
	}
	return policy, nil
}

func (a *mqlAwsCloudformationExtension) typePolicy() (map[string]any, error) {
	if err := a.loadTypePolicy(); err != nil {
		return nil, err
	}
	if a.policy == nil {
		a.TypePolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return a.policy, nil
}

func (a *mqlAwsCloudformationExtension) typePolicyUpdatedAt() (*time.Time, error) {
	if err := a.loadTypePolicy(); err != nil {
		return nil, err
	}
	if a.policyUpdated == nil {
		a.TypePolicyUpdatedAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return a.policyUpdated, nil
}
