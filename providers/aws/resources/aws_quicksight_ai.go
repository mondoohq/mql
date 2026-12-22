// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/quicksight"
	qstypes "github.com/aws/aws-sdk-go-v2/service/quicksight/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
)

// quicksightPages calls fetch until it returns no further token. A token
// that repeats ends the walk, so a stuck cursor cannot loop forever.
func quicksightPages(fetch func(token *string) (*string, error)) error {
	var token *string
	for {
		next, err := fetch(token)
		if err != nil {
			return err
		}
		if next == nil || *next == "" || (token != nil && *next == *token) {
			return nil
		}
		token = next
	}
}

// quicksightUserByIdentity finds the user an identity recorded on a resource
// names, or returns nil. Quick Sight documents these identities only as "the
// identifier of the principal", so a user ARN and a principal ID both match.
// User names do not: they repeat across namespaces.
func quicksightUserByIdentity(runtime *plugin.Runtime, identity string) (*mqlAwsQuicksightUser, error) {
	if identity == "" {
		return nil, nil
	}
	if strings.HasPrefix(identity, "arn:") {
		kind, namespace := quicksightPrincipalType(identity)
		if kind != "user" {
			return nil, nil
		}
		ns, err := quicksightNamespaceByName(runtime, namespace)
		if err != nil || ns == nil {
			return nil, err
		}
		return ns.userBy(func(u *mqlAwsQuicksightUser) bool { return u.Arn.Data == identity })
	}
	root, err := quicksightRoot(runtime)
	if err != nil {
		return nil, err
	}
	namespaces := root.GetNamespaces()
	if namespaces.Error != nil {
		return nil, namespaces.Error
	}
	for _, n := range namespaces.Data {
		u, err := n.(*mqlAwsQuicksightNamespace).userBy(func(u *mqlAwsQuicksightUser) bool { return u.PrincipalId.Data == identity })
		if err != nil || u != nil {
			return u, err
		}
	}
	return nil, nil
}

// quicksightUserField resolves identity into field, marking it null when no
// user matches.
func quicksightUserField(runtime *plugin.Runtime, field *plugin.TValue[*mqlAwsQuicksightUser], identity string) (*mqlAwsQuicksightUser, error) {
	u, err := quicksightUserByIdentity(runtime, identity)
	if err != nil {
		return nil, err
	}
	if u == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return u, nil
}

// --- Agents ---

// quicksightAgentDetail is the part of an agent's description the provider
// reads. The prompts the API returns alongside are dropped here.
type quicksightAgentDetail struct {
	creator   *string
	status    qstypes.AgentStatus
	lifecycle qstypes.AgentLifecycle
	spaceArns []string
}

func newQuicksightAgentDetail(a *qstypes.Agent) quicksightAgentDetail {
	if a == nil {
		return quicksightAgentDetail{}
	}
	return quicksightAgentDetail{creator: a.Creator, status: a.AgentStatus, lifecycle: a.AgentLifecycle, spaceArns: a.Spaces}
}

type mqlAwsQuicksightAgentInternal struct {
	detail quicksightMemo[quicksightAgentDetail]
}

func (a *mqlAwsQuicksight) agents() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	return a.quicksightRegional("agents", func(region string) ([]any, error) {
		svc := conn.QuickSight(region)
		res := []any{}
		err := quicksightPages(func(token *string) (*string, error) {
			page, err := svc.ListAgents(context.Background(), &quicksight.ListAgentsInput{AwsAccountId: &accountID, NextToken: token})
			if err != nil {
				return nil, err
			}
			for _, g := range page.AgentSummaries {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightAgent, map[string]*llx.RawData{
					"__id":        llx.StringDataPtr(g.Arn),
					"arn":         llx.StringDataPtr(g.Arn),
					"id":          llx.StringDataPtr(g.AgentId),
					"name":        llx.StringDataPtr(g.Name),
					"description": llx.StringDataPtr(g.Description),
					"region":      llx.StringData(region),
					"createdAt":   llx.TimeDataPtr(g.CreatedAt),
					"updatedAt":   llx.TimeDataPtr(g.UpdatedAt),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
			return page.NextToken, nil
		})
		return res, err
	})
}

// describe reads the agent once. The detail is empty when the agent was
// deleted since it was listed.
func (a *mqlAwsQuicksightAgent) describe() (quicksightAgentDetail, error) {
	return a.detail.get(func() (quicksightAgentDetail, error) {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		accountID := conn.AccountId()
		id := a.Id.Data
		out, err := conn.QuickSight(a.Region.Data).DescribeAgent(context.Background(), &quicksight.DescribeAgentInput{AwsAccountId: &accountID, AgentId: &id})
		if err != nil {
			if isQuicksightAbsent(err) {
				return quicksightAgentDetail{}, nil
			}
			return quicksightAgentDetail{}, quicksightError(err, "quicksight:DescribeAgent")
		}
		return newQuicksightAgentDetail(out.Agent), nil
	})
}

func (a *mqlAwsQuicksightAgent) status() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	return quicksightEnum(&a.Status, d.status)
}

func (a *mqlAwsQuicksightAgent) lifecycle() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	return quicksightEnum(&a.Lifecycle, d.lifecycle)
}

func (a *mqlAwsQuicksightAgent) createdBy() (*mqlAwsQuicksightUser, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	return quicksightUserField(a.MqlRuntime, &a.CreatedBy, convert.ToValue(d.creator))
}

func (a *mqlAwsQuicksightAgent) createdByName() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	return quicksightStr(&a.CreatedByName, d.creator)
}

func (a *mqlAwsQuicksightAgent) spaces() ([]any, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	if len(d.spaceArns) == 0 {
		return []any{}, nil
	}
	root, err := quicksightRoot(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := root.GetSpaces()
	if list.Error != nil {
		return nil, list.Error
	}
	if err := root.refusals.check("spaces", a.Region.Data, "quicksight:ListSpaces"); err != nil {
		return nil, err
	}
	return quicksightByArn(list.Data, d.spaceArns, func(r any) string { return r.(*mqlAwsQuicksightSpace).Arn.Data }), nil
}

// --- Flows ---

func (a *mqlAwsQuicksight) flows() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	return a.quicksightRegional("flows", func(region string) ([]any, error) {
		res := []any{}
		paginator := quicksight.NewListFlowsPaginator(conn.QuickSight(region), &quicksight.ListFlowsInput{AwsAccountId: &accountID})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, f := range page.FlowSummaryList {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightFlow, map[string]*llx.RawData{
					"__id":                llx.StringDataPtr(f.Arn),
					"arn":                 llx.StringDataPtr(f.Arn),
					"id":                  llx.StringDataPtr(f.FlowId),
					"name":                llx.StringDataPtr(f.Name),
					"description":         llx.StringDataPtr(f.Description),
					"region":              llx.StringData(region),
					"publishState":        llx.StringDataPtr(nonEmptyEnum(f.PublishState)),
					"runCount":            llx.IntData(int64(f.RunCount)),
					"userCount":           llx.IntData(int64(f.UserCount)),
					"createdAt":           llx.TimeDataPtr(f.CreatedTime),
					"updatedAt":           llx.TimeDataPtr(f.LastUpdatedTime),
					"lastPublishedAt":     llx.TimeDataPtr(f.LastPublishedAt),
					"createdByName":       llx.StringDataPtr(nonEmptyPtr(f.CreatedBy)),
					"lastUpdatedByName":   llx.StringDataPtr(nonEmptyPtr(f.LastUpdatedBy)),
					"lastPublishedByName": llx.StringDataPtr(nonEmptyPtr(f.LastPublishedBy)),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsQuicksightFlow) createdBy() (*mqlAwsQuicksightUser, error) {
	return quicksightUserField(a.MqlRuntime, &a.CreatedBy, a.CreatedByName.Data)
}

func (a *mqlAwsQuicksightFlow) lastUpdatedBy() (*mqlAwsQuicksightUser, error) {
	return quicksightUserField(a.MqlRuntime, &a.LastUpdatedBy, a.LastUpdatedByName.Data)
}

func (a *mqlAwsQuicksightFlow) lastPublishedBy() (*mqlAwsQuicksightUser, error) {
	return quicksightUserField(a.MqlRuntime, &a.LastPublishedBy, a.LastPublishedByName.Data)
}

// --- Spaces ---

type mqlAwsQuicksightSpaceInternal struct {
	createdByArn string
}

func (a *mqlAwsQuicksight) spaces() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	return a.quicksightRegional("spaces", func(region string) ([]any, error) {
		svc := conn.QuickSight(region)
		res := []any{}
		err := quicksightPages(func(token *string) (*string, error) {
			page, err := svc.ListSpaces(context.Background(), &quicksight.ListSpacesInput{AwsAccountId: &accountID, NextToken: token})
			if err != nil {
				return nil, err
			}
			for _, s := range page.SpaceSummaries {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightSpace, map[string]*llx.RawData{
					// The space ID is required in the answer, the ARN is not.
					"__id":                llx.StringData("aws.quicksight.space/" + region + "/" + convert.ToValue(s.SpaceId)),
					"arn":                 llx.StringDataPtr(s.SpaceArn),
					"id":                  llx.StringDataPtr(s.SpaceId),
					"name":                llx.StringDataPtr(s.Name),
					"description":         llx.StringDataPtr(s.Description),
					"region":              llx.StringData(region),
					"resourceCount":       llx.IntDataPtr(s.ResourcesCount),
					"sourceDocumentCount": llx.IntDataPtr(s.ConsumedSourceDocCount),
					"sourceSizeBytes":     llx.IntDataPtr(s.ConsumedSourceSize),
					"createdAt":           llx.TimeDataPtr(s.CreatedAt),
					"updatedAt":           llx.TimeDataPtr(s.UpdatedAt),
					"createdByName":       llx.StringDataPtr(nonEmptyPtr(s.CreatedBy)),
				})
				if err != nil {
					return nil, err
				}
				r.(*mqlAwsQuicksightSpace).createdByArn = convert.ToValue(s.CreatedByArn)
				res = append(res, r)
			}
			return page.NextToken, nil
		})
		return res, err
	})
}

func (a *mqlAwsQuicksightSpace) createdBy() (*mqlAwsQuicksightUser, error) {
	return quicksightUserField(a.MqlRuntime, &a.CreatedBy, a.createdByArn)
}

// --- Knowledge bases ---

type mqlAwsQuicksightKnowledgeBaseInternal struct {
	primaryOwnerArn string
	dataSourceArn   string
}

func (a *mqlAwsQuicksight) knowledgeBases() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	return a.quicksightRegional("knowledge bases", func(region string) ([]any, error) {
		res := []any{}
		paginator := quicksight.NewListKnowledgeBasesPaginator(conn.QuickSight(region), &quicksight.ListKnowledgeBasesInput{AwsAccountId: &accountID})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, k := range page.KnowledgeBaseSummaries {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightKnowledgeBase, map[string]*llx.RawData{
					"__id":             llx.StringDataPtr(k.KnowledgeBaseArn),
					"arn":              llx.StringDataPtr(k.KnowledgeBaseArn),
					"id":               llx.StringDataPtr(k.KnowledgeBaseId),
					"name":             llx.StringDataPtr(k.Name),
					"region":           llx.StringData(region),
					"type":             llx.StringDataPtr(k.Type),
					"status":           llx.StringData(string(k.Status)),
					"documentCount":    llx.IntDataPtr(k.DocumentCount),
					"sizeBytes":        llx.IntDataPtr(k.KnowledgeBaseSizeBytes),
					"createdAt":        llx.TimeDataPtr(k.CreatedAt),
					"updatedAt":        llx.TimeDataPtr(k.UpdatedAt),
					"primaryOwnerName": llx.StringDataPtr(nonEmptyPtr(k.PrimaryOwnerUsername)),
				})
				if err != nil {
					return nil, err
				}
				kb := r.(*mqlAwsQuicksightKnowledgeBase)
				kb.primaryOwnerArn = convert.ToValue(k.PrimaryOwnerArn)
				kb.dataSourceArn = convert.ToValue(k.DataSourceArn)
				res = append(res, kb)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsQuicksightKnowledgeBase) primaryOwner() (*mqlAwsQuicksightUser, error) {
	return quicksightUserField(a.MqlRuntime, &a.PrimaryOwner, a.primaryOwnerArn)
}

func (a *mqlAwsQuicksightKnowledgeBase) dataSource() (*mqlAwsQuicksightDataSource, error) {
	if a.dataSourceArn != "" {
		list, err := quicksightDataSourcesByArn(a.MqlRuntime, []string{a.dataSourceArn})
		if err != nil {
			return nil, err
		}
		if len(list) > 0 {
			return list[0].(*mqlAwsQuicksightDataSource), nil
		}
		root, err := quicksightRoot(a.MqlRuntime)
		if err != nil {
			return nil, err
		}
		if err := root.refusals.check("data sources", a.Region.Data, "quicksight:ListDataSources"); err != nil {
			return nil, err
		}
	}
	a.DataSource.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// --- Refresh schedules ---

func (a *mqlAwsQuicksightKnowledgeBase) refreshSchedules() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	id := a.Id.Data
	res := []any{}
	paginator := quicksight.NewListKnowledgeBaseRefreshSchedulesPaginator(conn.QuickSight(a.Region.Data), &quicksight.ListKnowledgeBaseRefreshSchedulesInput{
		AwsAccountId: &accountID, KnowledgeBaseId: &id,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if isQuicksightAbsent(err) {
				return res, nil
			}
			return nil, quicksightError(err, "quicksight:ListKnowledgeBaseRefreshSchedules")
		}
		for _, s := range page.ScheduleSummaries {
			r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightKnowledgeBaseRefreshSchedule, quicksightKnowledgeBaseScheduleArgs(a.Arn.Data, s))
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

func quicksightKnowledgeBaseScheduleArgs(knowledgeBaseArn string, s qstypes.KnowledgeBaseRefreshScheduleSummary) map[string]*llx.RawData {
	enabled := llx.NilData
	if s.State != "" {
		enabled = llx.BoolData(s.State == qstypes.ScheduleStateEnabled)
	}
	freq := convert.ToValue(s.ScheduleFrequency)
	day := convert.ToValue(freq.RefreshOnDay)
	return map[string]*llx.RawData{
		"__id":       llx.StringData(knowledgeBaseArn + "/refreshSchedule/" + convert.ToValue(s.ScheduleId)),
		"id":         llx.StringDataPtr(s.ScheduleId),
		"enabled":    enabled,
		"interval":   llx.StringDataPtr(nonEmptyEnum(freq.Interval)),
		"dayOfWeek":  llx.StringDataPtr(nonEmptyEnum(day.DayOfWeek)),
		"dayOfMonth": llx.StringDataPtr(nonEmptyPtr(day.DayOfMonth)),
		"startsAt":   llx.TimeDataPtr(s.StartTime),
	}
}

func (a *mqlAwsQuicksightDataSet) refreshSchedules() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	id := a.Id.Data
	out, err := conn.QuickSight(a.Region.Data).ListRefreshSchedules(context.Background(), &quicksight.ListRefreshSchedulesInput{AwsAccountId: &accountID, DataSetId: &id})
	if err != nil {
		if isQuicksightUnsupported(err) {
			a.RefreshSchedules.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		if isQuicksightAbsent(err) {
			return []any{}, nil
		}
		return nil, quicksightError(err, "quicksight:ListRefreshSchedules")
	}
	res := []any{}
	for _, s := range out.RefreshSchedules {
		r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightDataSetRefreshSchedule, quicksightDataSetScheduleArgs(a.Arn.Data, s))
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func quicksightDataSetScheduleArgs(dataSetArn string, s qstypes.RefreshSchedule) map[string]*llx.RawData {
	freq := convert.ToValue(s.ScheduleFrequency)
	day := convert.ToValue(freq.RefreshOnDay)
	return map[string]*llx.RawData{
		"__id":        llx.StringData(dataSetArn + "/refreshSchedule/" + convert.ToValue(s.ScheduleId)),
		"arn":         llx.StringDataPtr(s.Arn),
		"id":          llx.StringDataPtr(s.ScheduleId),
		"refreshType": llx.StringData(string(s.RefreshType)),
		"interval":    llx.StringDataPtr(nonEmptyEnum(freq.Interval)),
		"dayOfWeek":   llx.StringDataPtr(nonEmptyEnum(day.DayOfWeek)),
		"dayOfMonth":  llx.StringDataPtr(nonEmptyPtr(day.DayOfMonth)),
		"timeOfDay":   llx.StringDataPtr(nonEmptyPtr(freq.TimeOfTheDay)),
		"timezone":    llx.StringDataPtr(nonEmptyPtr(freq.Timezone)),
		"startsAt":    llx.TimeDataPtr(s.StartAfterDateTime),
	}
}

type mqlAwsQuicksightTopicRefreshScheduleInternal struct {
	dataSetArn string
	region     string
}

func (a *mqlAwsQuicksightTopic) refreshSchedules() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	id := a.Id.Data
	out, err := conn.QuickSight(a.Region.Data).ListTopicRefreshSchedules(context.Background(), &quicksight.ListTopicRefreshSchedulesInput{AwsAccountId: &accountID, TopicId: &id})
	if err != nil {
		if isQuicksightAbsent(err) {
			return []any{}, nil
		}
		return nil, quicksightError(err, "quicksight:ListTopicRefreshSchedules")
	}
	res := []any{}
	for _, s := range out.RefreshSchedules {
		r, err := CreateResource(a.MqlRuntime, ResourceAwsQuicksightTopicRefreshSchedule, quicksightTopicScheduleArgs(a.Arn.Data, s))
		if err != nil {
			return nil, err
		}
		sched := r.(*mqlAwsQuicksightTopicRefreshSchedule)
		sched.dataSetArn = convert.ToValue(s.DatasetArn)
		sched.region = a.Region.Data
		res = append(res, sched)
	}
	return res, nil
}

// quicksightTopicScheduleArgs builds a topic's refresh schedule. A topic has
// one schedule per dataset, so the dataset identifies it.
func quicksightTopicScheduleArgs(topicArn string, s qstypes.TopicRefreshScheduleSummary) map[string]*llx.RawData {
	key := convert.ToValue(s.DatasetId)
	if key == "" {
		key = convert.ToValue(s.DatasetArn)
	}
	args := map[string]*llx.RawData{
		"__id":                 llx.StringData(topicArn + "/refreshSchedule/" + key),
		"enabled":              llx.NilData,
		"basedOnSpiceSchedule": llx.NilData,
		"interval":             llx.NilData,
		"repeatOn":             llx.NilData,
		"timezone":             llx.NilData,
		"startsAt":             llx.NilData,
	}
	if rs := s.RefreshSchedule; rs != nil {
		args["enabled"] = llx.BoolDataPtr(rs.IsEnabled)
		args["basedOnSpiceSchedule"] = llx.BoolData(rs.BasedOnSpiceSchedule)
		args["interval"] = llx.StringDataPtr(nonEmptyEnum(rs.TopicScheduleType))
		args["repeatOn"] = llx.StringDataPtr(nonEmptyPtr(rs.RepeatAt))
		args["timezone"] = llx.StringDataPtr(nonEmptyPtr(rs.Timezone))
		args["startsAt"] = llx.TimeDataPtr(rs.StartingAt)
	}
	return args
}

func (a *mqlAwsQuicksightTopicRefreshSchedule) dataSet() (*mqlAwsQuicksightDataSet, error) {
	if a.dataSetArn != "" {
		list, err := quicksightDataSetsByArn(a.MqlRuntime, []string{a.dataSetArn})
		if err != nil {
			return nil, err
		}
		if len(list) > 0 {
			return list[0].(*mqlAwsQuicksightDataSet), nil
		}
		root, err := quicksightRoot(a.MqlRuntime)
		if err != nil {
			return nil, err
		}
		if err := root.refusals.check("datasets", a.region, "quicksight:ListDataSets"); err != nil {
			return nil, err
		}
	}
	a.DataSet.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
