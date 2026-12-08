// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/qconnect"
	qctypes "github.com/aws/aws-sdk-go-v2/service/qconnect/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsQConnect) id() (string, error) {
	return "aws.qConnect", nil
}

// qconnectAcrossRegions runs list in every enabled region and concatenates the
// results. A region that refuses the call or has no Q in Connect endpoint is
// logged and skipped, so the other regions still report.
func qconnectAcrossRegions(conn *connection.AwsConnection, what string, list func(ctx context.Context, region string) ([]any, error)) ([]any, error) {
	regions, err := conn.Regions()
	if err != nil {
		return nil, err
	}
	jobs := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		jobs = append(jobs, jobpool.NewJob(func() (jobpool.JobResult, error) {
			res, err := list(context.Background(), region)
			if err != nil {
				if Is400AccessDeniedError(err) {
					log.Warn().Str("region", region).Msgf("error accessing region for Amazon Q in Connect %s", what)
					return []any{}, nil
				}
				if IsServiceNotAvailableInRegionError(err) {
					log.Debug().Str("region", region).Msg("amazon q in connect is not available in region")
					return []any{}, nil
				}
				return nil, err
			}
			return jobpool.JobResult(res), nil
		}))
	}
	pool := jobpool.CreatePool(jobs, 5)
	pool.Run()
	if pool.HasErrors() {
		return nil, pool.GetErrors()
	}
	res := []any{}
	for i := range pool.Jobs {
		if pool.Jobs[i].Result != nil {
			res = append(res, pool.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

// qconnectForbidden wraps a refused call in a classified error naming the
// permission it needed.
func qconnectForbidden(err error, action string) error {
	if Is400AccessDeniedError(err) {
		return llx.Forbidden(err, llx.WithPermissions("wisdom:"+action))
	}
	return err
}

// --- Assistants ---

type mqlAwsQConnectAssistantInternal struct {
	cacheSse           *qctypes.ServerSideEncryptionConfiguration
	cacheTopicArn      string
	cacheAgentConfig   map[string]qctypes.AIAgentConfigurationData
	cacheOrchestrators []qctypes.OrchestratorConfigurationEntry

	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *qctypes.AssistantData
}

func (a *mqlAwsQConnect) assistants() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return qconnectAcrossRegions(conn, "assistants", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.QConnect(region)
		res := []any{}
		paginator := qconnect.NewListAssistantsPaginator(svc, &qconnect.ListAssistantsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for i := range page.AssistantSummaries {
				r, err := newQConnectAssistant(a.MqlRuntime, region, page.AssistantSummaries[i])
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
		}
		return res, nil
	})
}

func newQConnectAssistant(runtime *plugin.Runtime, region string, s qctypes.AssistantSummary) (*mqlAwsQConnectAssistant, error) {
	capability := ""
	if s.CapabilityConfiguration != nil {
		capability = string(s.CapabilityConfiguration.Type)
	}
	_, disabled := qconnectAgentConfiguration(s.AiAgentConfiguration)
	r, err := CreateResource(runtime, ResourceAwsQConnectAssistant, map[string]*llx.RawData{
		"__id":                 llx.StringDataPtr(s.AssistantArn),
		"arn":                  llx.StringDataPtr(s.AssistantArn),
		"id":                   llx.StringDataPtr(s.AssistantId),
		"name":                 llx.StringDataPtr(s.Name),
		"region":               llx.StringData(region),
		"description":          llx.StringDataPtr(s.Description),
		"status":               llx.StringData(string(s.Status)),
		"type":                 llx.StringData(string(s.Type)),
		"capabilityType":       llx.StringData(capability),
		"lastModifiedRegion":   llx.StringDataPtr(s.LastModifiedRegion),
		"lastModifiedAt":       llx.TimeDataPtr(s.LastModifiedTime),
		"tags":                 llx.MapData(toInterfaceMap(s.Tags), types.String),
		"disabledAiAgentTypes": llx.ArrayData(stringsToArrayData(disabled), types.String),
		"orchestratorUseCases": llx.ArrayData(stringsToArrayData(qconnectOrchestratorUseCases(s.OrchestratorConfigurationList)), types.String),
	})
	if err != nil {
		return nil, err
	}
	res := r.(*mqlAwsQConnectAssistant)
	res.cacheSse = s.ServerSideEncryptionConfiguration
	if s.IntegrationConfiguration != nil {
		res.cacheTopicArn = convert.ToValue(s.IntegrationConfiguration.TopicIntegrationArn)
	}
	res.cacheAgentConfig = s.AiAgentConfiguration
	res.cacheOrchestrators = s.OrchestratorConfigurationList
	return res, nil
}

// fetchDetail reads GetAssistant once. ListAssistants omits the global
// resiliency status.
func (a *mqlAwsQConnectAssistant) fetchDetail() (*qctypes.AssistantData, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	id := a.Id.Data
	out, err := conn.QConnect(a.Region.Data).GetAssistant(context.Background(), &qconnect.GetAssistantInput{AssistantId: &id})
	if err != nil {
		return nil, qconnectForbidden(err, "GetAssistant")
	}
	a.detail = out.Assistant
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsQConnectAssistant) globalResiliencyStatus() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return string(detail.AssistantGlobalResiliencyStatus), nil
}

func (a *mqlAwsQConnectAssistant) kmsKey() (*mqlAwsKmsKey, error) {
	return qconnectKmsKey(a.MqlRuntime, &a.KmsKey, qconnectKmsKeyId(a.cacheSse), a.Region.Data)
}

func (a *mqlAwsQConnectAssistant) replicaKmsKeys() ([]any, error) {
	return qconnectReplicaKmsKeys(a.MqlRuntime, a.cacheSse)
}

func (a *mqlAwsQConnectAssistant) integrationTopic() (*mqlAwsSnsTopic, error) {
	if a.cacheTopicArn == "" {
		a.IntegrationTopic.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsSnsTopic, map[string]*llx.RawData{
		"arn": llx.StringData(a.cacheTopicArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsSnsTopic), nil
}

func (a *mqlAwsQConnectAssistant) configuredAiAgents() ([]any, error) {
	configured, _ := qconnectAgentConfiguration(a.cacheAgentConfig)
	return a.resolveAiAgents(configured)
}

func (a *mqlAwsQConnectAssistant) orchestratorAiAgents() ([]any, error) {
	refs := []string{}
	for _, o := range a.cacheOrchestrators {
		if id := convert.ToValue(o.AiAgentId); id != "" {
			refs = append(refs, id)
		}
	}
	return a.resolveAiAgents(refs)
}

// resolveAiAgents maps configured AI agent references onto the assistant's AI
// agents, skipping references that no longer resolve and duplicates.
func (a *mqlAwsQConnectAssistant) resolveAiAgents(refs []string) ([]any, error) {
	agents := a.GetAiAgents()
	if agents.Error != nil {
		return nil, agents.Error
	}
	res := []any{}
	seen := map[string]bool{}
	for _, ref := range refs {
		r, err := qconnectResolve(agents.Data, parseQConnectRef(ref))
		if err != nil {
			return nil, err
		}
		if r == nil {
			continue
		}
		agent := r.(*mqlAwsQConnectAiAgent)
		if seen[agent.__id] {
			continue
		}
		seen[agent.__id] = true
		res = append(res, agent)
	}
	return res, nil
}

func (a *mqlAwsQConnectAssistant) associations() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.QConnect(a.Region.Data)
	id := a.Id.Data
	res := []any{}
	paginator := qconnect.NewListAssistantAssociationsPaginator(svc, &qconnect.ListAssistantAssociationsInput{AssistantId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, qconnectForbidden(err, "ListAssistantAssociations")
		}
		for _, s := range page.AssistantAssociationSummaries {
			r, err := CreateResource(a.MqlRuntime, ResourceAwsQConnectAssistantAssociation, map[string]*llx.RawData{
				"__id":               llx.StringDataPtr(s.AssistantAssociationArn),
				"arn":                llx.StringDataPtr(s.AssistantAssociationArn),
				"id":                 llx.StringDataPtr(s.AssistantAssociationId),
				"region":             llx.StringData(a.Region.Data),
				"associationType":    llx.StringData(string(s.AssociationType)),
				"lastModifiedRegion": llx.StringDataPtr(s.LastModifiedRegion),
				"lastModifiedAt":     llx.TimeDataPtr(s.LastModifiedTime),
				"tags":               llx.MapData(toInterfaceMap(s.Tags), types.String),
			})
			if err != nil {
				return nil, err
			}
			assoc := r.(*mqlAwsQConnectAssistantAssociation)
			assoc.cacheData = qconnectAssociationTargets(s.AssociationData)
			res = append(res, assoc)
		}
	}
	return res, nil
}

func (a *mqlAwsQConnectAssistant) knowledgeBases() ([]any, error) {
	assocs := a.GetAssociations()
	if assocs.Error != nil {
		return nil, assocs.Error
	}
	res := []any{}
	seen := map[string]bool{}
	for _, r := range assocs.Data {
		kb, err := r.(*mqlAwsQConnectAssistantAssociation).resolveKnowledgeBase()
		if err != nil {
			return nil, err
		}
		if kb == nil || seen[kb.__id] {
			continue
		}
		seen[kb.__id] = true
		res = append(res, kb)
	}
	return res, nil
}

func (a *mqlAwsQConnectAssistant) aiAgents() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.QConnect(a.Region.Data)
	id := a.Id.Data
	res := []any{}
	paginator := qconnect.NewListAIAgentsPaginator(svc, &qconnect.ListAIAgentsInput{AssistantId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, qconnectForbidden(err, "ListAIAgents")
		}
		for i := range page.AiAgentSummaries {
			r, err := newQConnectAiAgent(a, &page.AiAgentSummaries[i], nil)
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsQConnectAssistant) aiPrompts() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.QConnect(a.Region.Data)
	id := a.Id.Data
	res := []any{}
	paginator := qconnect.NewListAIPromptsPaginator(svc, &qconnect.ListAIPromptsInput{AssistantId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, qconnectForbidden(err, "ListAIPrompts")
		}
		for i := range page.AiPromptSummaries {
			r, err := newQConnectAiPrompt(a, &page.AiPromptSummaries[i], nil)
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsQConnectAssistant) aiGuardrails() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.QConnect(a.Region.Data)
	id := a.Id.Data
	res := []any{}
	paginator := qconnect.NewListAIGuardrailsPaginator(svc, &qconnect.ListAIGuardrailsInput{AssistantId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, qconnectForbidden(err, "ListAIGuardrails")
		}
		for i := range page.AiGuardrailSummaries {
			r, err := newQConnectAiGuardrail(a, &page.AiGuardrailSummaries[i], nil)
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

// --- Assistant associations ---

// qconnectAssociationData holds the targets of an assistant association.
type qconnectAssociationData struct {
	knowledgeBaseId      string
	knowledgeBaseArn     string
	bedrockKnowledgeBase string
	accessRoleArn        string
}

type mqlAwsQConnectAssistantAssociationInternal struct {
	cacheData qconnectAssociationData
}

// qconnectAssociationTargets decodes the knowledge base an assistant
// association points at.
func qconnectAssociationTargets(data qctypes.AssistantAssociationOutputData) qconnectAssociationData {
	res := qconnectAssociationData{}
	switch v := data.(type) {
	case *qctypes.AssistantAssociationOutputDataMemberKnowledgeBaseAssociation:
		res.knowledgeBaseId = convert.ToValue(v.Value.KnowledgeBaseId)
		res.knowledgeBaseArn = convert.ToValue(v.Value.KnowledgeBaseArn)
	case *qctypes.AssistantAssociationOutputDataMemberExternalBedrockKnowledgeBaseConfig:
		res.bedrockKnowledgeBase = convert.ToValue(v.Value.BedrockKnowledgeBaseArn)
		res.accessRoleArn = convert.ToValue(v.Value.AccessRoleArn)
	}
	return res
}

func (a *mqlAwsQConnectAssistantAssociation) resolveKnowledgeBase() (*mqlAwsQConnectKnowledgeBase, error) {
	if a.cacheData.knowledgeBaseId == "" && a.cacheData.knowledgeBaseArn == "" {
		return nil, nil
	}
	return qconnectFindKnowledgeBase(a.MqlRuntime, a.Region.Data, a.cacheData.knowledgeBaseId, a.cacheData.knowledgeBaseArn)
}

func (a *mqlAwsQConnectAssistantAssociation) knowledgeBase() (*mqlAwsQConnectKnowledgeBase, error) {
	kb, err := a.resolveKnowledgeBase()
	if err != nil {
		return nil, err
	}
	if kb == nil {
		a.KnowledgeBase.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return kb, nil
}

func (a *mqlAwsQConnectAssistantAssociation) bedrockKnowledgeBase() (*mqlAwsBedrockKnowledgeBase, error) {
	if a.cacheData.bedrockKnowledgeBase == "" {
		a.BedrockKnowledgeBase.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsBedrockKnowledgeBase, map[string]*llx.RawData{
		"arn": llx.StringData(a.cacheData.bedrockKnowledgeBase),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsBedrockKnowledgeBase), nil
}

func (a *mqlAwsQConnectAssistantAssociation) iamRole() (*mqlAwsIamRole, error) {
	if a.cacheData.accessRoleArn == "" {
		a.IamRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsIamRole, map[string]*llx.RawData{
		"arn": llx.StringData(a.cacheData.accessRoleArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

// qconnectFindKnowledgeBase finds a knowledge base in the account-wide list by
// ARN, or by ID within a region, so references share the listed resources
// instead of fetching each one again.
func qconnectFindKnowledgeBase(runtime *plugin.Runtime, region, id, arnVal string) (*mqlAwsQConnectKnowledgeBase, error) {
	root, err := NewResource(runtime, ResourceAwsQConnect, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	kbs := root.(*mqlAwsQConnect).GetKnowledgeBases()
	if kbs.Error != nil {
		return nil, kbs.Error
	}
	for _, r := range kbs.Data {
		kb := r.(*mqlAwsQConnectKnowledgeBase)
		if arnVal != "" && kb.Arn.Data == arnVal {
			return kb, nil
		}
		if id != "" && kb.Id.Data == id && kb.Region.Data == region {
			return kb, nil
		}
	}
	return nil, nil
}

// --- Knowledge bases ---

type mqlAwsQConnectKnowledgeBaseInternal struct {
	cacheSse             *qctypes.ServerSideEncryptionConfiguration
	cacheParsingModelArn string

	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *qctypes.KnowledgeBaseData
}

func (a *mqlAwsQConnect) knowledgeBases() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return qconnectAcrossRegions(conn, "knowledge bases", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.QConnect(region)
		res := []any{}
		paginator := qconnect.NewListKnowledgeBasesPaginator(svc, &qconnect.ListKnowledgeBasesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for i := range page.KnowledgeBaseSummaries {
				r, err := newQConnectKnowledgeBase(a.MqlRuntime, region, page.KnowledgeBaseSummaries[i])
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
		}
		return res, nil
	})
}

func newQConnectKnowledgeBase(runtime *plugin.Runtime, region string, s qctypes.KnowledgeBaseSummary) (*mqlAwsQConnectKnowledgeBase, error) {
	src := qconnectKnowledgeBaseSource(s.SourceConfiguration)
	ingest := qconnectVectorIngestion(s.VectorIngestionConfiguration)
	renderingUri := ""
	if s.RenderingConfiguration != nil {
		renderingUri = convert.ToValue(s.RenderingConfiguration.TemplateUri)
	}
	r, err := CreateResource(runtime, ResourceAwsQConnectKnowledgeBase, map[string]*llx.RawData{
		"__id":                       llx.StringDataPtr(s.KnowledgeBaseArn),
		"arn":                        llx.StringDataPtr(s.KnowledgeBaseArn),
		"id":                         llx.StringDataPtr(s.KnowledgeBaseId),
		"name":                       llx.StringDataPtr(s.Name),
		"region":                     llx.StringData(region),
		"description":                llx.StringDataPtr(s.Description),
		"knowledgeBaseType":          llx.StringData(string(s.KnowledgeBaseType)),
		"status":                     llx.StringData(string(s.Status)),
		"lastModifiedRegion":         llx.StringDataPtr(s.LastModifiedRegion),
		"lastModifiedAt":             llx.TimeDataPtr(s.LastModifiedTime),
		"tags":                       llx.MapData(toInterfaceMap(s.Tags), types.String),
		"sourceType":                 llx.StringData(src.sourceType),
		"appIntegrationArn":          llx.StringData(src.appIntegrationArn),
		"appIntegrationObjectFields": llx.ArrayData(stringsToArrayData(src.objectFields), types.String),
		"webCrawlerSeedUrls":         llx.ArrayData(stringsToArrayData(src.seedUrls), types.String),
		"webCrawlerScope":            llx.StringData(src.scope),
		"webCrawlerInclusionFilters": llx.ArrayData(stringsToArrayData(src.inclusionFilters), types.String),
		"webCrawlerExclusionFilters": llx.ArrayData(stringsToArrayData(src.exclusionFilters), types.String),
		"webCrawlerRateLimit":        llx.IntDataPtr(src.rateLimit),
		"chunkingStrategy":           llx.StringData(ingest.chunkingStrategy),
		"parsingStrategy":            llx.StringData(ingest.parsingStrategy),
		"renderingTemplateUri":       llx.StringData(renderingUri),
	})
	if err != nil {
		return nil, err
	}
	res := r.(*mqlAwsQConnectKnowledgeBase)
	res.cacheSse = s.ServerSideEncryptionConfiguration
	res.cacheParsingModelArn = ingest.parsingModelArn
	return res, nil
}

// fetchDetail reads GetKnowledgeBase once. ListKnowledgeBases omits the
// ingestion status and the time the content last changed.
func (a *mqlAwsQConnectKnowledgeBase) fetchDetail() (*qctypes.KnowledgeBaseData, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	id := a.Id.Data
	out, err := conn.QConnect(a.Region.Data).GetKnowledgeBase(context.Background(), &qconnect.GetKnowledgeBaseInput{KnowledgeBaseId: &id})
	if err != nil {
		return nil, qconnectForbidden(err, "GetKnowledgeBase")
	}
	a.detail = out.KnowledgeBase
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsQConnectKnowledgeBase) ingestionStatus() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return string(detail.IngestionStatus), nil
}

func (a *mqlAwsQConnectKnowledgeBase) ingestionFailureReasons() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return []any{}, nil
	}
	return stringsToArrayData(detail.IngestionFailureReasons), nil
}

func (a *mqlAwsQConnectKnowledgeBase) lastContentModifiedAt() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.LastContentModificationTime == nil {
		a.LastContentModifiedAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return detail.LastContentModificationTime, nil
}

func (a *mqlAwsQConnectKnowledgeBase) kmsKey() (*mqlAwsKmsKey, error) {
	return qconnectKmsKey(a.MqlRuntime, &a.KmsKey, qconnectKmsKeyId(a.cacheSse), a.Region.Data)
}

func (a *mqlAwsQConnectKnowledgeBase) replicaKmsKeys() ([]any, error) {
	return qconnectReplicaKmsKeys(a.MqlRuntime, a.cacheSse)
}

func (a *mqlAwsQConnectKnowledgeBase) parsingModel() (*mqlAwsBedrockFoundationModel, error) {
	if !qconnectIsFoundationModel(a.cacheParsingModelArn) {
		a.ParsingModel.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return qconnectFoundationModel(a.MqlRuntime, a.cacheParsingModelArn, a.Region.Data)
}

func (a *mqlAwsQConnectKnowledgeBase) assistants() ([]any, error) {
	root, err := NewResource(a.MqlRuntime, ResourceAwsQConnect, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	all := root.(*mqlAwsQConnect).GetAssistants()
	if all.Error != nil {
		return nil, all.Error
	}
	res := []any{}
	for _, r := range all.Data {
		assistant := r.(*mqlAwsQConnectAssistant)
		if assistant.Region.Data != a.Region.Data {
			continue
		}
		kbs := assistant.GetKnowledgeBases()
		if kbs.Error != nil {
			return nil, kbs.Error
		}
		for _, k := range kbs.Data {
			if k.(*mqlAwsQConnectKnowledgeBase).__id == a.__id {
				res = append(res, assistant)
				break
			}
		}
	}
	return res, nil
}

func (a *mqlAwsQConnectKnowledgeBase) messageTemplates() ([]any, error) {
	if a.KnowledgeBaseType.Data != string(qctypes.KnowledgeBaseTypeMessageTemplates) {
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.QConnect(a.Region.Data)
	id := a.Id.Data
	res := []any{}
	paginator := qconnect.NewListMessageTemplatesPaginator(svc, &qconnect.ListMessageTemplatesInput{KnowledgeBaseId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, qconnectForbidden(err, "ListMessageTemplates")
		}
		for _, s := range page.MessageTemplateSummaries {
			wa := qconnectWhatsAppSource(s.SourceConfiguration)
			r, err := CreateResource(a.MqlRuntime, ResourceAwsQConnectMessageTemplate, map[string]*llx.RawData{
				"__id":                      llx.StringDataPtr(s.MessageTemplateArn),
				"arn":                       llx.StringDataPtr(s.MessageTemplateArn),
				"id":                        llx.StringDataPtr(s.MessageTemplateId),
				"name":                      llx.StringDataPtr(s.Name),
				"region":                    llx.StringData(a.Region.Data),
				"description":               llx.StringDataPtr(s.Description),
				"channel":                   llx.StringDataPtr(s.Channel),
				"channelSubtype":            llx.StringData(string(s.ChannelSubtype)),
				"activeVersionNumber":       llx.IntDataPtr(s.ActiveVersionNumber),
				"lastModifiedBy":            llx.StringDataPtr(s.LastModifiedBy),
				"createdAt":                 llx.TimeDataPtr(s.CreatedTime),
				"lastModifiedAt":            llx.TimeDataPtr(s.LastModifiedTime),
				"tags":                      llx.MapData(toInterfaceMap(s.Tags), types.String),
				"whatsAppBusinessAccountId": llx.StringData(wa.businessAccountId),
				"whatsAppTemplateId":        llx.StringData(wa.templateId),
			})
			if err != nil {
				return nil, err
			}
			r.(*mqlAwsQConnectMessageTemplate).knowledgeBase_ = a
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsQConnectKnowledgeBase) quickResponses() ([]any, error) {
	if a.KnowledgeBaseType.Data != string(qctypes.KnowledgeBaseTypeQuickResponses) {
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.QConnect(a.Region.Data)
	id := a.Id.Data
	res := []any{}
	paginator := qconnect.NewListQuickResponsesPaginator(svc, &qconnect.ListQuickResponsesInput{KnowledgeBaseId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, qconnectForbidden(err, "ListQuickResponses")
		}
		for _, s := range page.QuickResponseSummaries {
			r, err := CreateResource(a.MqlRuntime, ResourceAwsQConnectQuickResponse, map[string]*llx.RawData{
				"__id":               llx.StringDataPtr(s.QuickResponseArn),
				"arn":                llx.StringDataPtr(s.QuickResponseArn),
				"id":                 llx.StringDataPtr(s.QuickResponseId),
				"name":               llx.StringDataPtr(s.Name),
				"region":             llx.StringData(a.Region.Data),
				"description":        llx.StringDataPtr(s.Description),
				"contentType":        llx.StringDataPtr(s.ContentType),
				"status":             llx.StringData(string(s.Status)),
				"isActive":           llx.BoolDataPtr(s.IsActive),
				"channels":           llx.ArrayData(stringsToArrayData(s.Channels), types.String),
				"lastModifiedBy":     llx.StringDataPtr(s.LastModifiedBy),
				"lastModifiedRegion": llx.StringDataPtr(s.LastModifiedRegion),
				"createdAt":          llx.TimeDataPtr(s.CreatedTime),
				"lastModifiedAt":     llx.TimeDataPtr(s.LastModifiedTime),
				"tags":               llx.MapData(toInterfaceMap(s.Tags), types.String),
			})
			if err != nil {
				return nil, err
			}
			r.(*mqlAwsQConnectQuickResponse).knowledgeBase_ = a
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsQConnectKnowledgeBase) contents() ([]any, error) {
	switch a.KnowledgeBaseType.Data {
	case string(qctypes.KnowledgeBaseTypeMessageTemplates), string(qctypes.KnowledgeBaseTypeQuickResponses):
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.QConnect(a.Region.Data)
	id := a.Id.Data
	res := []any{}
	paginator := qconnect.NewListContentsPaginator(svc, &qconnect.ListContentsInput{KnowledgeBaseId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, qconnectForbidden(err, "ListContents")
		}
		for _, s := range page.ContentSummaries {
			r, err := CreateResource(a.MqlRuntime, ResourceAwsQConnectContent, map[string]*llx.RawData{
				"__id":               llx.StringDataPtr(s.ContentArn),
				"arn":                llx.StringDataPtr(s.ContentArn),
				"id":                 llx.StringDataPtr(s.ContentId),
				"name":               llx.StringDataPtr(s.Name),
				"title":              llx.StringDataPtr(s.Title),
				"region":             llx.StringData(a.Region.Data),
				"contentType":        llx.StringDataPtr(s.ContentType),
				"status":             llx.StringData(string(s.Status)),
				"revisionId":         llx.StringDataPtr(s.RevisionId),
				"lastModifiedRegion": llx.StringDataPtr(s.LastModifiedRegion),
				"lastModifiedAt":     llx.TimeDataPtr(s.LastModifiedTime),
				"tags":               llx.MapData(toInterfaceMap(s.Tags), types.String),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsQConnectKnowledgeBase) importJobs() ([]any, error) {
	if a.KnowledgeBaseType.Data != string(qctypes.KnowledgeBaseTypeQuickResponses) {
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.QConnect(a.Region.Data)
	id := a.Id.Data
	res := []any{}
	paginator := qconnect.NewListImportJobsPaginator(svc, &qconnect.ListImportJobsInput{KnowledgeBaseId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, qconnectForbidden(err, "ListImportJobs")
		}
		for _, s := range page.ImportJobSummaries {
			externalSource := ""
			if s.ExternalSourceConfiguration != nil {
				externalSource = string(s.ExternalSourceConfiguration.Source)
			}
			r, err := CreateResource(a.MqlRuntime, ResourceAwsQConnectImportJob, map[string]*llx.RawData{
				"__id":           llx.StringData(a.Arn.Data + "/import-job/" + convert.ToValue(s.ImportJobId)),
				"id":             llx.StringDataPtr(s.ImportJobId),
				"region":         llx.StringData(a.Region.Data),
				"importJobType":  llx.StringData(string(s.ImportJobType)),
				"status":         llx.StringData(string(s.Status)),
				"externalSource": llx.StringData(externalSource),
				"createdAt":      llx.TimeDataPtr(s.CreatedTime),
				"lastModifiedAt": llx.TimeDataPtr(s.LastModifiedTime),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

// --- Message templates and quick responses ---

type mqlAwsQConnectMessageTemplateInternal struct {
	knowledgeBase_ *mqlAwsQConnectKnowledgeBase
}

func (a *mqlAwsQConnectMessageTemplate) knowledgeBase() (*mqlAwsQConnectKnowledgeBase, error) {
	return a.knowledgeBase_, nil
}

type mqlAwsQConnectQuickResponseInternal struct {
	knowledgeBase_ *mqlAwsQConnectKnowledgeBase
}

func (a *mqlAwsQConnectQuickResponse) knowledgeBase() (*mqlAwsQConnectKnowledgeBase, error) {
	return a.knowledgeBase_, nil
}

// --- AI agents ---

type mqlAwsQConnectAiAgentInternal struct {
	assistant_ *mqlAwsQConnectAssistant
	settings   qconnectAgentSettings
}

// qconnectVersionedId builds the cache ID of an AI agent, prompt, or
// guardrail: the ARN for the draft, and the ARN plus the version number for a
// published version, which shares the draft's ARN.
func qconnectVersionedId(arnVal string, version *int64) string {
	if version == nil {
		return arnVal
	}
	return arnVal + "/version/" + strconv.FormatInt(*version, 10)
}

func newQConnectAiAgent(assistant *mqlAwsQConnectAssistant, s *qctypes.AIAgentSummary, version *int64) (*mqlAwsQConnectAiAgent, error) {
	settings := qconnectAgentConfigurationSettings(s.Configuration)
	r, err := CreateResource(assistant.MqlRuntime, ResourceAwsQConnectAiAgent, map[string]*llx.RawData{
		"__id":               llx.StringData(qconnectVersionedId(convert.ToValue(s.AiAgentArn), version)),
		"arn":                llx.StringDataPtr(s.AiAgentArn),
		"id":                 llx.StringDataPtr(s.AiAgentId),
		"name":               llx.StringDataPtr(s.Name),
		"region":             llx.StringData(assistant.Region.Data),
		"assistantId":        llx.StringData(assistant.Id.Data),
		"description":        llx.StringDataPtr(s.Description),
		"type":               llx.StringData(string(s.Type)),
		"origin":             llx.StringData(string(s.Origin)),
		"visibilityStatus":   llx.StringData(string(s.VisibilityStatus)),
		"status":             llx.StringData(string(s.Status)),
		"versionNumber":      llx.IntDataPtr(version),
		"locale":             llx.StringData(settings.locale),
		"connectInstanceArn": llx.StringData(settings.connectInstanceArn),
		"modifiedAt":         llx.TimeDataPtr(s.ModifiedTime),
		"lastModifiedRegion": llx.StringDataPtr(s.LastModifiedRegion),
		"lastModifiedAt":     llx.TimeDataPtr(s.LastModifiedTime),
		"tags":               llx.MapData(toInterfaceMap(s.Tags), types.String),
	})
	if err != nil {
		return nil, err
	}
	res := r.(*mqlAwsQConnectAiAgent)
	res.assistant_ = assistant
	res.settings = settings
	return res, nil
}

func (a *mqlAwsQConnectAiAgent) assistant() (*mqlAwsQConnectAssistant, error) {
	return a.assistant_, nil
}

func (a *mqlAwsQConnectAiAgent) guardrail() (*mqlAwsQConnectAiGuardrail, error) {
	if a.settings.guardrailId == "" {
		a.Guardrail.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	guardrails := a.assistant_.GetAiGuardrails()
	if guardrails.Error != nil {
		return nil, guardrails.Error
	}
	r, err := qconnectResolve(guardrails.Data, parseQConnectRef(a.settings.guardrailId))
	if err != nil {
		return nil, err
	}
	if r == nil {
		a.Guardrail.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return r.(*mqlAwsQConnectAiGuardrail), nil
}

func (a *mqlAwsQConnectAiAgent) aiPrompts() ([]any, error) {
	if len(a.settings.promptIds) == 0 {
		return []any{}, nil
	}
	prompts := a.assistant_.GetAiPrompts()
	if prompts.Error != nil {
		return nil, prompts.Error
	}
	res := []any{}
	seen := map[string]bool{}
	for _, ref := range a.settings.promptIds {
		r, err := qconnectResolve(prompts.Data, parseQConnectRef(ref))
		if err != nil {
			return nil, err
		}
		if r == nil {
			continue
		}
		p := r.(*mqlAwsQConnectAiPrompt)
		if seen[p.__id] {
			continue
		}
		seen[p.__id] = true
		res = append(res, p)
	}
	return res, nil
}

// knowledgeBases resolves the agent's knowledge base associations. An
// association ID names either the knowledge base itself or the assistant's
// association with it, so both are tried.
func (a *mqlAwsQConnectAiAgent) knowledgeBases() ([]any, error) {
	if len(a.settings.knowledgeBaseAssociationIds) == 0 {
		return []any{}, nil
	}
	res := []any{}
	seen := map[string]bool{}
	for _, id := range a.settings.knowledgeBaseAssociationIds {
		kb, err := qconnectFindKnowledgeBase(a.MqlRuntime, a.Region.Data, id, "")
		if err != nil {
			return nil, err
		}
		if kb == nil {
			assocs := a.assistant_.GetAssociations()
			if assocs.Error != nil {
				return nil, assocs.Error
			}
			for _, r := range assocs.Data {
				assoc := r.(*mqlAwsQConnectAssistantAssociation)
				if assoc.Id.Data != id {
					continue
				}
				kb, err = assoc.resolveKnowledgeBase()
				if err != nil {
					return nil, err
				}
				break
			}
		}
		if kb == nil || seen[kb.__id] {
			continue
		}
		seen[kb.__id] = true
		res = append(res, kb)
	}
	return res, nil
}

func (a *mqlAwsQConnectAiAgent) tools() ([]any, error) {
	res := []any{}
	for _, t := range a.settings.tools {
		var destructive *bool
		if t.Annotations != nil {
			destructive = t.Annotations.DestructiveHint
		}
		var confirm *bool
		if t.UserInteractionConfiguration != nil {
			confirm = t.UserInteractionConfiguration.IsUserConfirmationRequired
		}
		r, err := CreateResource(a.MqlRuntime, ResourceAwsQConnectAiAgentTool, map[string]*llx.RawData{
			"__id":                     llx.StringData(a.__id + "/tool/" + convert.ToValue(t.ToolName)),
			"name":                     llx.StringDataPtr(t.ToolName),
			"toolId":                   llx.StringDataPtr(t.ToolId),
			"type":                     llx.StringData(string(t.ToolType)),
			"title":                    llx.StringDataPtr(t.Title),
			"description":              llx.StringDataPtr(t.Description),
			"destructive":              llx.BoolDataPtr(destructive),
			"userConfirmationRequired": llx.BoolDataPtr(confirm),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlAwsQConnectAiAgent) versions() ([]any, error) {
	if a.VersionNumber.State&plugin.StateIsNull == 0 {
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.QConnect(a.Region.Data)
	assistantId := a.AssistantId.Data
	id := a.Id.Data
	res := []any{}
	paginator := qconnect.NewListAIAgentVersionsPaginator(svc, &qconnect.ListAIAgentVersionsInput{AssistantId: &assistantId, AiAgentId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, qconnectForbidden(err, "ListAIAgentVersions")
		}
		for _, v := range page.AiAgentVersionSummaries {
			if v.AiAgentSummary == nil || v.VersionNumber == nil {
				continue
			}
			r, err := newQConnectAiAgent(a.assistant_, v.AiAgentSummary, v.VersionNumber)
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsQConnectAiAgent) qconnectKey() (string, int64, bool) {
	return a.Id.Data, a.VersionNumber.Data, a.VersionNumber.State&plugin.StateIsNull == 0
}

func (a *mqlAwsQConnectAiAgent) qconnectVersions() ([]any, error) {
	v := a.GetVersions()
	return v.Data, v.Error
}

// --- AI guardrails ---

type mqlAwsQConnectAiGuardrailInternal struct {
	assistant_ *mqlAwsQConnectAssistant

	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *qctypes.AIGuardrailData
}

func newQConnectAiGuardrail(assistant *mqlAwsQConnectAssistant, s *qctypes.AIGuardrailSummary, version *int64) (*mqlAwsQConnectAiGuardrail, error) {
	r, err := CreateResource(assistant.MqlRuntime, ResourceAwsQConnectAiGuardrail, map[string]*llx.RawData{
		"__id":               llx.StringData(qconnectVersionedId(convert.ToValue(s.AiGuardrailArn), version)),
		"arn":                llx.StringDataPtr(s.AiGuardrailArn),
		"id":                 llx.StringDataPtr(s.AiGuardrailId),
		"name":               llx.StringDataPtr(s.Name),
		"region":             llx.StringData(assistant.Region.Data),
		"assistantId":        llx.StringData(assistant.Id.Data),
		"description":        llx.StringDataPtr(s.Description),
		"visibilityStatus":   llx.StringData(string(s.VisibilityStatus)),
		"status":             llx.StringData(string(s.Status)),
		"versionNumber":      llx.IntDataPtr(version),
		"modifiedAt":         llx.TimeDataPtr(s.ModifiedTime),
		"lastModifiedRegion": llx.StringDataPtr(s.LastModifiedRegion),
		"lastModifiedAt":     llx.TimeDataPtr(s.LastModifiedTime),
		"tags":               llx.MapData(toInterfaceMap(s.Tags), types.String),
	})
	if err != nil {
		return nil, err
	}
	res := r.(*mqlAwsQConnectAiGuardrail)
	res.assistant_ = assistant
	return res, nil
}

// qconnectQualifiedId returns the identifier that selects a draft or a
// published version in the Get APIs: the bare ID, or "<id>:<version>".
func qconnectQualifiedId(id string, version int64, isVersion bool) string {
	if !isVersion {
		return id
	}
	return id + ":" + strconv.FormatInt(version, 10)
}

// fetchDetail reads GetAIGuardrail once. ListAIGuardrails omits every policy.
func (a *mqlAwsQConnectAiGuardrail) fetchDetail() (*qctypes.AIGuardrailData, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	assistantId := a.AssistantId.Data
	id := qconnectQualifiedId(a.qconnectKey())
	out, err := conn.QConnect(a.Region.Data).GetAIGuardrail(context.Background(), &qconnect.GetAIGuardrailInput{
		AssistantId:   &assistantId,
		AiGuardrailId: &id,
	})
	if err != nil {
		return nil, qconnectForbidden(err, "GetAIGuardrail")
	}
	a.detail = out.AiGuardrail
	if a.detail == nil {
		a.detail = &qctypes.AIGuardrailData{}
	}
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsQConnectAiGuardrail) assistant() (*mqlAwsQConnectAssistant, error) {
	return a.assistant_, nil
}

func (a *mqlAwsQConnectAiGuardrail) blockedInputMessaging() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.BlockedInputMessaging), nil
}

func (a *mqlAwsQConnectAiGuardrail) blockedOutputsMessaging() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.BlockedOutputsMessaging), nil
}

func (a *mqlAwsQConnectAiGuardrail) contentFilterInputStrengths() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	in, _ := qconnectContentFilterStrengths(d.ContentPolicyConfig)
	return in, nil
}

func (a *mqlAwsQConnectAiGuardrail) contentFilterOutputStrengths() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	_, out := qconnectContentFilterStrengths(d.ContentPolicyConfig)
	return out, nil
}

func (a *mqlAwsQConnectAiGuardrail) deniedTopics() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return stringsToArrayData(qconnectDeniedTopics(d.TopicPolicyConfig)), nil
}

func (a *mqlAwsQConnectAiGuardrail) blockedWords() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	words, _ := qconnectWordPolicy(d.WordPolicyConfig)
	return stringsToArrayData(words), nil
}

func (a *mqlAwsQConnectAiGuardrail) managedWordLists() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	_, lists := qconnectWordPolicy(d.WordPolicyConfig)
	return stringsToArrayData(lists), nil
}

func (a *mqlAwsQConnectAiGuardrail) piiEntityActions() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	pii, _ := qconnectSensitiveInformationActions(d.SensitiveInformationPolicyConfig)
	return pii, nil
}

func (a *mqlAwsQConnectAiGuardrail) regexActions() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	_, regexes := qconnectSensitiveInformationActions(d.SensitiveInformationPolicyConfig)
	return regexes, nil
}

func (a *mqlAwsQConnectAiGuardrail) contextualGroundingThresholds() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return qconnectGroundingThresholds(d.ContextualGroundingPolicyConfig), nil
}

func (a *mqlAwsQConnectAiGuardrail) versions() ([]any, error) {
	if a.VersionNumber.State&plugin.StateIsNull == 0 {
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.QConnect(a.Region.Data)
	assistantId := a.AssistantId.Data
	id := a.Id.Data
	res := []any{}
	paginator := qconnect.NewListAIGuardrailVersionsPaginator(svc, &qconnect.ListAIGuardrailVersionsInput{AssistantId: &assistantId, AiGuardrailId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, qconnectForbidden(err, "ListAIGuardrailVersions")
		}
		for _, v := range page.AiGuardrailVersionSummaries {
			if v.AiGuardrailSummary == nil || v.VersionNumber == nil {
				continue
			}
			r, err := newQConnectAiGuardrail(a.assistant_, v.AiGuardrailSummary, v.VersionNumber)
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsQConnectAiGuardrail) qconnectKey() (string, int64, bool) {
	return a.Id.Data, a.VersionNumber.Data, a.VersionNumber.State&plugin.StateIsNull == 0
}

func (a *mqlAwsQConnectAiGuardrail) qconnectVersions() ([]any, error) {
	v := a.GetVersions()
	return v.Data, v.Error
}

// --- AI prompts ---

type mqlAwsQConnectAiPromptInternal struct {
	assistant_ *mqlAwsQConnectAssistant

	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *qctypes.AIPromptData
}

func newQConnectAiPrompt(assistant *mqlAwsQConnectAssistant, s *qctypes.AIPromptSummary, version *int64) (*mqlAwsQConnectAiPrompt, error) {
	r, err := CreateResource(assistant.MqlRuntime, ResourceAwsQConnectAiPrompt, map[string]*llx.RawData{
		"__id":               llx.StringData(qconnectVersionedId(convert.ToValue(s.AiPromptArn), version)),
		"arn":                llx.StringDataPtr(s.AiPromptArn),
		"id":                 llx.StringDataPtr(s.AiPromptId),
		"name":               llx.StringDataPtr(s.Name),
		"region":             llx.StringData(assistant.Region.Data),
		"assistantId":        llx.StringData(assistant.Id.Data),
		"description":        llx.StringDataPtr(s.Description),
		"type":               llx.StringData(string(s.Type)),
		"templateType":       llx.StringData(string(s.TemplateType)),
		"apiFormat":          llx.StringData(string(s.ApiFormat)),
		"modelId":            llx.StringDataPtr(s.ModelId),
		"origin":             llx.StringData(string(s.Origin)),
		"visibilityStatus":   llx.StringData(string(s.VisibilityStatus)),
		"status":             llx.StringData(string(s.Status)),
		"versionNumber":      llx.IntDataPtr(version),
		"modifiedAt":         llx.TimeDataPtr(s.ModifiedTime),
		"lastModifiedRegion": llx.StringDataPtr(s.LastModifiedRegion),
		"lastModifiedAt":     llx.TimeDataPtr(s.LastModifiedTime),
		"tags":               llx.MapData(toInterfaceMap(s.Tags), types.String),
	})
	if err != nil {
		return nil, err
	}
	res := r.(*mqlAwsQConnectAiPrompt)
	res.assistant_ = assistant
	return res, nil
}

// fetchDetail reads GetAIPrompt once. ListAIPrompts omits the inference
// configuration.
func (a *mqlAwsQConnectAiPrompt) fetchDetail() (*qctypes.AIPromptData, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	assistantId := a.AssistantId.Data
	id := qconnectQualifiedId(a.qconnectKey())
	out, err := conn.QConnect(a.Region.Data).GetAIPrompt(context.Background(), &qconnect.GetAIPromptInput{
		AssistantId: &assistantId,
		AiPromptId:  &id,
	})
	if err != nil {
		return nil, qconnectForbidden(err, "GetAIPrompt")
	}
	a.detail = out.AiPrompt
	if a.detail == nil {
		a.detail = &qctypes.AIPromptData{}
	}
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsQConnectAiPrompt) assistant() (*mqlAwsQConnectAssistant, error) {
	return a.assistant_, nil
}

func (a *mqlAwsQConnectAiPrompt) foundationModel() (*mqlAwsBedrockFoundationModel, error) {
	if !qconnectIsFoundationModel(a.ModelId.Data) {
		a.FoundationModel.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return qconnectFoundationModel(a.MqlRuntime, a.ModelId.Data, a.Region.Data)
}

func (a *mqlAwsQConnectAiPrompt) inference() (*qctypes.AIPromptInferenceConfiguration, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if d.InferenceConfiguration == nil {
		return &qctypes.AIPromptInferenceConfiguration{}, nil
	}
	return d.InferenceConfiguration, nil
}

func (a *mqlAwsQConnectAiPrompt) temperature() (float64, error) {
	cfg, err := a.inference()
	if err != nil {
		return 0, err
	}
	return qconnectFloat(&a.Temperature, cfg.Temperature), nil
}

func (a *mqlAwsQConnectAiPrompt) topP() (float64, error) {
	cfg, err := a.inference()
	if err != nil {
		return 0, err
	}
	return qconnectFloat(&a.TopP, cfg.TopP), nil
}

func (a *mqlAwsQConnectAiPrompt) topK() (int64, error) {
	cfg, err := a.inference()
	if err != nil {
		return 0, err
	}
	return qconnectInt(&a.TopK, cfg.TopK), nil
}

func (a *mqlAwsQConnectAiPrompt) maxTokens() (int64, error) {
	cfg, err := a.inference()
	if err != nil {
		return 0, err
	}
	return qconnectInt(&a.MaxTokens, cfg.MaxTokensToSample), nil
}

func (a *mqlAwsQConnectAiPrompt) versions() ([]any, error) {
	if a.VersionNumber.State&plugin.StateIsNull == 0 {
		return []any{}, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.QConnect(a.Region.Data)
	assistantId := a.AssistantId.Data
	id := a.Id.Data
	res := []any{}
	paginator := qconnect.NewListAIPromptVersionsPaginator(svc, &qconnect.ListAIPromptVersionsInput{AssistantId: &assistantId, AiPromptId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, qconnectForbidden(err, "ListAIPromptVersions")
		}
		for _, v := range page.AiPromptVersionSummaries {
			if v.AiPromptSummary == nil || v.VersionNumber == nil {
				continue
			}
			r, err := newQConnectAiPrompt(a.assistant_, v.AiPromptSummary, v.VersionNumber)
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

func (a *mqlAwsQConnectAiPrompt) qconnectKey() (string, int64, bool) {
	return a.Id.Data, a.VersionNumber.Data, a.VersionNumber.State&plugin.StateIsNull == 0
}

func (a *mqlAwsQConnectAiPrompt) qconnectVersions() ([]any, error) {
	v := a.GetVersions()
	return v.Data, v.Error
}

// --- Shared helpers ---

func qconnectFloat(field *plugin.TValue[float64], v *float32) float64 {
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return 0
	}
	return float64(*v)
}

func qconnectInt(field *plugin.TValue[int64], v *int32) int64 {
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return 0
	}
	return int64(*v)
}

func qconnectKmsKey(runtime *plugin.Runtime, field *plugin.TValue[*mqlAwsKmsKey], keyId, region string) (*mqlAwsKmsKey, error) {
	if keyId == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsKmsKey, map[string]*llx.RawData{
		"arn":    llx.StringData(keyId),
		"region": llx.StringData(region),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

func qconnectReplicaKmsKeys(runtime *plugin.Runtime, sse *qctypes.ServerSideEncryptionConfiguration) ([]any, error) {
	res := []any{}
	for _, keyArn := range qconnectReplicaKeyArns(sse) {
		key, err := NewResource(runtime, ResourceAwsKmsKey, map[string]*llx.RawData{
			"arn": llx.StringData(keyArn),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, key)
	}
	return res, nil
}

func qconnectFoundationModel(runtime *plugin.Runtime, model, region string) (*mqlAwsBedrockFoundationModel, error) {
	args := map[string]*llx.RawData{}
	if strings.HasPrefix(model, "arn:") {
		args["modelArn"] = llx.StringData(model)
	} else {
		args["modelId"] = llx.StringData(model)
		args["region"] = llx.StringData(region)
	}
	res, err := NewResource(runtime, ResourceAwsBedrockFoundationModel, args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsBedrockFoundationModel), nil
}

// qconnectKmsKeyId returns the customer-managed key of a server-side
// encryption configuration, empty when data is encrypted with an AWS owned key.
func qconnectKmsKeyId(sse *qctypes.ServerSideEncryptionConfiguration) string {
	if sse == nil {
		return ""
	}
	return strings.TrimSpace(convert.ToValue(sse.KmsKeyId))
}

// qconnectReplicaKeyArns returns the replica keys of a server-side encryption
// configuration, skipping empty entries.
func qconnectReplicaKeyArns(sse *qctypes.ServerSideEncryptionConfiguration) []string {
	res := []string{}
	if sse == nil {
		return res
	}
	for _, k := range sse.ReplicaKmsKeys {
		if v := strings.TrimSpace(convert.ToValue(k.Arn)); v != "" {
			res = append(res, v)
		}
	}
	return res
}

// qconnectAgentConfiguration splits an assistant's AI agent configuration into
// the agent references that run, in AI agent type order, and the AI agent
// types whose configured agent is turned off. An omitted Enabled flag means
// the agent runs.
func qconnectAgentConfiguration(cfg map[string]qctypes.AIAgentConfigurationData) (running []string, disabled []string) {
	running = []string{}
	disabled = []string{}
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := cfg[k]
		if v.Enabled != nil && !*v.Enabled {
			disabled = append(disabled, k)
			continue
		}
		if id := convert.ToValue(v.AiAgentId); id != "" {
			running = append(running, id)
		}
	}
	return running, disabled
}

func qconnectOrchestratorUseCases(entries []qctypes.OrchestratorConfigurationEntry) []string {
	res := []string{}
	for _, e := range entries {
		if v := convert.ToValue(e.OrchestratorUseCase); v != "" {
			res = append(res, v)
		}
	}
	return res
}

// qconnectRef is a reference to an AI agent, AI prompt, or AI guardrail as a
// configuration stores it: an ID or ARN, optionally qualified with a
// published version as "<id>:<version>".
type qconnectRef struct {
	id         string
	version    int64
	hasVersion bool
}

func parseQConnectRef(s string) qconnectRef {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "arn:") {
		if parsed, err := arn.Parse(s); err == nil {
			s = parsed.Resource
		}
	}
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	id, qualifier, found := strings.Cut(s, ":")
	ref := qconnectRef{id: id}
	if found {
		if n, err := strconv.ParseInt(qualifier, 10, 64); err == nil {
			ref.version = n
			ref.hasVersion = true
		}
	}
	return ref
}

// qconnectVersioned is implemented by the AI agent, AI prompt, and AI
// guardrail resources, whose references may name a published version.
type qconnectVersioned interface {
	qconnectKey() (id string, version int64, isVersion bool)
	qconnectVersions() ([]any, error)
}

// qconnectResolve finds the draft or published version that ref names among
// list, the drafts of one assistant. It returns nil when nothing matches.
func qconnectResolve(list []any, ref qconnectRef) (any, error) {
	if ref.id == "" {
		return nil, nil
	}
	for _, r := range list {
		v, ok := r.(qconnectVersioned)
		if !ok {
			continue
		}
		id, _, isVersion := v.qconnectKey()
		if id != ref.id || isVersion {
			continue
		}
		if !ref.hasVersion {
			return r, nil
		}
		versions, err := v.qconnectVersions()
		if err != nil {
			return nil, err
		}
		for _, cand := range versions {
			cv, ok := cand.(qconnectVersioned)
			if !ok {
				continue
			}
			if _, n, isV := cv.qconnectKey(); isV && n == ref.version {
				return cand, nil
			}
		}
		return nil, nil
	}
	return nil, nil
}

// qconnectAgentSettings is what an AI agent's type-specific configuration
// says about its locale, guardrail, prompts, knowledge bases, and tools.
type qconnectAgentSettings struct {
	locale                      string
	connectInstanceArn          string
	guardrailId                 string
	promptIds                   []string
	knowledgeBaseAssociationIds []string
	tools                       []qctypes.ToolConfiguration
}

func qconnectAgentConfigurationSettings(cfg qctypes.AIAgentConfiguration) qconnectAgentSettings {
	res := qconnectAgentSettings{}
	prompts := func(ids ...*string) {
		for _, id := range ids {
			if v := convert.ToValue(id); v != "" {
				res.promptIds = append(res.promptIds, v)
			}
		}
	}
	associations := func(assocs []qctypes.AssociationConfiguration) {
		for _, a := range assocs {
			if a.AssociationType != qctypes.AIAgentAssociationConfigurationTypeKnowledgeBase {
				continue
			}
			if v := convert.ToValue(a.AssociationId); v != "" {
				res.knowledgeBaseAssociationIds = append(res.knowledgeBaseAssociationIds, v)
			}
		}
	}
	switch v := cfg.(type) {
	case *qctypes.AIAgentConfigurationMemberAnswerRecommendationAIAgentConfiguration:
		c := v.Value
		res.locale = convert.ToValue(c.Locale)
		res.guardrailId = convert.ToValue(c.AnswerGenerationAIGuardrailId)
		prompts(c.AnswerGenerationAIPromptId, c.IntentLabelingGenerationAIPromptId, c.QueryReformulationAIPromptId)
		associations(c.AssociationConfigurations)
	case *qctypes.AIAgentConfigurationMemberCaseSummarizationAIAgentConfiguration:
		c := v.Value
		res.locale = convert.ToValue(c.Locale)
		res.guardrailId = convert.ToValue(c.CaseSummarizationAIGuardrailId)
		prompts(c.CaseSummarizationAIPromptId)
	case *qctypes.AIAgentConfigurationMemberEmailGenerativeAnswerAIAgentConfiguration:
		c := v.Value
		res.locale = convert.ToValue(c.Locale)
		prompts(c.EmailGenerativeAnswerAIPromptId, c.EmailQueryReformulationAIPromptId)
		associations(c.AssociationConfigurations)
	case *qctypes.AIAgentConfigurationMemberEmailOverviewAIAgentConfiguration:
		c := v.Value
		res.locale = convert.ToValue(c.Locale)
		prompts(c.EmailOverviewAIPromptId)
	case *qctypes.AIAgentConfigurationMemberEmailResponseAIAgentConfiguration:
		c := v.Value
		res.locale = convert.ToValue(c.Locale)
		prompts(c.EmailResponseAIPromptId, c.EmailQueryReformulationAIPromptId)
		associations(c.AssociationConfigurations)
	case *qctypes.AIAgentConfigurationMemberManualSearchAIAgentConfiguration:
		c := v.Value
		res.locale = convert.ToValue(c.Locale)
		res.guardrailId = convert.ToValue(c.AnswerGenerationAIGuardrailId)
		prompts(c.AnswerGenerationAIPromptId)
		associations(c.AssociationConfigurations)
	case *qctypes.AIAgentConfigurationMemberNoteTakingAIAgentConfiguration:
		c := v.Value
		res.locale = convert.ToValue(c.Locale)
		res.guardrailId = convert.ToValue(c.NoteTakingAIGuardrailId)
		prompts(c.NoteTakingAIPromptId)
	case *qctypes.AIAgentConfigurationMemberOrchestrationAIAgentConfiguration:
		c := v.Value
		res.locale = convert.ToValue(c.Locale)
		res.connectInstanceArn = convert.ToValue(c.ConnectInstanceArn)
		res.guardrailId = convert.ToValue(c.OrchestrationAIGuardrailId)
		prompts(c.OrchestrationAIPromptId)
		res.tools = c.ToolConfigurations
	case *qctypes.AIAgentConfigurationMemberSelfServiceAIAgentConfiguration:
		c := v.Value
		res.guardrailId = convert.ToValue(c.SelfServiceAIGuardrailId)
		prompts(c.SelfServiceAnswerGenerationAIPromptId, c.SelfServicePreProcessingAIPromptId)
		associations(c.AssociationConfigurations)
	}
	return res
}

// qconnectSource is what a knowledge base's source configuration says about
// where its content comes from.
type qconnectSource struct {
	sourceType        string
	appIntegrationArn string
	objectFields      []string
	seedUrls          []string
	scope             string
	inclusionFilters  []string
	exclusionFilters  []string
	rateLimit         *int32
}

func qconnectKnowledgeBaseSource(src qctypes.SourceConfiguration) qconnectSource {
	res := qconnectSource{
		objectFields:     []string{},
		seedUrls:         []string{},
		inclusionFilters: []string{},
		exclusionFilters: []string{},
	}
	switch v := src.(type) {
	case *qctypes.SourceConfigurationMemberAppIntegrations:
		res.sourceType = "APP_INTEGRATIONS"
		res.appIntegrationArn = convert.ToValue(v.Value.AppIntegrationArn)
		if v.Value.ObjectFields != nil {
			res.objectFields = v.Value.ObjectFields
		}
	case *qctypes.SourceConfigurationMemberManagedSourceConfiguration:
		wc, ok := v.Value.(*qctypes.ManagedSourceConfigurationMemberWebCrawlerConfiguration)
		if !ok {
			return res
		}
		res.sourceType = "WEB_CRAWLER"
		c := wc.Value
		if c.UrlConfiguration != nil {
			for _, u := range c.UrlConfiguration.SeedUrls {
				if url := convert.ToValue(u.Url); url != "" {
					res.seedUrls = append(res.seedUrls, url)
				}
			}
		}
		res.scope = string(c.Scope)
		if c.InclusionFilters != nil {
			res.inclusionFilters = c.InclusionFilters
		}
		if c.ExclusionFilters != nil {
			res.exclusionFilters = c.ExclusionFilters
		}
		if c.CrawlerLimits != nil {
			res.rateLimit = c.CrawlerLimits.RateLimit
		}
	}
	return res
}

type qconnectIngestion struct {
	chunkingStrategy string
	parsingStrategy  string
	parsingModelArn  string
}

func qconnectVectorIngestion(cfg *qctypes.VectorIngestionConfiguration) qconnectIngestion {
	res := qconnectIngestion{}
	if cfg == nil {
		return res
	}
	if cfg.ChunkingConfiguration != nil {
		res.chunkingStrategy = string(cfg.ChunkingConfiguration.ChunkingStrategy)
	}
	if cfg.ParsingConfiguration != nil {
		res.parsingStrategy = string(cfg.ParsingConfiguration.ParsingStrategy)
		if cfg.ParsingConfiguration.BedrockFoundationModelConfiguration != nil {
			res.parsingModelArn = convert.ToValue(cfg.ParsingConfiguration.BedrockFoundationModelConfiguration.ModelArn)
		}
	}
	return res
}

type qconnectWhatsApp struct {
	businessAccountId string
	templateId        string
}

func qconnectWhatsAppSource(src qctypes.MessageTemplateSourceConfiguration) qconnectWhatsApp {
	if v, ok := src.(*qctypes.MessageTemplateSourceConfigurationMemberWhatsApp); ok {
		return qconnectWhatsApp{
			businessAccountId: convert.ToValue(v.Value.BusinessAccountId),
			templateId:        convert.ToValue(v.Value.TemplateId),
		}
	}
	return qconnectWhatsApp{}
}

// qconnectInferenceProfilePrefixes are the geography prefixes of cross-region
// inference profile IDs, such as "us.anthropic.claude-3-haiku-20240307-v1:0".
var qconnectInferenceProfilePrefixes = []string{"us.", "us-gov.", "eu.", "apac.", "jp.", "au.", "ca.", "global."}

// qconnectIsFoundationModel reports whether a model ID or ARN names a Bedrock
// foundation model, as opposed to an inference profile.
func qconnectIsFoundationModel(model string) bool {
	model = strings.TrimSpace(model)
	if model == "" {
		return false
	}
	if strings.HasPrefix(model, "arn:") {
		parsed, err := arn.Parse(model)
		if err != nil {
			return false
		}
		return parsed.Service == "bedrock" && strings.HasPrefix(parsed.Resource, "foundation-model/")
	}
	for _, p := range qconnectInferenceProfilePrefixes {
		if strings.HasPrefix(model, p) {
			return false
		}
	}
	return strings.Contains(model, ".")
}

// qconnectContentFilterStrengths returns the input and output strength of each
// configured content filter, keyed by filter type.
func qconnectContentFilterStrengths(cfg *qctypes.AIGuardrailContentPolicyConfig) (in map[string]any, out map[string]any) {
	in = map[string]any{}
	out = map[string]any{}
	if cfg == nil {
		return in, out
	}
	for _, f := range cfg.FiltersConfig {
		if f.Type == "" {
			continue
		}
		in[string(f.Type)] = string(f.InputStrength)
		out[string(f.Type)] = string(f.OutputStrength)
	}
	return in, out
}

func qconnectDeniedTopics(cfg *qctypes.AIGuardrailTopicPolicyConfig) []string {
	res := []string{}
	if cfg == nil {
		return res
	}
	for _, t := range cfg.TopicsConfig {
		if v := convert.ToValue(t.Name); v != "" {
			res = append(res, v)
		}
	}
	return res
}

func qconnectWordPolicy(cfg *qctypes.AIGuardrailWordPolicyConfig) (words []string, managed []string) {
	words = []string{}
	managed = []string{}
	if cfg == nil {
		return words, managed
	}
	for _, w := range cfg.WordsConfig {
		if v := convert.ToValue(w.Text); v != "" {
			words = append(words, v)
		}
	}
	for _, m := range cfg.ManagedWordListsConfig {
		if m.Type != "" {
			managed = append(managed, string(m.Type))
		}
	}
	return words, managed
}

// qconnectSensitiveInformationActions returns the action taken on each PII
// entity type and on each named custom regular expression.
func qconnectSensitiveInformationActions(cfg *qctypes.AIGuardrailSensitiveInformationPolicyConfig) (pii map[string]any, regexes map[string]any) {
	pii = map[string]any{}
	regexes = map[string]any{}
	if cfg == nil {
		return pii, regexes
	}
	for _, p := range cfg.PiiEntitiesConfig {
		if p.Type != "" {
			pii[string(p.Type)] = string(p.Action)
		}
	}
	for _, r := range cfg.RegexesConfig {
		if name := convert.ToValue(r.Name); name != "" {
			regexes[name] = string(r.Action)
		}
	}
	return pii, regexes
}

func qconnectGroundingThresholds(cfg *qctypes.AIGuardrailContextualGroundingPolicyConfig) map[string]any {
	res := map[string]any{}
	if cfg == nil {
		return res
	}
	for _, f := range cfg.FiltersConfig {
		if f.Type != "" {
			res[string(f.Type)] = f.Threshold
		}
	}
	return res
}
