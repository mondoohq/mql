// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kendra"
	kendratypes "github.com/aws/aws-sdk-go-v2/service/kendra/types"
	"github.com/aws/smithy-go"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

const kendraIndexArnPattern = "arn:aws:kendra:%s:%s:index/%s"

func (a *mqlAwsKendra) id() (string, error) {
	return "aws.kendra", nil
}

// --- Indexes ---

type mqlAwsKendraIndexInternal struct {
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *kendra.DescribeIndexOutput

	qsLock    sync.Mutex
	qsFetched atomic.Bool
	qsConfig  *kendra.DescribeQuerySuggestionsConfigOutput
}

func (a *mqlAwsKendra) indexes() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	regions, err := conn.Regions()
	if err != nil {
		return nil, err
	}
	jobs := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		jobs = append(jobs, jobpool.NewJob(func() (jobpool.JobResult, error) {
			res, err := a.indexesInRegion(conn, region)
			if err != nil {
				if Is400AccessDeniedError(err) {
					log.Warn().Str("region", region).Msg("error accessing region for Amazon Kendra API")
					return []any{}, nil
				}
				if IsServiceNotAvailableInRegionError(err) {
					log.Debug().Str("region", region).Msg("Amazon Kendra is not available in region")
					return []any{}, nil
				}
				if isKendraNotAuthorized(err) {
					log.Debug().Str("region", region).Msg("account is not authorized to use Amazon Kendra in region")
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

func (a *mqlAwsKendra) indexesInRegion(conn *connection.AwsConnection, region string) ([]any, error) {
	res := []any{}
	paginator := kendra.NewListIndicesPaginator(conn.Kendra(region), &kendra.ListIndicesInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, err
		}
		for _, idx := range page.IndexConfigurationSummaryItems {
			id := convert.ToValue(idx.Id)
			if id == "" {
				continue
			}
			idxArn := fmt.Sprintf(kendraIndexArnPattern, region, conn.AccountId(), id)
			mqlIndex, err := CreateResource(a.MqlRuntime, ResourceAwsKendraIndex, map[string]*llx.RawData{
				"__id":      llx.StringData(idxArn),
				"arn":       llx.StringData(idxArn),
				"id":        llx.StringData(id),
				"name":      llx.StringDataPtr(idx.Name),
				"region":    llx.StringData(region),
				"edition":   llx.StringData(string(idx.Edition)),
				"status":    llx.StringData(string(idx.Status)),
				"createdAt": llx.TimeDataPtr(idx.CreatedAt),
				"updatedAt": llx.TimeDataPtr(idx.UpdatedAt),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlIndex)
		}
	}
	return res, nil
}

// kendra is named after the connection method so the permission extractor
// attributes calls made through it to the kendra service.
func (a *mqlAwsKendraIndex) kendra() *kendra.Client {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return conn.Kendra(a.Region.Data)
}

func (a *mqlAwsKendraIndex) fetchDetail() (*kendra.DescribeIndexOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	id := a.Id.Data
	out, err := a.kendra().DescribeIndex(context.Background(), &kendra.DescribeIndexInput{Id: &id})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("kendra:DescribeIndex"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsKendraIndex) fetchQuerySuggestionsConfig() (*kendra.DescribeQuerySuggestionsConfigOutput, error) {
	if a.qsFetched.Load() {
		return a.qsConfig, nil
	}
	a.qsLock.Lock()
	defer a.qsLock.Unlock()
	if a.qsFetched.Load() {
		return a.qsConfig, nil
	}
	id := a.Id.Data
	out, err := a.kendra().DescribeQuerySuggestionsConfig(context.Background(), &kendra.DescribeQuerySuggestionsConfigInput{IndexId: &id})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("kendra:DescribeQuerySuggestionsConfig"))
		}
		return nil, err
	}
	a.qsConfig = out
	a.qsFetched.Store(true)
	return a.qsConfig, nil
}

func (a *mqlAwsKendraIndex) description() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.Description), nil
}

func (a *mqlAwsKendraIndex) errorMessage() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.ErrorMessage), nil
}

func (a *mqlAwsKendraIndex) iamRole() (*mqlAwsIamRole, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return kendraIamRole(a.MqlRuntime, convert.ToValue(d.RoleArn), &a.IamRole)
}

func (a *mqlAwsKendraIndex) kmsKey() (*mqlAwsKmsKey, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	keyId := ""
	if d.ServerSideEncryptionConfiguration != nil {
		keyId = convert.ToValue(d.ServerSideEncryptionConfiguration.KmsKeyId)
	}
	keyArn := kendraKmsKeyArn(keyId, a.Region.Data, a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId())
	if keyArn == "" {
		a.KmsKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsKmsKey, map[string]*llx.RawData{"arn": llx.StringData(keyArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsKendraIndex) userContextPolicy() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return string(d.UserContextPolicy), nil
}

func (a *mqlAwsKendraIndex) userGroupResolutionMode() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.UserGroupResolutionConfiguration == nil {
		return "", nil
	}
	return string(d.UserGroupResolutionConfiguration.UserGroupResolutionMode), nil
}

type mqlAwsKendraIndexUserTokenConfigurationInternal struct {
	cacheSecretArn string
}

func (a *mqlAwsKendraIndex) userTokenConfigurations() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for i, c := range d.UserTokenConfigurations {
		t := decodeKendraUserToken(c)
		if t.tokenType == "" {
			continue
		}
		mqlCfg, err := CreateResource(a.MqlRuntime, ResourceAwsKendraIndexUserTokenConfiguration, map[string]*llx.RawData{
			"__id":                   llx.StringData(fmt.Sprintf("%s/userToken/%d", a.Arn.Data, i)),
			"tokenType":              llx.StringData(t.tokenType),
			"keyLocation":            llx.StringData(t.keyLocation),
			"url":                    llx.StringData(t.url),
			"issuer":                 llx.StringData(t.issuer),
			"claimRegex":             llx.StringData(t.claimRegex),
			"userNameAttributeField": llx.StringData(t.userNameAttributeField),
			"groupAttributeField":    llx.StringData(t.groupAttributeField),
		})
		if err != nil {
			return nil, err
		}
		mc := mqlCfg.(*mqlAwsKendraIndexUserTokenConfiguration)
		mc.cacheSecretArn = t.secretArn
		res = append(res, mc)
	}
	return res, nil
}

func (a *mqlAwsKendraIndexUserTokenConfiguration) secret() (*mqlAwsSecretsmanagerSecret, error) {
	return kendraSecret(a.MqlRuntime, a.cacheSecretArn, &a.Secret)
}

func (a *mqlAwsKendraIndex) queryCapacityUnits() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if d.CapacityUnits == nil || d.CapacityUnits.QueryCapacityUnits == nil {
		a.QueryCapacityUnits.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*d.CapacityUnits.QueryCapacityUnits), nil
}

func (a *mqlAwsKendraIndex) storageCapacityUnits() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if d.CapacityUnits == nil || d.CapacityUnits.StorageCapacityUnits == nil {
		a.StorageCapacityUnits.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*d.CapacityUnits.StorageCapacityUnits), nil
}

func (a *mqlAwsKendraIndex) indexedTextDocumentsCount() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if d.IndexStatistics == nil || d.IndexStatistics.TextDocumentStatistics == nil {
		a.IndexedTextDocumentsCount.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(d.IndexStatistics.TextDocumentStatistics.IndexedTextDocumentsCount), nil
}

func (a *mqlAwsKendraIndex) indexedTextBytes() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if d.IndexStatistics == nil || d.IndexStatistics.TextDocumentStatistics == nil {
		a.IndexedTextBytes.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return d.IndexStatistics.TextDocumentStatistics.IndexedTextBytes, nil
}

func (a *mqlAwsKendraIndex) indexedQuestionAnswersCount() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if d.IndexStatistics == nil || d.IndexStatistics.FaqStatistics == nil {
		a.IndexedQuestionAnswersCount.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(d.IndexStatistics.FaqStatistics.IndexedQuestionAnswersCount), nil
}

func (a *mqlAwsKendraIndex) querySuggestionsMode() (string, error) {
	c, err := a.fetchQuerySuggestionsConfig()
	if err != nil {
		return "", err
	}
	return string(c.Mode), nil
}

func (a *mqlAwsKendraIndex) querySuggestionsStatus() (string, error) {
	c, err := a.fetchQuerySuggestionsConfig()
	if err != nil {
		return "", err
	}
	return string(c.Status), nil
}

func (a *mqlAwsKendraIndex) querySuggestionsIncludeQueriesWithoutUserInformation() (bool, error) {
	c, err := a.fetchQuerySuggestionsConfig()
	if err != nil {
		return false, err
	}
	if c.IncludeQueriesWithoutUserInformation == nil {
		a.QuerySuggestionsIncludeQueriesWithoutUserInformation.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *c.IncludeQueriesWithoutUserInformation, nil
}

func (a *mqlAwsKendraIndex) querySuggestionsQueryLogLookBackWindowInDays() (int64, error) {
	c, err := a.fetchQuerySuggestionsConfig()
	if err != nil {
		return 0, err
	}
	return kendraOptionalInt(c.QueryLogLookBackWindowInDays, &a.QuerySuggestionsQueryLogLookBackWindowInDays), nil
}

func (a *mqlAwsKendraIndex) querySuggestionsMinimumNumberOfQueryingUsers() (int64, error) {
	c, err := a.fetchQuerySuggestionsConfig()
	if err != nil {
		return 0, err
	}
	return kendraOptionalInt(c.MinimumNumberOfQueryingUsers, &a.QuerySuggestionsMinimumNumberOfQueryingUsers), nil
}

func (a *mqlAwsKendraIndex) querySuggestionsMinimumQueryCount() (int64, error) {
	c, err := a.fetchQuerySuggestionsConfig()
	if err != nil {
		return 0, err
	}
	return kendraOptionalInt(c.MinimumQueryCount, &a.QuerySuggestionsMinimumQueryCount), nil
}

func (a *mqlAwsKendraIndex) dataSources() ([]any, error) {
	id := a.Id.Data
	res := []any{}
	paginator := kendra.NewListDataSourcesPaginator(a.kendra(), &kendra.ListDataSourcesInput{IndexId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("kendra:ListDataSources"))
			}
			return nil, err
		}
		for _, ds := range page.SummaryItems {
			dsId := convert.ToValue(ds.Id)
			if dsId == "" {
				continue
			}
			dsArn := a.Arn.Data + "/data-source/" + dsId
			mqlDs, err := CreateResource(a.MqlRuntime, ResourceAwsKendraDataSource, map[string]*llx.RawData{
				"__id":         llx.StringData(dsArn),
				"arn":          llx.StringData(dsArn),
				"id":           llx.StringData(dsId),
				"name":         llx.StringDataPtr(ds.Name),
				"region":       llx.StringData(a.Region.Data),
				"type":         llx.StringData(string(ds.Type)),
				"status":       llx.StringData(string(ds.Status)),
				"languageCode": llx.StringDataPtr(ds.LanguageCode),
				"createdAt":    llx.TimeDataPtr(ds.CreatedAt),
				"updatedAt":    llx.TimeDataPtr(ds.UpdatedAt),
			})
			if err != nil {
				return nil, err
			}
			md := mqlDs.(*mqlAwsKendraDataSource)
			md.parent = a
			res = append(res, md)
		}
	}
	return res, nil
}

func (a *mqlAwsKendraIndex) experiences() ([]any, error) {
	id := a.Id.Data
	res := []any{}
	paginator := kendra.NewListExperiencesPaginator(a.kendra(), &kendra.ListExperiencesInput{IndexId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("kendra:ListExperiences"))
			}
			return nil, err
		}
		for _, ex := range page.SummaryItems {
			exId := convert.ToValue(ex.Id)
			if exId == "" {
				continue
			}
			mqlEx, err := CreateResource(a.MqlRuntime, ResourceAwsKendraExperience, map[string]*llx.RawData{
				"__id":      llx.StringData(a.Arn.Data + "/experience/" + exId),
				"id":        llx.StringData(exId),
				"name":      llx.StringDataPtr(ex.Name),
				"status":    llx.StringData(string(ex.Status)),
				"createdAt": llx.TimeDataPtr(ex.CreatedAt),
				"endpoints": llx.ArrayData(kendraExperienceEndpoints(ex.Endpoints), types.String),
			})
			if err != nil {
				return nil, err
			}
			me := mqlEx.(*mqlAwsKendraExperience)
			me.parent = a
			res = append(res, me)
		}
	}
	return res, nil
}

func (a *mqlAwsKendraIndex) faqs() ([]any, error) {
	id := a.Id.Data
	res := []any{}
	paginator := kendra.NewListFaqsPaginator(a.kendra(), &kendra.ListFaqsInput{IndexId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("kendra:ListFaqs"))
			}
			return nil, err
		}
		for _, f := range page.FaqSummaryItems {
			faqId := convert.ToValue(f.Id)
			if faqId == "" {
				continue
			}
			faqArn := a.Arn.Data + "/faq/" + faqId
			mqlFaq, err := CreateResource(a.MqlRuntime, ResourceAwsKendraFaq, map[string]*llx.RawData{
				"__id":         llx.StringData(faqArn),
				"arn":          llx.StringData(faqArn),
				"id":           llx.StringData(faqId),
				"name":         llx.StringDataPtr(f.Name),
				"status":       llx.StringData(string(f.Status)),
				"fileFormat":   llx.StringData(string(f.FileFormat)),
				"languageCode": llx.StringDataPtr(f.LanguageCode),
				"createdAt":    llx.TimeDataPtr(f.CreatedAt),
				"updatedAt":    llx.TimeDataPtr(f.UpdatedAt),
			})
			if err != nil {
				return nil, err
			}
			mf := mqlFaq.(*mqlAwsKendraFaq)
			mf.parent = a
			res = append(res, mf)
		}
	}
	return res, nil
}

func (a *mqlAwsKendraIndex) thesauri() ([]any, error) {
	id := a.Id.Data
	res := []any{}
	paginator := kendra.NewListThesauriPaginator(a.kendra(), &kendra.ListThesauriInput{IndexId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("kendra:ListThesauri"))
			}
			return nil, err
		}
		for _, t := range page.ThesaurusSummaryItems {
			tId := convert.ToValue(t.Id)
			if tId == "" {
				continue
			}
			tArn := a.Arn.Data + "/thesaurus/" + tId
			mqlT, err := CreateResource(a.MqlRuntime, ResourceAwsKendraThesaurus, map[string]*llx.RawData{
				"__id":      llx.StringData(tArn),
				"arn":       llx.StringData(tArn),
				"id":        llx.StringData(tId),
				"name":      llx.StringDataPtr(t.Name),
				"status":    llx.StringData(string(t.Status)),
				"createdAt": llx.TimeDataPtr(t.CreatedAt),
				"updatedAt": llx.TimeDataPtr(t.UpdatedAt),
			})
			if err != nil {
				return nil, err
			}
			mt := mqlT.(*mqlAwsKendraThesaurus)
			mt.parent = a
			res = append(res, mt)
		}
	}
	return res, nil
}

// ListFeaturedResultsSets has no paginator in the SDK, so the token is followed by hand.
func (a *mqlAwsKendraIndex) featuredResultsSets() ([]any, error) {
	id := a.Id.Data
	res := []any{}
	var token *string
	for {
		page, err := a.kendra().ListFeaturedResultsSets(context.Background(), &kendra.ListFeaturedResultsSetsInput{IndexId: &id, NextToken: token})
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("kendra:ListFeaturedResultsSets"))
			}
			return nil, err
		}
		for _, s := range page.FeaturedResultsSetSummaryItems {
			sId := convert.ToValue(s.FeaturedResultsSetId)
			if sId == "" {
				continue
			}
			mqlS, err := CreateResource(a.MqlRuntime, ResourceAwsKendraFeaturedResultsSet, map[string]*llx.RawData{
				"__id":      llx.StringData(a.Arn.Data + "/featured-results-set/" + sId),
				"id":        llx.StringData(sId),
				"name":      llx.StringDataPtr(s.FeaturedResultsSetName),
				"status":    llx.StringData(string(s.Status)),
				"createdAt": llx.TimeDataPtr(kendraMillisToTime(s.CreationTimestamp)),
				"updatedAt": llx.TimeDataPtr(kendraMillisToTime(s.LastUpdatedTimestamp)),
			})
			if err != nil {
				return nil, err
			}
			ms := mqlS.(*mqlAwsKendraFeaturedResultsSet)
			ms.parent = a
			res = append(res, ms)
		}
		if !kendraHasNextPage(token, page.NextToken) {
			break
		}
		token = page.NextToken
	}
	return res, nil
}

func (a *mqlAwsKendraIndex) querySuggestionsBlockLists() ([]any, error) {
	id := a.Id.Data
	res := []any{}
	paginator := kendra.NewListQuerySuggestionsBlockListsPaginator(a.kendra(), &kendra.ListQuerySuggestionsBlockListsInput{IndexId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("kendra:ListQuerySuggestionsBlockLists"))
			}
			return nil, err
		}
		for _, b := range page.BlockListSummaryItems {
			bId := convert.ToValue(b.Id)
			if bId == "" {
				continue
			}
			bArn := a.Arn.Data + "/query-suggestions-block-list/" + bId
			mqlB, err := CreateResource(a.MqlRuntime, ResourceAwsKendraQuerySuggestionsBlockList, map[string]*llx.RawData{
				"__id":      llx.StringData(bArn),
				"arn":       llx.StringData(bArn),
				"id":        llx.StringData(bId),
				"name":      llx.StringDataPtr(b.Name),
				"status":    llx.StringData(string(b.Status)),
				"itemCount": llx.IntDataPtr(b.ItemCount),
				"createdAt": llx.TimeDataPtr(b.CreatedAt),
				"updatedAt": llx.TimeDataPtr(b.UpdatedAt),
			})
			if err != nil {
				return nil, err
			}
			mb := mqlB.(*mqlAwsKendraQuerySuggestionsBlockList)
			mb.parent = a
			res = append(res, mb)
		}
	}
	return res, nil
}

func (a *mqlAwsKendraIndex) accessControlConfigurations() ([]any, error) {
	id := a.Id.Data
	res := []any{}
	paginator := kendra.NewListAccessControlConfigurationsPaginator(a.kendra(), &kendra.ListAccessControlConfigurationsInput{IndexId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("kendra:ListAccessControlConfigurations"))
			}
			return nil, err
		}
		for _, c := range page.AccessControlConfigurations {
			cId := convert.ToValue(c.Id)
			if cId == "" {
				continue
			}
			mqlC, err := CreateResource(a.MqlRuntime, ResourceAwsKendraAccessControlConfiguration, map[string]*llx.RawData{
				"__id": llx.StringData(a.Arn.Data + "/access-control-configuration/" + cId),
				"id":   llx.StringData(cId),
			})
			if err != nil {
				return nil, err
			}
			mc := mqlC.(*mqlAwsKendraAccessControlConfiguration)
			mc.parent = a
			res = append(res, mc)
		}
	}
	return res, nil
}

func (a *mqlAwsKendraIndex) tags() (map[string]any, error) {
	return kendraTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// --- Data sources ---

type mqlAwsKendraDataSourceInternal struct {
	parent    *mqlAwsKendraIndex
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *kendra.DescribeDataSourceOutput
}

func (a *mqlAwsKendraDataSource) fetchDetail() (*kendra.DescribeDataSourceOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	id := a.Id.Data
	indexId := a.parent.Id.Data
	out, err := a.parent.kendra().DescribeDataSource(context.Background(), &kendra.DescribeDataSourceInput{Id: &id, IndexId: &indexId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("kendra:DescribeDataSource"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsKendraDataSource) index() (*mqlAwsKendraIndex, error) {
	return a.parent, nil
}

func (a *mqlAwsKendraDataSource) description() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.Description), nil
}

func (a *mqlAwsKendraDataSource) errorMessage() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.ErrorMessage), nil
}

func (a *mqlAwsKendraDataSource) iamRole() (*mqlAwsIamRole, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return kendraIamRole(a.MqlRuntime, convert.ToValue(d.RoleArn), &a.IamRole)
}

func (a *mqlAwsKendraDataSource) schedule() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.Schedule), nil
}

func (a *mqlAwsKendraDataSource) connector() (kendraConnector, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return kendraConnector{}, err
	}
	return decodeKendraConnector(d.VpcConfiguration, d.Configuration), nil
}

func (a *mqlAwsKendraDataSource) subnets() ([]any, error) {
	c, err := a.connector()
	if err != nil {
		return nil, err
	}
	return kendraSubnets(a.MqlRuntime, a.Region.Data, c.subnetIds)
}

func (a *mqlAwsKendraDataSource) securityGroups() ([]any, error) {
	c, err := a.connector()
	if err != nil {
		return nil, err
	}
	return kendraSecurityGroups(a.MqlRuntime, a.Region.Data, c.securityGroupIds)
}

func (a *mqlAwsKendraDataSource) secret() (*mqlAwsSecretsmanagerSecret, error) {
	c, err := a.connector()
	if err != nil {
		return nil, err
	}
	return kendraSecret(a.MqlRuntime, c.secretArn, &a.Secret)
}

func (a *mqlAwsKendraDataSource) bucket() (*mqlAwsS3Bucket, error) {
	c, err := a.connector()
	if err != nil {
		return nil, err
	}
	return kendraBucket(a.MqlRuntime, c.bucket, &a.Bucket)
}

func (a *mqlAwsKendraDataSource) enrichment() (kendraEnrichment, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return kendraEnrichment{}, err
	}
	return decodeKendraEnrichment(d.CustomDocumentEnrichmentConfiguration), nil
}

func (a *mqlAwsKendraDataSource) documentEnrichmentRole() (*mqlAwsIamRole, error) {
	e, err := a.enrichment()
	if err != nil {
		return nil, err
	}
	return kendraIamRole(a.MqlRuntime, e.roleArn, &a.DocumentEnrichmentRole)
}

func (a *mqlAwsKendraDataSource) preExtractionHookFunction() (*mqlAwsLambdaFunction, error) {
	e, err := a.enrichment()
	if err != nil {
		return nil, err
	}
	return kendraLambda(a.MqlRuntime, e.preLambdaArn, &a.PreExtractionHookFunction)
}

func (a *mqlAwsKendraDataSource) postExtractionHookFunction() (*mqlAwsLambdaFunction, error) {
	e, err := a.enrichment()
	if err != nil {
		return nil, err
	}
	return kendraLambda(a.MqlRuntime, e.postLambdaArn, &a.PostExtractionHookFunction)
}

func (a *mqlAwsKendraDataSource) documentEnrichmentBucket() (*mqlAwsS3Bucket, error) {
	e, err := a.enrichment()
	if err != nil {
		return nil, err
	}
	return kendraBucket(a.MqlRuntime, e.bucket, &a.DocumentEnrichmentBucket)
}

func (a *mqlAwsKendraDataSource) syncJobs() ([]any, error) {
	id := a.Id.Data
	indexId := a.parent.Id.Data
	res := []any{}
	paginator := kendra.NewListDataSourceSyncJobsPaginator(a.parent.kendra(), &kendra.ListDataSourceSyncJobsInput{Id: &id, IndexId: &indexId})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("kendra:ListDataSourceSyncJobs"))
			}
			return nil, err
		}
		for _, j := range page.History {
			execId := convert.ToValue(j.ExecutionId)
			if execId == "" {
				continue
			}
			m := decodeKendraSyncMetrics(j.Metrics)
			mqlJob, err := CreateResource(a.MqlRuntime, ResourceAwsKendraDataSourceSyncJob, map[string]*llx.RawData{
				"__id":              llx.StringData(a.Arn.Data + "/sync-job/" + execId),
				"executionId":       llx.StringData(execId),
				"status":            llx.StringData(string(j.Status)),
				"startTime":         llx.TimeDataPtr(j.StartTime),
				"endTime":           llx.TimeDataPtr(j.EndTime),
				"errorCode":         llx.StringData(string(j.ErrorCode)),
				"errorMessage":      llx.StringDataPtr(j.ErrorMessage),
				"documentsAdded":    m.added,
				"documentsModified": m.modified,
				"documentsDeleted":  m.deleted,
				"documentsFailed":   m.failed,
				"documentsScanned":  m.scanned,
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlJob)
		}
	}
	return res, nil
}

func (a *mqlAwsKendraDataSource) tags() (map[string]any, error) {
	return kendraTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// --- Experiences ---

type mqlAwsKendraExperienceInternal struct {
	parent    *mqlAwsKendraIndex
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *kendra.DescribeExperienceOutput
}

func (a *mqlAwsKendraExperience) fetchDetail() (*kendra.DescribeExperienceOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	id := a.Id.Data
	indexId := a.parent.Id.Data
	out, err := a.parent.kendra().DescribeExperience(context.Background(), &kendra.DescribeExperienceInput{Id: &id, IndexId: &indexId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("kendra:DescribeExperience"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsKendraExperience) index() (*mqlAwsKendraIndex, error) {
	return a.parent, nil
}

func (a *mqlAwsKendraExperience) description() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.Description), nil
}

func (a *mqlAwsKendraExperience) errorMessage() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.ErrorMessage), nil
}

func (a *mqlAwsKendraExperience) updatedAt() (*time.Time, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return d.UpdatedAt, nil
}

func (a *mqlAwsKendraExperience) iamRole() (*mqlAwsIamRole, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return kendraIamRole(a.MqlRuntime, convert.ToValue(d.RoleArn), &a.IamRole)
}

func (a *mqlAwsKendraExperience) contentSource() (*kendratypes.ContentSourceConfiguration, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if d.Configuration == nil {
		return nil, nil
	}
	return d.Configuration.ContentSourceConfiguration, nil
}

func (a *mqlAwsKendraExperience) dataSources() ([]any, error) {
	cs, err := a.contentSource()
	if err != nil {
		return nil, err
	}
	if cs == nil || len(cs.DataSourceIds) == 0 {
		return []any{}, nil
	}
	list := a.parent.GetDataSources()
	if list.Error != nil {
		return nil, list.Error
	}
	return kendraPickById(list.Data, cs.DataSourceIds, func(r any) string { return r.(*mqlAwsKendraDataSource).Id.Data }), nil
}

func (a *mqlAwsKendraExperience) faqs() ([]any, error) {
	cs, err := a.contentSource()
	if err != nil {
		return nil, err
	}
	if cs == nil || len(cs.FaqIds) == 0 {
		return []any{}, nil
	}
	list := a.parent.GetFaqs()
	if list.Error != nil {
		return nil, list.Error
	}
	return kendraPickById(list.Data, cs.FaqIds, func(r any) string { return r.(*mqlAwsKendraFaq).Id.Data }), nil
}

func (a *mqlAwsKendraExperience) directPutContent() (bool, error) {
	cs, err := a.contentSource()
	if err != nil {
		return false, err
	}
	return cs != nil && cs.DirectPutContent, nil
}

func (a *mqlAwsKendraExperience) identityAttributeName() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.Configuration == nil || d.Configuration.UserIdentityConfiguration == nil {
		return "", nil
	}
	return convert.ToValue(d.Configuration.UserIdentityConfiguration.IdentityAttributeName), nil
}

func (a *mqlAwsKendraExperience) personas() ([]any, error) {
	id := a.Id.Data
	indexId := a.parent.Id.Data
	res := []any{}
	paginator := kendra.NewListEntityPersonasPaginator(a.parent.kendra(), &kendra.ListEntityPersonasInput{Id: &id, IndexId: &indexId})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("kendra:ListEntityPersonas"))
			}
			return nil, err
		}
		for _, p := range page.SummaryItems {
			entityId := convert.ToValue(p.EntityId)
			if entityId == "" {
				continue
			}
			mqlP, err := CreateResource(a.MqlRuntime, ResourceAwsKendraExperiencePersona, map[string]*llx.RawData{
				"__id":      llx.StringData(a.__id + "/persona/" + entityId),
				"entityId":  llx.StringData(entityId),
				"persona":   llx.StringData(string(p.Persona)),
				"createdAt": llx.TimeDataPtr(p.CreatedAt),
				"updatedAt": llx.TimeDataPtr(p.UpdatedAt),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlP)
		}
	}
	return res, nil
}

// --- FAQs ---

type mqlAwsKendraFaqInternal struct {
	parent    *mqlAwsKendraIndex
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *kendra.DescribeFaqOutput
}

func (a *mqlAwsKendraFaq) fetchDetail() (*kendra.DescribeFaqOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	id := a.Id.Data
	indexId := a.parent.Id.Data
	out, err := a.parent.kendra().DescribeFaq(context.Background(), &kendra.DescribeFaqInput{Id: &id, IndexId: &indexId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("kendra:DescribeFaq"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsKendraFaq) index() (*mqlAwsKendraIndex, error) {
	return a.parent, nil
}

func (a *mqlAwsKendraFaq) description() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.Description), nil
}

func (a *mqlAwsKendraFaq) errorMessage() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.ErrorMessage), nil
}

func (a *mqlAwsKendraFaq) iamRole() (*mqlAwsIamRole, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return kendraIamRole(a.MqlRuntime, convert.ToValue(d.RoleArn), &a.IamRole)
}

func (a *mqlAwsKendraFaq) bucket() (*mqlAwsS3Bucket, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	b, _ := kendraS3Path(d.S3Path)
	return kendraBucket(a.MqlRuntime, b, &a.Bucket)
}

func (a *mqlAwsKendraFaq) s3Key() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	_, k := kendraS3Path(d.S3Path)
	return k, nil
}

func (a *mqlAwsKendraFaq) tags() (map[string]any, error) {
	return kendraTags(a.MqlRuntime, a.parent.Region.Data, a.Arn.Data)
}

// --- Thesauri ---

type mqlAwsKendraThesaurusInternal struct {
	parent    *mqlAwsKendraIndex
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *kendra.DescribeThesaurusOutput
}

func (a *mqlAwsKendraThesaurus) fetchDetail() (*kendra.DescribeThesaurusOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	id := a.Id.Data
	indexId := a.parent.Id.Data
	out, err := a.parent.kendra().DescribeThesaurus(context.Background(), &kendra.DescribeThesaurusInput{Id: &id, IndexId: &indexId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("kendra:DescribeThesaurus"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsKendraThesaurus) index() (*mqlAwsKendraIndex, error) {
	return a.parent, nil
}

func (a *mqlAwsKendraThesaurus) description() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.Description), nil
}

func (a *mqlAwsKendraThesaurus) errorMessage() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.ErrorMessage), nil
}

func (a *mqlAwsKendraThesaurus) iamRole() (*mqlAwsIamRole, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return kendraIamRole(a.MqlRuntime, convert.ToValue(d.RoleArn), &a.IamRole)
}

func (a *mqlAwsKendraThesaurus) bucket() (*mqlAwsS3Bucket, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	b, _ := kendraS3Path(d.SourceS3Path)
	return kendraBucket(a.MqlRuntime, b, &a.Bucket)
}

func (a *mqlAwsKendraThesaurus) s3Key() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	_, k := kendraS3Path(d.SourceS3Path)
	return k, nil
}

func (a *mqlAwsKendraThesaurus) fileSizeBytes() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	return convert.ToValue(d.FileSizeBytes), nil
}

func (a *mqlAwsKendraThesaurus) termCount() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	return convert.ToValue(d.TermCount), nil
}

func (a *mqlAwsKendraThesaurus) synonymRuleCount() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	return convert.ToValue(d.SynonymRuleCount), nil
}

func (a *mqlAwsKendraThesaurus) tags() (map[string]any, error) {
	return kendraTags(a.MqlRuntime, a.parent.Region.Data, a.Arn.Data)
}

// --- Featured results sets ---

type mqlAwsKendraFeaturedResultsSetInternal struct {
	parent    *mqlAwsKendraIndex
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *kendra.DescribeFeaturedResultsSetOutput
}

func (a *mqlAwsKendraFeaturedResultsSet) fetchDetail() (*kendra.DescribeFeaturedResultsSetOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	id := a.Id.Data
	indexId := a.parent.Id.Data
	out, err := a.parent.kendra().DescribeFeaturedResultsSet(context.Background(), &kendra.DescribeFeaturedResultsSetInput{FeaturedResultsSetId: &id, IndexId: &indexId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("kendra:DescribeFeaturedResultsSet"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsKendraFeaturedResultsSet) index() (*mqlAwsKendraIndex, error) {
	return a.parent, nil
}

func (a *mqlAwsKendraFeaturedResultsSet) description() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.Description), nil
}

func (a *mqlAwsKendraFeaturedResultsSet) queryTexts() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return convert.SliceAnyToInterface(d.QueryTexts), nil
}

func (a *mqlAwsKendraFeaturedResultsSet) featuredDocumentsCount() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	return int64(len(d.FeaturedDocumentsWithMetadata)), nil
}

func (a *mqlAwsKendraFeaturedResultsSet) missingFeaturedDocumentsCount() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	return int64(len(d.FeaturedDocumentsMissing)), nil
}

// --- Query suggestions block lists ---

type mqlAwsKendraQuerySuggestionsBlockListInternal struct {
	parent    *mqlAwsKendraIndex
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *kendra.DescribeQuerySuggestionsBlockListOutput
}

func (a *mqlAwsKendraQuerySuggestionsBlockList) fetchDetail() (*kendra.DescribeQuerySuggestionsBlockListOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	id := a.Id.Data
	indexId := a.parent.Id.Data
	out, err := a.parent.kendra().DescribeQuerySuggestionsBlockList(context.Background(), &kendra.DescribeQuerySuggestionsBlockListInput{Id: &id, IndexId: &indexId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("kendra:DescribeQuerySuggestionsBlockList"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsKendraQuerySuggestionsBlockList) index() (*mqlAwsKendraIndex, error) {
	return a.parent, nil
}

func (a *mqlAwsKendraQuerySuggestionsBlockList) description() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.Description), nil
}

func (a *mqlAwsKendraQuerySuggestionsBlockList) errorMessage() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.ErrorMessage), nil
}

func (a *mqlAwsKendraQuerySuggestionsBlockList) iamRole() (*mqlAwsIamRole, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return kendraIamRole(a.MqlRuntime, convert.ToValue(d.RoleArn), &a.IamRole)
}

func (a *mqlAwsKendraQuerySuggestionsBlockList) bucket() (*mqlAwsS3Bucket, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	b, _ := kendraS3Path(d.SourceS3Path)
	return kendraBucket(a.MqlRuntime, b, &a.Bucket)
}

func (a *mqlAwsKendraQuerySuggestionsBlockList) s3Key() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	_, k := kendraS3Path(d.SourceS3Path)
	return k, nil
}

func (a *mqlAwsKendraQuerySuggestionsBlockList) fileSizeBytes() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	return convert.ToValue(d.FileSizeBytes), nil
}

func (a *mqlAwsKendraQuerySuggestionsBlockList) tags() (map[string]any, error) {
	return kendraTags(a.MqlRuntime, a.parent.Region.Data, a.Arn.Data)
}

// --- Access control configurations ---

type mqlAwsKendraAccessControlConfigurationInternal struct {
	parent    *mqlAwsKendraIndex
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *kendra.DescribeAccessControlConfigurationOutput
}

func (a *mqlAwsKendraAccessControlConfiguration) fetchDetail() (*kendra.DescribeAccessControlConfigurationOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	id := a.Id.Data
	indexId := a.parent.Id.Data
	out, err := a.parent.kendra().DescribeAccessControlConfiguration(context.Background(), &kendra.DescribeAccessControlConfigurationInput{Id: &id, IndexId: &indexId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("kendra:DescribeAccessControlConfiguration"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsKendraAccessControlConfiguration) index() (*mqlAwsKendraIndex, error) {
	return a.parent, nil
}

func (a *mqlAwsKendraAccessControlConfiguration) name() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.Name), nil
}

func (a *mqlAwsKendraAccessControlConfiguration) description() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.Description), nil
}

func (a *mqlAwsKendraAccessControlConfiguration) errorMessage() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.ErrorMessage), nil
}

func (a *mqlAwsKendraAccessControlConfiguration) principalsCount() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	return int64(len(d.AccessControlList)), nil
}

func (a *mqlAwsKendraAccessControlConfiguration) hierarchicalPrincipalsCount() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	return int64(len(d.HierarchicalAccessControlList)), nil
}

// --- Shared helpers ---

// isKendraNotAuthorized reports the answer Kendra gives in a region where the
// account may not use the service: NotAuthorizedException with status 400.
func isKendraNotAuthorized(err error) bool {
	if apiErr, ok := errors.AsType[smithy.APIError](err); ok {
		return apiErr.ErrorCode() == "NotAuthorizedException"
	}
	return false
}

func kendraTags(runtime *plugin.Runtime, region, resourceArn string) (map[string]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	out, err := conn.Kendra(region).ListTagsForResource(context.Background(), &kendra.ListTagsForResourceInput{ResourceARN: &resourceArn})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("kendra:ListTagsForResource"))
		}
		return nil, err
	}
	res := map[string]any{}
	for _, t := range out.Tags {
		res[convert.ToValue(t.Key)] = convert.ToValue(t.Value)
	}
	return res, nil
}

func kendraIamRole(runtime *plugin.Runtime, roleArn string, field *plugin.TValue[*mqlAwsIamRole]) (*mqlAwsIamRole, error) {
	if roleArn == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsIamRole, map[string]*llx.RawData{"arn": llx.StringData(roleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func kendraSecret(runtime *plugin.Runtime, secretArn string, field *plugin.TValue[*mqlAwsSecretsmanagerSecret]) (*mqlAwsSecretsmanagerSecret, error) {
	if secretArn == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsSecretsmanagerSecret, map[string]*llx.RawData{"arn": llx.StringData(secretArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsSecretsmanagerSecret), nil
}

func kendraBucket(runtime *plugin.Runtime, name string, field *plugin.TValue[*mqlAwsS3Bucket]) (*mqlAwsS3Bucket, error) {
	if name == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsS3Bucket, map[string]*llx.RawData{"name": llx.StringData(name)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsS3Bucket), nil
}

func kendraLambda(runtime *plugin.Runtime, fnArn string, field *plugin.TValue[*mqlAwsLambdaFunction]) (*mqlAwsLambdaFunction, error) {
	if fnArn == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsLambdaFunction, map[string]*llx.RawData{"arn": llx.StringData(fnArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsLambdaFunction), nil
}

func kendraSubnets(runtime *plugin.Runtime, region string, ids []string) ([]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	res := []any{}
	for _, id := range ids {
		if id == "" {
			continue
		}
		r, err := NewResource(runtime, ResourceAwsVpcSubnet, map[string]*llx.RawData{
			"arn": llx.StringData(fmt.Sprintf(subnetArnPattern, region, conn.AccountId(), id)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func kendraSecurityGroups(runtime *plugin.Runtime, region string, ids []string) ([]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	res := []any{}
	for _, id := range ids {
		if id == "" {
			continue
		}
		r, err := NewResource(runtime, ResourceAwsEc2Securitygroup, map[string]*llx.RawData{
			"arn": llx.StringData(NewSecurityGroupArn(region, conn.AccountId(), id)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// kendraKmsKeyArn turns the index's KMS key reference into an ARN. The API
// returns whatever was set at creation, which may be a key ID or an ARN.
func kendraKmsKeyArn(keyId, region, account string) string {
	if keyId == "" || strings.HasPrefix(keyId, "arn:") {
		return keyId
	}
	return fmt.Sprintf("arn:aws:kms:%s:%s:key/%s", region, account, keyId)
}

func kendraOptionalInt(v *int32, field *plugin.TValue[int64]) int64 {
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return 0
	}
	return int64(*v)
}

func kendraS3Path(p *kendratypes.S3Path) (bucket, key string) {
	if p == nil {
		return "", ""
	}
	return convert.ToValue(p.Bucket), convert.ToValue(p.Key)
}

func kendraMillisToTime(ms *int64) *time.Time {
	if ms == nil {
		return nil
	}
	t := time.UnixMilli(*ms).UTC()
	return &t
}

// kendraHasNextPage stops a hand-rolled pagination loop when no token is
// returned or the service returns the same token twice.
func kendraHasNextPage(prev, next *string) bool {
	n := convert.ToValue(next)
	return n != "" && n != convert.ToValue(prev)
}

func kendraExperienceEndpoints(eps []kendratypes.ExperienceEndpoint) []any {
	res := []any{}
	for _, e := range eps {
		if v := convert.ToValue(e.Endpoint); v != "" {
			res = append(res, v)
		}
	}
	return res
}

func kendraPickById(list []any, ids []string, idOf func(any) string) []any {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	res := []any{}
	for _, r := range list {
		if want[idOf(r)] {
			res = append(res, r)
		}
	}
	return res
}

type kendraUserToken struct {
	tokenType              string
	keyLocation            string
	url                    string
	issuer                 string
	claimRegex             string
	secretArn              string
	userNameAttributeField string
	groupAttributeField    string
}

// decodeKendraUserToken flattens a user token configuration, which holds
// either a JWT or a JSON token configuration.
func decodeKendraUserToken(c kendratypes.UserTokenConfiguration) kendraUserToken {
	if j := c.JwtTokenTypeConfiguration; j != nil {
		return kendraUserToken{
			tokenType:              "JWT",
			keyLocation:            string(j.KeyLocation),
			url:                    convert.ToValue(j.URL),
			issuer:                 convert.ToValue(j.Issuer),
			claimRegex:             convert.ToValue(j.ClaimRegex),
			secretArn:              convert.ToValue(j.SecretManagerArn),
			userNameAttributeField: convert.ToValue(j.UserNameAttributeField),
			groupAttributeField:    convert.ToValue(j.GroupAttributeField),
		}
	}
	if j := c.JsonTokenTypeConfiguration; j != nil {
		return kendraUserToken{
			tokenType:              "JSON",
			userNameAttributeField: convert.ToValue(j.UserNameAttributeField),
			groupAttributeField:    convert.ToValue(j.GroupAttributeField),
		}
	}
	return kendraUserToken{}
}

type kendraConnector struct {
	secretArn        string
	bucket           string
	subnetIds        []string
	securityGroupIds []string
}

// decodeKendraConnector reads the credential secret, S3 bucket, and VPC
// placement from a data source. The VPC placement is set on the data source
// for newer connectors and inside the connector configuration for older ones.
func decodeKendraConnector(vpc *kendratypes.DataSourceVpcConfiguration, cfg *kendratypes.DataSourceConfiguration) kendraConnector {
	res := kendraConnector{}
	var cfgVpc *kendratypes.DataSourceVpcConfiguration
	if cfg != nil {
		switch {
		case cfg.S3Configuration != nil:
			res.bucket = convert.ToValue(cfg.S3Configuration.BucketName)
		case cfg.BoxConfiguration != nil:
			res.secretArn, cfgVpc = convert.ToValue(cfg.BoxConfiguration.SecretArn), cfg.BoxConfiguration.VpcConfiguration
		case cfg.ConfluenceConfiguration != nil:
			res.secretArn, cfgVpc = convert.ToValue(cfg.ConfluenceConfiguration.SecretArn), cfg.ConfluenceConfiguration.VpcConfiguration
		case cfg.DatabaseConfiguration != nil:
			if cfg.DatabaseConfiguration.ConnectionConfiguration != nil {
				res.secretArn = convert.ToValue(cfg.DatabaseConfiguration.ConnectionConfiguration.SecretArn)
			}
			cfgVpc = cfg.DatabaseConfiguration.VpcConfiguration
		case cfg.FsxConfiguration != nil:
			res.secretArn, cfgVpc = convert.ToValue(cfg.FsxConfiguration.SecretArn), cfg.FsxConfiguration.VpcConfiguration
		case cfg.GitHubConfiguration != nil:
			res.secretArn, cfgVpc = convert.ToValue(cfg.GitHubConfiguration.SecretArn), cfg.GitHubConfiguration.VpcConfiguration
		case cfg.GoogleDriveConfiguration != nil:
			res.secretArn = convert.ToValue(cfg.GoogleDriveConfiguration.SecretArn)
		case cfg.JiraConfiguration != nil:
			res.secretArn, cfgVpc = convert.ToValue(cfg.JiraConfiguration.SecretArn), cfg.JiraConfiguration.VpcConfiguration
		case cfg.OneDriveConfiguration != nil:
			res.secretArn = convert.ToValue(cfg.OneDriveConfiguration.SecretArn)
		case cfg.QuipConfiguration != nil:
			res.secretArn, cfgVpc = convert.ToValue(cfg.QuipConfiguration.SecretArn), cfg.QuipConfiguration.VpcConfiguration
		case cfg.SalesforceConfiguration != nil:
			res.secretArn = convert.ToValue(cfg.SalesforceConfiguration.SecretArn)
		case cfg.ServiceNowConfiguration != nil:
			res.secretArn = convert.ToValue(cfg.ServiceNowConfiguration.SecretArn)
		case cfg.SharePointConfiguration != nil:
			res.secretArn, cfgVpc = convert.ToValue(cfg.SharePointConfiguration.SecretArn), cfg.SharePointConfiguration.VpcConfiguration
		case cfg.SlackConfiguration != nil:
			res.secretArn, cfgVpc = convert.ToValue(cfg.SlackConfiguration.SecretArn), cfg.SlackConfiguration.VpcConfiguration
		case cfg.TemplateConfiguration != nil && cfg.TemplateConfiguration.Template != nil:
			var doc map[string]any
			if raw, err := cfg.TemplateConfiguration.Template.MarshalSmithyDocument(); err == nil && json.Unmarshal(raw, &doc) == nil {
				res.secretArn, res.bucket = decodeKendraTemplate(doc)
			}
		}
	}
	if vpc == nil {
		vpc = cfgVpc
	}
	if vpc != nil {
		res.subnetIds = vpc.SubnetIds
		res.securityGroupIds = vpc.SecurityGroupIds
	}
	return res
}

// decodeKendraTemplate reads the credential secret and, for an S3 data source,
// the source bucket from a data source template schema. Template schemas keep
// the secret in a top-level secretArn and the S3 bucket under
// connectionConfiguration.repositoryEndpointMetadata.BucketName.
func decodeKendraTemplate(doc map[string]any) (secretArn, bucket string) {
	secretArn, _ = doc["secretArn"].(string)
	if cc, ok := doc["connectionConfiguration"].(map[string]any); ok {
		if md, ok := cc["repositoryEndpointMetadata"].(map[string]any); ok {
			if t, _ := doc["type"].(string); t == "S3" {
				bucket, _ = md["BucketName"].(string)
			}
		}
	}
	return secretArn, bucket
}

type kendraEnrichment struct {
	roleArn       string
	preLambdaArn  string
	postLambdaArn string
	bucket        string
}

// decodeKendraEnrichment reads the custom document enrichment hooks. Both
// hooks exchange documents through an S3 bucket; when both are set they name
// the same bucket.
func decodeKendraEnrichment(c *kendratypes.CustomDocumentEnrichmentConfiguration) kendraEnrichment {
	if c == nil {
		return kendraEnrichment{}
	}
	res := kendraEnrichment{roleArn: convert.ToValue(c.RoleArn)}
	if h := c.PreExtractionHookConfiguration; h != nil {
		res.preLambdaArn = convert.ToValue(h.LambdaArn)
		res.bucket = convert.ToValue(h.S3Bucket)
	}
	if h := c.PostExtractionHookConfiguration; h != nil {
		res.postLambdaArn = convert.ToValue(h.LambdaArn)
		if res.bucket == "" {
			res.bucket = convert.ToValue(h.S3Bucket)
		}
	}
	return res
}

type kendraSyncMetrics struct {
	added, modified, deleted, failed, scanned *llx.RawData
}

// decodeKendraSyncMetrics parses the sync job document counts, which the API
// returns as decimal strings. An absent or unparsable count is null.
func decodeKendraSyncMetrics(m *kendratypes.DataSourceSyncJobMetrics) kendraSyncMetrics {
	parse := func(s *string) *llx.RawData {
		if s == nil {
			return llx.NilData
		}
		n, err := strconv.ParseInt(*s, 10, 64)
		if err != nil {
			return llx.NilData
		}
		return llx.IntData(n)
	}
	if m == nil {
		return kendraSyncMetrics{llx.NilData, llx.NilData, llx.NilData, llx.NilData, llx.NilData}
	}
	return kendraSyncMetrics{
		added:    parse(m.DocumentsAdded),
		modified: parse(m.DocumentsModified),
		deleted:  parse(m.DocumentsDeleted),
		failed:   parse(m.DocumentsFailed),
		scanned:  parse(m.DocumentsScanned),
	}
}
