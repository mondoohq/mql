// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/lexmodelsv2"
	lextypes "github.com/aws/aws-sdk-go-v2/service/lexmodelsv2/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

const (
	lexBotArnPattern      = "arn:aws:lex:%s:%s:bot/%s"
	lexBotAliasArnPattern = "arn:aws:lex:%s:%s:bot-alias/%s/%s"
	lexTestSetArnPattern  = "arn:aws:lex:%s:%s:test-set/%s"
	lexDraftVersion       = "DRAFT"
)

func (a *mqlAwsLex) id() (string, error) {
	return "aws.lex", nil
}

// lexRegionalList runs fn in every enabled region and concatenates the
// results. A region that denies access or does not serve Lex is skipped.
func lexRegionalList(conn *connection.AwsConnection, what string, fn func(region string) ([]any, error)) ([]any, error) {
	regions, err := conn.Regions()
	if err != nil {
		return nil, err
	}
	jobs := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		jobs = append(jobs, jobpool.NewJob(func() (jobpool.JobResult, error) {
			res, err := fn(region)
			if err != nil {
				if Is400AccessDeniedError(err) {
					log.Warn().Str("region", region).Msgf("error accessing region for Amazon Lex %s", what)
					return []any{}, nil
				}
				if IsServiceNotAvailableInRegionError(err) {
					log.Debug().Str("region", region).Msg("Amazon Lex V2 is not available in region")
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

// --- Bots ---

type mqlAwsLexBotInternal struct {
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *lexmodelsv2.DescribeBotOutput
	policy    lexPolicyCache
}

func (a *mqlAwsLex) bots() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return lexRegionalList(conn, "bots", func(region string) ([]any, error) {
		svc := conn.LexModelsV2(region)
		res := []any{}
		paginator := lexmodelsv2.NewListBotsPaginator(svc, &lexmodelsv2.ListBotsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, b := range page.BotSummaries {
				botId := convert.ToValue(b.BotId)
				if botId == "" {
					continue
				}
				botArn := fmt.Sprintf(lexBotArnPattern, region, conn.AccountId(), botId)
				mqlBot, err := CreateResource(a.MqlRuntime, ResourceAwsLexBot, map[string]*llx.RawData{
					"__id":          llx.StringData(botArn),
					"arn":           llx.StringData(botArn),
					"id":            llx.StringData(botId),
					"name":          llx.StringDataPtr(b.BotName),
					"region":        llx.StringData(region),
					"description":   llx.StringDataPtr(b.Description),
					"type":          llx.StringData(string(b.BotType)),
					"status":        llx.StringData(string(b.BotStatus)),
					"latestVersion": llx.StringDataPtr(b.LatestBotVersion),
					"updatedAt":     llx.TimeDataPtr(b.LastUpdatedDateTime),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, mqlBot)
			}
		}
		return res, nil
	})
}

func initAwsLexBot(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to fetch aws.lex.bot")
	}
	wantArn, _ := args["arn"].Value.(string)
	if cached := cachedByArn(runtime, ResourceAwsLexBot, wantArn); cached != nil {
		return args, cached, nil
	}
	obj, err := CreateResource(runtime, ResourceAwsLex, map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	bots := obj.(*mqlAwsLex).GetBots()
	if bots.Error != nil {
		return nil, nil, bots.Error
	}
	for _, raw := range bots.Data {
		if b, ok := raw.(*mqlAwsLexBot); ok && b.Arn.Data == wantArn {
			return args, b, nil
		}
	}
	return nil, nil, fmt.Errorf("aws.lex.bot with arn %q not found", wantArn)
}

func (a *mqlAwsLexBot) fetchDetail() (*lexmodelsv2.DescribeBotOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	botId := a.Id.Data
	out, err := conn.LexModelsV2(a.Region.Data).DescribeBot(context.Background(), &lexmodelsv2.DescribeBotInput{BotId: &botId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("lex:DescribeBot"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return a.detail, nil
}

// settings returns the bot's draft settings in the shape shared with bot versions.
func (a *mqlAwsLexBot) settings() (*lexBotSettings, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return &lexBotSettings{
		dataPrivacy:    d.DataPrivacy,
		idleSessionTTL: d.IdleSessionTTLInSeconds,
		roleArn:        convert.ToValue(d.RoleArn),
		failureReasons: d.FailureReasons,
		members:        d.BotMembers,
	}, nil
}

func (a *mqlAwsLexBot) createdAt() (*time.Time, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return d.CreationDateTime, nil
}

func (a *mqlAwsLexBot) childDirected() (bool, error) {
	s, err := a.settings()
	if err != nil {
		return false, err
	}
	return lexChildDirected(s.dataPrivacy), nil
}

func (a *mqlAwsLexBot) idleSessionTtlInSeconds() (int64, error) {
	s, err := a.settings()
	if err != nil {
		return 0, err
	}
	if s.idleSessionTTL == nil {
		a.IdleSessionTtlInSeconds.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*s.idleSessionTTL), nil
}

func (a *mqlAwsLexBot) iamRole() (*mqlAwsIamRole, error) {
	s, err := a.settings()
	if err != nil {
		return nil, err
	}
	return lexIamRole(a.MqlRuntime, s.roleArn, &a.IamRole)
}

func (a *mqlAwsLexBot) errorLoggingEnabled() (bool, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return false, err
	}
	return d.ErrorLogSettings != nil && convert.ToValue(d.ErrorLogSettings.Enabled), nil
}

func (a *mqlAwsLexBot) failureReasons() ([]any, error) {
	s, err := a.settings()
	if err != nil {
		return nil, err
	}
	return stringsToArrayData(s.failureReasons), nil
}

func (a *mqlAwsLexBot) members() ([]any, error) {
	s, err := a.settings()
	if err != nil {
		return nil, err
	}
	return newLexBotMembers(a.MqlRuntime, a.__id, a.Region.Data, s.members)
}

func (a *mqlAwsLexBot) versions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	botId := a.Id.Data
	res := []any{}
	paginator := lexmodelsv2.NewListBotVersionsPaginator(conn.LexModelsV2(a.Region.Data), &lexmodelsv2.ListBotVersionsInput{BotId: &botId})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("lex:ListBotVersions"))
			}
			return nil, err
		}
		for _, v := range page.BotVersionSummaries {
			version := convert.ToValue(v.BotVersion)
			if version == "" {
				continue
			}
			mqlVersion, err := CreateResource(a.MqlRuntime, ResourceAwsLexBotVersion, map[string]*llx.RawData{
				"__id":        llx.StringData(a.Arn.Data + "/version/" + version),
				"version":     llx.StringData(version),
				"status":      llx.StringData(string(v.BotStatus)),
				"description": llx.StringDataPtr(v.Description),
				"createdAt":   llx.TimeDataPtr(v.CreationDateTime),
			})
			if err != nil {
				return nil, err
			}
			mv := mqlVersion.(*mqlAwsLexBotVersion)
			mv.parent = a
			res = append(res, mv)
		}
	}
	return res, nil
}

func (a *mqlAwsLexBot) aliases() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	botId := a.Id.Data
	res := []any{}
	paginator := lexmodelsv2.NewListBotAliasesPaginator(conn.LexModelsV2(a.Region.Data), &lexmodelsv2.ListBotAliasesInput{BotId: &botId})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("lex:ListBotAliases"))
			}
			return nil, err
		}
		for _, al := range page.BotAliasSummaries {
			aliasId := convert.ToValue(al.BotAliasId)
			if aliasId == "" {
				continue
			}
			aliasArn := fmt.Sprintf(lexBotAliasArnPattern, a.Region.Data, conn.AccountId(), botId, aliasId)
			mqlAlias, err := CreateResource(a.MqlRuntime, ResourceAwsLexBotAlias, map[string]*llx.RawData{
				"__id":        llx.StringData(aliasArn),
				"arn":         llx.StringData(aliasArn),
				"id":          llx.StringData(aliasId),
				"name":        llx.StringDataPtr(al.BotAliasName),
				"region":      llx.StringData(a.Region.Data),
				"description": llx.StringDataPtr(al.Description),
				"status":      llx.StringData(string(al.BotAliasStatus)),
				"createdAt":   llx.TimeDataPtr(al.CreationDateTime),
				"updatedAt":   llx.TimeDataPtr(al.LastUpdatedDateTime),
			})
			if err != nil {
				return nil, err
			}
			ma := mqlAlias.(*mqlAwsLexBotAlias)
			ma.parent = a
			ma.cacheVersion = convert.ToValue(al.BotVersion)
			res = append(res, ma)
		}
	}
	return res, nil
}

func (a *mqlAwsLexBot) replicas() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	botId := a.Id.Data
	out, err := conn.LexModelsV2(a.Region.Data).ListBotReplicas(context.Background(), &lexmodelsv2.ListBotReplicasInput{BotId: &botId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("lex:ListBotReplicas"))
		}
		return nil, err
	}
	res := []any{}
	for _, r := range out.BotReplicaSummaries {
		region := convert.ToValue(r.ReplicaRegion)
		if region == "" {
			continue
		}
		mqlReplica, err := CreateResource(a.MqlRuntime, ResourceAwsLexBotReplica, map[string]*llx.RawData{
			"__id":           llx.StringData(a.Arn.Data + "/replica/" + region),
			"region":         llx.StringData(region),
			"status":         llx.StringData(string(r.BotReplicaStatus)),
			"createdAt":      llx.TimeDataPtr(r.CreationDateTime),
			"failureReasons": llx.ArrayData(stringsToArrayData(r.FailureReasons), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlReplica)
	}
	return res, nil
}

func (a *mqlAwsLexBot) resourcePolicy() (string, error) {
	return a.policy.document(a.MqlRuntime, a.Region.Data, a.Arn.Data, &a.ResourcePolicy)
}

func (a *mqlAwsLexBot) policyStatements() ([]any, error) {
	return a.policy.statements(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

func (a *mqlAwsLexBot) hasWildcardPolicy() (bool, error) {
	return resourceIsPublicOrUnknown(a.GetPolicyStatements(), &a.HasWildcardPolicy)
}

// externalAccountPrincipals lists the accounts other than the bot's own
// that the policy names as principals. A refused read of the policy is an
// error on policyStatements and arrives here as one.
func (a *mqlAwsLexBot) externalAccountPrincipals() ([]any, error) {
	return resourceExternalAccountPrincipals(a.GetPolicyStatements(), &a.ExternalAccountPrincipals, a.Arn.Data)
}

func (a *mqlAwsLexBot) tags() (map[string]any, error) {
	return lexTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// --- Bot network members ---

type mqlAwsLexBotMemberInternal struct {
	region  string
	botId   string
	aliasId string
}

func newLexBotMembers(runtime *plugin.Runtime, parentId, region string, members []lextypes.BotMember) ([]any, error) {
	res := []any{}
	for _, m := range members {
		botId := convert.ToValue(m.BotMemberId)
		if botId == "" {
			continue
		}
		mqlMember, err := CreateResource(runtime, ResourceAwsLexBotMember, map[string]*llx.RawData{
			"__id":    llx.StringData(parentId + "/member/" + botId),
			"version": llx.StringDataPtr(m.BotMemberVersion),
		})
		if err != nil {
			return nil, err
		}
		mm := mqlMember.(*mqlAwsLexBotMember)
		mm.region = region
		mm.botId = botId
		mm.aliasId = convert.ToValue(m.BotMemberAliasId)
		res = append(res, mm)
	}
	return res, nil
}

func (a *mqlAwsLexBotMember) bot() (*mqlAwsLexBot, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res, err := NewResource(a.MqlRuntime, ResourceAwsLexBot, map[string]*llx.RawData{
		"arn": llx.StringData(fmt.Sprintf(lexBotArnPattern, a.region, conn.AccountId(), a.botId)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsLexBot), nil
}

func (a *mqlAwsLexBotMember) alias() (*mqlAwsLexBotAlias, error) {
	if a.aliasId == "" {
		a.Alias.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res, err := NewResource(a.MqlRuntime, ResourceAwsLexBotAlias, map[string]*llx.RawData{
		"arn": llx.StringData(fmt.Sprintf(lexBotAliasArnPattern, a.region, conn.AccountId(), a.botId, a.aliasId)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsLexBotAlias), nil
}

// --- Bot versions ---

// lexBotSettings holds the settings DescribeBot and DescribeBotVersion share.
type lexBotSettings struct {
	dataPrivacy    *lextypes.DataPrivacy
	idleSessionTTL *int32
	roleArn        string
	failureReasons []string
	members        []lextypes.BotMember
}

type mqlAwsLexBotVersionInternal struct {
	parent    *mqlAwsLexBot
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *lexBotSettings
}

// settings reads the version's settings. DescribeBotVersion only accepts
// numbered versions, so the DRAFT version's settings come from DescribeBot.
func (a *mqlAwsLexBotVersion) settings() (*lexBotSettings, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	if a.Version.Data == lexDraftVersion {
		s, err := a.parent.settings()
		if err != nil {
			return nil, err
		}
		a.detail = s
		a.fetched.Store(true)
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	botId := a.parent.Id.Data
	version := a.Version.Data
	d, err := conn.LexModelsV2(a.parent.Region.Data).DescribeBotVersion(context.Background(), &lexmodelsv2.DescribeBotVersionInput{
		BotId:      &botId,
		BotVersion: &version,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("lex:DescribeBotVersion"))
		}
		return nil, err
	}
	a.detail = &lexBotSettings{
		dataPrivacy:    d.DataPrivacy,
		idleSessionTTL: d.IdleSessionTTLInSeconds,
		roleArn:        convert.ToValue(d.RoleArn),
		failureReasons: d.FailureReasons,
		members:        d.BotMembers,
	}
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsLexBotVersion) bot() (*mqlAwsLexBot, error) {
	return a.parent, nil
}

func (a *mqlAwsLexBotVersion) childDirected() (bool, error) {
	s, err := a.settings()
	if err != nil {
		return false, err
	}
	return lexChildDirected(s.dataPrivacy), nil
}

func (a *mqlAwsLexBotVersion) idleSessionTtlInSeconds() (int64, error) {
	s, err := a.settings()
	if err != nil {
		return 0, err
	}
	if s.idleSessionTTL == nil {
		a.IdleSessionTtlInSeconds.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*s.idleSessionTTL), nil
}

func (a *mqlAwsLexBotVersion) iamRole() (*mqlAwsIamRole, error) {
	s, err := a.settings()
	if err != nil {
		return nil, err
	}
	return lexIamRole(a.MqlRuntime, s.roleArn, &a.IamRole)
}

func (a *mqlAwsLexBotVersion) failureReasons() ([]any, error) {
	s, err := a.settings()
	if err != nil {
		return nil, err
	}
	return stringsToArrayData(s.failureReasons), nil
}

func (a *mqlAwsLexBotVersion) members() ([]any, error) {
	s, err := a.settings()
	if err != nil {
		return nil, err
	}
	return newLexBotMembers(a.MqlRuntime, a.__id, a.parent.Region.Data, s.members)
}

func (a *mqlAwsLexBotVersion) locales() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	botId := a.parent.Id.Data
	version := a.Version.Data
	res := []any{}
	paginator := lexmodelsv2.NewListBotLocalesPaginator(conn.LexModelsV2(a.parent.Region.Data), &lexmodelsv2.ListBotLocalesInput{
		BotId:      &botId,
		BotVersion: &version,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("lex:ListBotLocales"))
			}
			return nil, err
		}
		for _, l := range page.BotLocaleSummaries {
			localeId := convert.ToValue(l.LocaleId)
			if localeId == "" {
				continue
			}
			mqlLocale, err := CreateResource(a.MqlRuntime, ResourceAwsLexBotLocale, map[string]*llx.RawData{
				"__id":                 llx.StringData(a.__id + "/locale/" + localeId),
				"localeId":             llx.StringData(localeId),
				"name":                 llx.StringDataPtr(l.LocaleName),
				"description":          llx.StringDataPtr(l.Description),
				"status":               llx.StringData(string(l.BotLocaleStatus)),
				"lastBuildSubmittedAt": llx.TimeDataPtr(l.LastBuildSubmittedDateTime),
				"updatedAt":            llx.TimeDataPtr(l.LastUpdatedDateTime),
			})
			if err != nil {
				return nil, err
			}
			ml := mqlLocale.(*mqlAwsLexBotLocale)
			ml.scope = lexLocaleScope{region: a.parent.Region.Data, botId: botId, version: version, localeId: localeId}
			res = append(res, ml)
		}
	}
	return res, nil
}

// --- Bot aliases ---

type mqlAwsLexBotAliasInternal struct {
	parent       *mqlAwsLexBot
	cacheVersion string
	fetchLock    sync.Mutex
	fetched      atomic.Bool
	detail       *lexmodelsv2.DescribeBotAliasOutput
	policy       lexPolicyCache
}

func initAwsLexBotAlias(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to fetch aws.lex.botAlias")
	}
	wantArn, _ := args["arn"].Value.(string)
	if cached := cachedByArn(runtime, ResourceAwsLexBotAlias, wantArn); cached != nil {
		return args, cached, nil
	}
	region, account, botId, _, err := parseLexBotAliasArn(wantArn)
	if err != nil {
		return nil, nil, err
	}
	obj, err := NewResource(runtime, ResourceAwsLexBot, map[string]*llx.RawData{
		"arn": llx.StringData(fmt.Sprintf(lexBotArnPattern, region, account, botId)),
	})
	if err != nil {
		return nil, nil, err
	}
	aliases := obj.(*mqlAwsLexBot).GetAliases()
	if aliases.Error != nil {
		return nil, nil, aliases.Error
	}
	for _, raw := range aliases.Data {
		if al, ok := raw.(*mqlAwsLexBotAlias); ok && al.Arn.Data == wantArn {
			return args, al, nil
		}
	}
	return nil, nil, fmt.Errorf("aws.lex.botAlias with arn %q not found", wantArn)
}

func (a *mqlAwsLexBotAlias) fetchDetail() (*lexmodelsv2.DescribeBotAliasOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	botId := a.parent.Id.Data
	aliasId := a.Id.Data
	out, err := conn.LexModelsV2(a.Region.Data).DescribeBotAlias(context.Background(), &lexmodelsv2.DescribeBotAliasInput{
		BotId:      &botId,
		BotAliasId: &aliasId,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("lex:DescribeBotAlias"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsLexBotAlias) bot() (*mqlAwsLexBot, error) {
	return a.parent, nil
}

func (a *mqlAwsLexBotAlias) version() (*mqlAwsLexBotVersion, error) {
	if a.cacheVersion == "" {
		a.Version.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	versions := a.parent.GetVersions()
	if versions.Error != nil {
		return nil, versions.Error
	}
	for _, raw := range versions.Data {
		if v, ok := raw.(*mqlAwsLexBotVersion); ok && v.Version.Data == a.cacheVersion {
			return v, nil
		}
	}
	a.Version.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlAwsLexBotAlias) sentimentAnalysisEnabled() (bool, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return false, err
	}
	return d.SentimentAnalysisSettings != nil && d.SentimentAnalysisSettings.DetectSentiment, nil
}

type mqlAwsLexBotAliasTextLogSettingInternal struct {
	cacheLogGroupArn string
}

func (a *mqlAwsLexBotAlias) textLogSettings() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := []any{}
	if d.ConversationLogSettings == nil {
		return res, nil
	}
	for i, s := range d.ConversationLogSettings.TextLogSettings {
		groupArn, prefix := lexTextLogDestination(s.Destination)
		mqlSetting, err := CreateResource(a.MqlRuntime, ResourceAwsLexBotAliasTextLogSetting, map[string]*llx.RawData{
			"__id":                    llx.StringData(fmt.Sprintf("%s/textLog/%d", a.Arn.Data, i)),
			"enabled":                 llx.BoolData(s.Enabled),
			"selectiveLoggingEnabled": llx.BoolData(convert.ToValue(s.SelectiveLoggingEnabled)),
			"logPrefix":               llx.StringData(prefix),
		})
		if err != nil {
			return nil, err
		}
		ms := mqlSetting.(*mqlAwsLexBotAliasTextLogSetting)
		ms.cacheLogGroupArn = groupArn
		res = append(res, ms)
	}
	return res, nil
}

func (a *mqlAwsLexBotAliasTextLogSetting) logGroup() (*mqlAwsCloudwatchLoggroup, error) {
	if a.cacheLogGroupArn == "" {
		a.LogGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsCloudwatchLoggroup, map[string]*llx.RawData{
		"arn": llx.StringData(a.cacheLogGroupArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsCloudwatchLoggroup), nil
}

type mqlAwsLexBotAliasAudioLogSettingInternal struct {
	cacheBucketArn string
	cacheKmsKeyArn string
}

func (a *mqlAwsLexBotAlias) audioLogSettings() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := []any{}
	if d.ConversationLogSettings == nil {
		return res, nil
	}
	for i, s := range d.ConversationLogSettings.AudioLogSettings {
		dest := lexAudioLogDestination(s.Destination)
		mqlSetting, err := CreateResource(a.MqlRuntime, ResourceAwsLexBotAliasAudioLogSetting, map[string]*llx.RawData{
			"__id":                    llx.StringData(fmt.Sprintf("%s/audioLog/%d", a.Arn.Data, i)),
			"enabled":                 llx.BoolData(s.Enabled),
			"selectiveLoggingEnabled": llx.BoolData(convert.ToValue(s.SelectiveLoggingEnabled)),
			"logPrefix":               llx.StringData(dest.logPrefix),
		})
		if err != nil {
			return nil, err
		}
		ms := mqlSetting.(*mqlAwsLexBotAliasAudioLogSetting)
		ms.cacheBucketArn = dest.bucketArn
		ms.cacheKmsKeyArn = dest.kmsKeyArn
		res = append(res, ms)
	}
	return res, nil
}

func (a *mqlAwsLexBotAliasAudioLogSetting) bucket() (*mqlAwsS3Bucket, error) {
	return s3BucketRefFromArn(a.MqlRuntime, a.cacheBucketArn, &a.Bucket)
}

func (a *mqlAwsLexBotAliasAudioLogSetting) kmsKey() (*mqlAwsKmsKey, error) {
	return lexKmsKey(a.MqlRuntime, a.cacheKmsKeyArn, &a.KmsKey)
}

type mqlAwsLexBotAliasLocaleSettingInternal struct {
	cacheLambdaArn string
}

func (a *mqlAwsLexBotAlias) localeSettings() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, localeId := range slices.Sorted(maps.Keys(d.BotAliasLocaleSettings)) {
		s := d.BotAliasLocaleSettings[localeId]
		lambdaArn, ifaceVersion := lexLambdaCodeHook(s.CodeHookSpecification)
		mqlSetting, err := CreateResource(a.MqlRuntime, ResourceAwsLexBotAliasLocaleSetting, map[string]*llx.RawData{
			"__id":                     llx.StringData(a.Arn.Data + "/locale/" + localeId),
			"localeId":                 llx.StringData(localeId),
			"enabled":                  llx.BoolData(s.Enabled),
			"codeHookInterfaceVersion": llx.StringData(ifaceVersion),
		})
		if err != nil {
			return nil, err
		}
		ms := mqlSetting.(*mqlAwsLexBotAliasLocaleSetting)
		ms.cacheLambdaArn = lambdaArn
		res = append(res, ms)
	}
	return res, nil
}

func (a *mqlAwsLexBotAliasLocaleSetting) lambdaFunction() (*mqlAwsLambdaFunction, error) {
	fnArn := lambdaFunctionArnWithoutQualifier(a.cacheLambdaArn)
	if fnArn == "" {
		a.LambdaFunction.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsLambdaFunction, map[string]*llx.RawData{
		"arn": llx.StringData(fnArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsLambdaFunction), nil
}

func (a *mqlAwsLexBotAlias) resourcePolicy() (string, error) {
	return a.policy.document(a.MqlRuntime, a.Region.Data, a.Arn.Data, &a.ResourcePolicy)
}

func (a *mqlAwsLexBotAlias) policyStatements() ([]any, error) {
	return a.policy.statements(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

func (a *mqlAwsLexBotAlias) hasWildcardPolicy() (bool, error) {
	return resourceIsPublicOrUnknown(a.GetPolicyStatements(), &a.HasWildcardPolicy)
}

// externalAccountPrincipals lists the accounts other than the alias's own
// that the policy names as principals. A refused read of the policy is an
// error on policyStatements and arrives here as one.
func (a *mqlAwsLexBotAlias) externalAccountPrincipals() ([]any, error) {
	return resourceExternalAccountPrincipals(a.GetPolicyStatements(), &a.ExternalAccountPrincipals, a.Arn.Data)
}

func (a *mqlAwsLexBotAlias) tags() (map[string]any, error) {
	return lexTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// --- Bot locales ---

// lexLocaleScope identifies a locale of a bot version, the scope every
// intent, slot, and slot type call needs.
type lexLocaleScope struct {
	region   string
	botId    string
	version  string
	localeId string
}

type mqlAwsLexBotLocaleInternal struct {
	scope     lexLocaleScope
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *lexmodelsv2.DescribeBotLocaleOutput
}

func (a *mqlAwsLexBotLocale) fetchDetail() (*lexmodelsv2.DescribeBotLocaleOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	out, err := conn.LexModelsV2(a.scope.region).DescribeBotLocale(context.Background(), &lexmodelsv2.DescribeBotLocaleInput{
		BotId:      &a.scope.botId,
		BotVersion: &a.scope.version,
		LocaleId:   &a.scope.localeId,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("lex:DescribeBotLocale"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsLexBotLocale) createdAt() (*time.Time, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return d.CreationDateTime, nil
}

func (a *mqlAwsLexBotLocale) failureReasons() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return stringsToArrayData(d.FailureReasons), nil
}

func (a *mqlAwsLexBotLocale) intentsCount() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if d.IntentsCount == nil {
		a.IntentsCount.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*d.IntentsCount), nil
}

func (a *mqlAwsLexBotLocale) slotTypesCount() (int64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if d.SlotTypesCount == nil {
		a.SlotTypesCount.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*d.SlotTypesCount), nil
}

func (a *mqlAwsLexBotLocale) nluIntentConfidenceThreshold() (float64, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if d.NluIntentConfidenceThreshold == nil {
		a.NluIntentConfidenceThreshold.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *d.NluIntentConfidenceThreshold, nil
}

func (a *mqlAwsLexBotLocale) voiceId() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.VoiceSettings == nil {
		return "", nil
	}
	return convert.ToValue(d.VoiceSettings.VoiceId), nil
}

func (a *mqlAwsLexBotLocale) voiceEngine() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.VoiceSettings == nil {
		return "", nil
	}
	return string(d.VoiceSettings.Engine), nil
}

func (a *mqlAwsLexBotLocale) speechDetectionSensitivity() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return string(d.SpeechDetectionSensitivity), nil
}

func (a *mqlAwsLexBotLocale) generativeAI() (*lexGenerativeAI, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	g := decodeLexGenerativeAI(d.GenerativeAISettings)
	return &g, nil
}

func (a *mqlAwsLexBotLocale) assistedNluEnabled() (bool, error) {
	g, err := a.generativeAI()
	if err != nil {
		return false, err
	}
	return g.assistedNluEnabled, nil
}

func (a *mqlAwsLexBotLocale) assistedNluMode() (string, error) {
	g, err := a.generativeAI()
	if err != nil {
		return "", err
	}
	return g.assistedNluMode, nil
}

func (a *mqlAwsLexBotLocale) slotResolutionImprovementEnabled() (bool, error) {
	g, err := a.generativeAI()
	if err != nil {
		return false, err
	}
	return g.slotResolution.enabled, nil
}

func (a *mqlAwsLexBotLocale) slotResolutionModel() (*mqlAwsLexBedrockModel, error) {
	g, err := a.generativeAI()
	if err != nil {
		return nil, err
	}
	return newLexBedrockModel(a.MqlRuntime, a.__id+"/slotResolution", a.scope.region, g.slotResolution.model, &a.SlotResolutionModel)
}

func (a *mqlAwsLexBotLocale) descriptiveBotBuilderEnabled() (bool, error) {
	g, err := a.generativeAI()
	if err != nil {
		return false, err
	}
	return g.descriptiveBotBuilder.enabled, nil
}

func (a *mqlAwsLexBotLocale) descriptiveBotBuilderModel() (*mqlAwsLexBedrockModel, error) {
	g, err := a.generativeAI()
	if err != nil {
		return nil, err
	}
	return newLexBedrockModel(a.MqlRuntime, a.__id+"/descriptiveBotBuilder", a.scope.region, g.descriptiveBotBuilder.model, &a.DescriptiveBotBuilderModel)
}

func (a *mqlAwsLexBotLocale) sampleUtteranceGenerationEnabled() (bool, error) {
	g, err := a.generativeAI()
	if err != nil {
		return false, err
	}
	return g.sampleUtteranceGeneration.enabled, nil
}

func (a *mqlAwsLexBotLocale) sampleUtteranceGenerationModel() (*mqlAwsLexBedrockModel, error) {
	g, err := a.generativeAI()
	if err != nil {
		return nil, err
	}
	return newLexBedrockModel(a.MqlRuntime, a.__id+"/sampleUtteranceGeneration", a.scope.region, g.sampleUtteranceGeneration.model, &a.SampleUtteranceGenerationModel)
}

func (a *mqlAwsLexBotLocale) intents() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	paginator := lexmodelsv2.NewListIntentsPaginator(conn.LexModelsV2(a.scope.region), &lexmodelsv2.ListIntentsInput{
		BotId:      &a.scope.botId,
		BotVersion: &a.scope.version,
		LocaleId:   &a.scope.localeId,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("lex:ListIntents"))
			}
			return nil, err
		}
		for _, in := range page.IntentSummaries {
			intentId := convert.ToValue(in.IntentId)
			if intentId == "" {
				continue
			}
			mqlIntent, err := CreateResource(a.MqlRuntime, ResourceAwsLexIntent, map[string]*llx.RawData{
				"__id":                  llx.StringData(a.__id + "/intent/" + intentId),
				"id":                    llx.StringData(intentId),
				"name":                  llx.StringDataPtr(in.IntentName),
				"displayName":           llx.StringDataPtr(in.IntentDisplayName),
				"description":           llx.StringDataPtr(in.Description),
				"parentIntentSignature": llx.StringDataPtr(in.ParentIntentSignature),
				"inputContexts":         llx.ArrayData(lexInputContextNames(in.InputContexts), types.String),
				"outputContexts":        llx.ArrayData(lexOutputContextNames(in.OutputContexts), types.String),
				"updatedAt":             llx.TimeDataPtr(in.LastUpdatedDateTime),
			})
			if err != nil {
				return nil, err
			}
			mi := mqlIntent.(*mqlAwsLexIntent)
			mi.locale = a
			res = append(res, mi)
		}
	}
	return res, nil
}

func (a *mqlAwsLexBotLocale) slotTypes() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	paginator := lexmodelsv2.NewListSlotTypesPaginator(conn.LexModelsV2(a.scope.region), &lexmodelsv2.ListSlotTypesInput{
		BotId:      &a.scope.botId,
		BotVersion: &a.scope.version,
		LocaleId:   &a.scope.localeId,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("lex:ListSlotTypes"))
			}
			return nil, err
		}
		for _, st := range page.SlotTypeSummaries {
			slotTypeId := convert.ToValue(st.SlotTypeId)
			if slotTypeId == "" {
				continue
			}
			mqlSlotType, err := CreateResource(a.MqlRuntime, ResourceAwsLexSlotType, map[string]*llx.RawData{
				"__id":                    llx.StringData(a.__id + "/slotType/" + slotTypeId),
				"id":                      llx.StringData(slotTypeId),
				"name":                    llx.StringDataPtr(st.SlotTypeName),
				"description":             llx.StringDataPtr(st.Description),
				"category":                llx.StringData(string(st.SlotTypeCategory)),
				"parentSlotTypeSignature": llx.StringDataPtr(st.ParentSlotTypeSignature),
				"updatedAt":               llx.TimeDataPtr(st.LastUpdatedDateTime),
			})
			if err != nil {
				return nil, err
			}
			mst := mqlSlotType.(*mqlAwsLexSlotType)
			mst.scope = a.scope
			res = append(res, mst)
		}
	}
	return res, nil
}

// --- Bedrock models ---

type mqlAwsLexBedrockModelInternal struct {
	region           string
	cacheGuardrailId string
}

// newLexBedrockModel builds the model a Lex feature uses, or marks the field
// null when the feature names no model.
func newLexBedrockModel(runtime *plugin.Runtime, id, region string, spec *lextypes.BedrockModelSpecification, field *plugin.TValue[*mqlAwsLexBedrockModel]) (*mqlAwsLexBedrockModel, error) {
	if spec == nil || convert.ToValue(spec.ModelArn) == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	guardrailId, guardrailVersion := lexGuardrail(spec.Guardrail)
	res, err := CreateResource(runtime, ResourceAwsLexBedrockModel, map[string]*llx.RawData{
		"__id":             llx.StringData(id),
		"modelArn":         llx.StringDataPtr(spec.ModelArn),
		"guardrailVersion": llx.StringData(guardrailVersion),
		"traceStatus":      llx.StringData(string(spec.TraceStatus)),
	})
	if err != nil {
		return nil, err
	}
	m := res.(*mqlAwsLexBedrockModel)
	m.region = region
	m.cacheGuardrailId = guardrailId
	return m, nil
}

func (a *mqlAwsLexBedrockModel) foundationModel() (*mqlAwsBedrockFoundationModel, error) {
	res, err := bedrockTargets(a.MqlRuntime, []string{a.ModelArn.Data}, "foundationModel")
	if err != nil {
		return nil, err
	}
	if len(res) == 0 {
		a.FoundationModel.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res[0].(*mqlAwsBedrockFoundationModel), nil
}

func (a *mqlAwsLexBedrockModel) inferenceProfile() (*mqlAwsBedrockInferenceProfile, error) {
	res, err := bedrockTargets(a.MqlRuntime, []string{a.ModelArn.Data}, "inferenceProfile")
	if err != nil {
		return nil, err
	}
	if len(res) == 0 {
		a.InferenceProfile.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res[0].(*mqlAwsBedrockInferenceProfile), nil
}

func (a *mqlAwsLexBedrockModel) guardrail() (*mqlAwsBedrockGuardrail, error) {
	if a.cacheGuardrailId == "" {
		a.Guardrail.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	args := map[string]*llx.RawData{"id": llx.StringData(a.cacheGuardrailId), "region": llx.StringData(a.region)}
	if strings.HasPrefix(a.cacheGuardrailId, "arn:") {
		args = map[string]*llx.RawData{"arn": llx.StringData(a.cacheGuardrailId)}
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsBedrockGuardrail, args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsBedrockGuardrail), nil
}

// --- Intents ---

type mqlAwsLexIntentInternal struct {
	locale    *mqlAwsLexBotLocale
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *lexmodelsv2.DescribeIntentOutput
}

func (a *mqlAwsLexIntent) fetchDetail() (*lexmodelsv2.DescribeIntentOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	s := a.locale.scope
	intentId := a.Id.Data
	out, err := conn.LexModelsV2(s.region).DescribeIntent(context.Background(), &lexmodelsv2.DescribeIntentInput{
		BotId:      &s.botId,
		BotVersion: &s.version,
		LocaleId:   &s.localeId,
		IntentId:   &intentId,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("lex:DescribeIntent"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsLexIntent) createdAt() (*time.Time, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return d.CreationDateTime, nil
}

func (a *mqlAwsLexIntent) dialogCodeHookEnabled() (bool, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return false, err
	}
	return d.DialogCodeHook != nil && d.DialogCodeHook.Enabled, nil
}

func (a *mqlAwsLexIntent) fulfillmentCodeHookEnabled() (bool, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return false, err
	}
	return d.FulfillmentCodeHook != nil && d.FulfillmentCodeHook.Enabled, nil
}

func (a *mqlAwsLexIntent) fulfillmentCodeHookActive() (bool, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return false, err
	}
	if d.FulfillmentCodeHook == nil || d.FulfillmentCodeHook.Active == nil {
		a.FulfillmentCodeHookActive.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *d.FulfillmentCodeHook.Active, nil
}

func (a *mqlAwsLexIntent) qnaDataSource() (*lextypes.DataSourceConfiguration, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if d.QnAIntentConfiguration == nil {
		return nil, nil
	}
	return d.QnAIntentConfiguration.DataSourceConfiguration, nil
}

func (a *mqlAwsLexIntent) knowledgeBase() (*mqlAwsBedrockKnowledgeBase, error) {
	ds, err := a.qnaDataSource()
	if err != nil {
		return nil, err
	}
	kbArn := ""
	if ds != nil && ds.BedrockKnowledgeStoreConfiguration != nil {
		kbArn = convert.ToValue(ds.BedrockKnowledgeStoreConfiguration.BedrockKnowledgeBaseArn)
	}
	if kbArn == "" {
		a.KnowledgeBase.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsBedrockKnowledgeBase, map[string]*llx.RawData{
		"arn": llx.StringData(kbArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsBedrockKnowledgeBase), nil
}

func (a *mqlAwsLexIntent) qnaOpensearchDomainEndpoint() (string, error) {
	ds, err := a.qnaDataSource()
	if err != nil {
		return "", err
	}
	if ds == nil || ds.OpensearchConfiguration == nil {
		return "", nil
	}
	return convert.ToValue(ds.OpensearchConfiguration.DomainEndpoint), nil
}

func (a *mqlAwsLexIntent) qnaModel() (*mqlAwsLexBedrockModel, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	var spec *lextypes.BedrockModelSpecification
	if d.QnAIntentConfiguration != nil {
		spec = d.QnAIntentConfiguration.BedrockModelConfiguration
	}
	return newLexBedrockModel(a.MqlRuntime, a.__id+"/qna", a.locale.scope.region, spec, &a.QnaModel)
}

func (a *mqlAwsLexIntent) qnaExactResponse() (bool, error) {
	ds, err := a.qnaDataSource()
	if err != nil {
		return false, err
	}
	return lexQnaExactResponse(ds), nil
}

func (a *mqlAwsLexIntent) qInConnectAssistantArn() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.QInConnectIntentConfiguration == nil || d.QInConnectIntentConfiguration.QInConnectAssistantConfiguration == nil {
		return "", nil
	}
	return convert.ToValue(d.QInConnectIntentConfiguration.QInConnectAssistantConfiguration.AssistantArn), nil
}

func (a *mqlAwsLexIntent) slots() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	s := a.locale.scope
	intentId := a.Id.Data
	res := []any{}
	paginator := lexmodelsv2.NewListSlotsPaginator(conn.LexModelsV2(s.region), &lexmodelsv2.ListSlotsInput{
		BotId:      &s.botId,
		BotVersion: &s.version,
		LocaleId:   &s.localeId,
		IntentId:   &intentId,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("lex:ListSlots"))
			}
			return nil, err
		}
		for _, sl := range page.SlotSummaries {
			slotId := convert.ToValue(sl.SlotId)
			if slotId == "" {
				continue
			}
			customId, builtIn := lexSlotTypeRef(convert.ToValue(sl.SlotTypeId))
			mqlSlot, err := CreateResource(a.MqlRuntime, ResourceAwsLexSlot, map[string]*llx.RawData{
				"__id":            llx.StringData(a.__id + "/slot/" + slotId),
				"id":              llx.StringData(slotId),
				"name":            llx.StringDataPtr(sl.SlotName),
				"description":     llx.StringDataPtr(sl.Description),
				"constraint":      llx.StringData(string(sl.SlotConstraint)),
				"updatedAt":       llx.TimeDataPtr(sl.LastUpdatedDateTime),
				"builtInSlotType": llx.StringData(builtIn),
			})
			if err != nil {
				return nil, err
			}
			ms := mqlSlot.(*mqlAwsLexSlot)
			ms.intent = a
			ms.cacheSlotTypeId = customId
			res = append(res, ms)
		}
	}
	return res, nil
}

// --- Slots ---

type mqlAwsLexSlotInternal struct {
	intent          *mqlAwsLexIntent
	cacheSlotTypeId string
	fetchLock       sync.Mutex
	fetched         atomic.Bool
	detail          *lexmodelsv2.DescribeSlotOutput
}

func (a *mqlAwsLexSlot) fetchDetail() (*lexmodelsv2.DescribeSlotOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	s := a.intent.locale.scope
	intentId := a.intent.Id.Data
	slotId := a.Id.Data
	out, err := conn.LexModelsV2(s.region).DescribeSlot(context.Background(), &lexmodelsv2.DescribeSlotInput{
		BotId:      &s.botId,
		BotVersion: &s.version,
		LocaleId:   &s.localeId,
		IntentId:   &intentId,
		SlotId:     &slotId,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("lex:DescribeSlot"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsLexSlot) slotType() (*mqlAwsLexSlotType, error) {
	if a.cacheSlotTypeId == "" {
		a.SlotType.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	types := a.intent.locale.GetSlotTypes()
	if types.Error != nil {
		return nil, types.Error
	}
	for _, raw := range types.Data {
		if st, ok := raw.(*mqlAwsLexSlotType); ok && st.Id.Data == a.cacheSlotTypeId {
			return st, nil
		}
	}
	a.SlotType.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlAwsLexSlot) createdAt() (*time.Time, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return d.CreationDateTime, nil
}

func (a *mqlAwsLexSlot) obfuscationSettingType() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.ObfuscationSetting == nil {
		return "", nil
	}
	return string(d.ObfuscationSetting.ObfuscationSettingType), nil
}

func (a *mqlAwsLexSlot) allowMultipleValues() (bool, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return false, err
	}
	return d.MultipleValuesSetting != nil && d.MultipleValuesSetting.AllowMultipleValues, nil
}

// --- Slot types ---

type mqlAwsLexSlotTypeInternal struct {
	scope     lexLocaleScope
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *lexmodelsv2.DescribeSlotTypeOutput
}

func (a *mqlAwsLexSlotType) fetchDetail() (*lexmodelsv2.DescribeSlotTypeOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	slotTypeId := a.Id.Data
	out, err := conn.LexModelsV2(a.scope.region).DescribeSlotType(context.Background(), &lexmodelsv2.DescribeSlotTypeInput{
		BotId:      &a.scope.botId,
		BotVersion: &a.scope.version,
		LocaleId:   &a.scope.localeId,
		SlotTypeId: &slotTypeId,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("lex:DescribeSlotType"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsLexSlotType) createdAt() (*time.Time, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return d.CreationDateTime, nil
}

func (a *mqlAwsLexSlotType) resolutionStrategy() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.ValueSelectionSetting == nil {
		return "", nil
	}
	return string(d.ValueSelectionSetting.ResolutionStrategy), nil
}

func (a *mqlAwsLexSlotType) grammar() (lexGrammarSource, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return lexGrammarSource{}, err
	}
	return lexGrammar(d.ExternalSourceSetting), nil
}

func (a *mqlAwsLexSlotType) grammarBucket() (*mqlAwsS3Bucket, error) {
	g, err := a.grammar()
	if err != nil {
		return nil, err
	}
	if g.bucket == "" {
		a.GrammarBucket.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsS3Bucket, map[string]*llx.RawData{"name": llx.StringData(g.bucket)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsS3Bucket), nil
}

func (a *mqlAwsLexSlotType) grammarObjectKey() (string, error) {
	g, err := a.grammar()
	if err != nil {
		return "", err
	}
	return g.objectKey, nil
}

func (a *mqlAwsLexSlotType) grammarKmsKey() (*mqlAwsKmsKey, error) {
	g, err := a.grammar()
	if err != nil {
		return nil, err
	}
	return lexKmsKey(a.MqlRuntime, g.kmsKeyArn, &a.GrammarKmsKey)
}

// --- Test sets ---

type mqlAwsLexTestSetInternal struct {
	cacheRoleArn    string
	cacheBucketName string
	cacheKmsKeyArn  string
}

func (a *mqlAwsLex) testSets() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return lexRegionalList(conn, "test sets", func(region string) ([]any, error) {
		svc := conn.LexModelsV2(region)
		res := []any{}
		paginator := lexmodelsv2.NewListTestSetsPaginator(svc, &lexmodelsv2.ListTestSetsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, ts := range page.TestSets {
				id := convert.ToValue(ts.TestSetId)
				if id == "" {
					continue
				}
				tsArn := fmt.Sprintf(lexTestSetArnPattern, region, conn.AccountId(), id)
				loc := lexTestSetLocation(ts.StorageLocation)
				mqlTestSet, err := CreateResource(a.MqlRuntime, ResourceAwsLexTestSet, map[string]*llx.RawData{
					"__id":        llx.StringData(tsArn),
					"arn":         llx.StringData(tsArn),
					"id":          llx.StringData(id),
					"name":        llx.StringDataPtr(ts.TestSetName),
					"region":      llx.StringData(region),
					"description": llx.StringDataPtr(ts.Description),
					"modality":    llx.StringData(string(ts.Modality)),
					"status":      llx.StringData(string(ts.Status)),
					"numTurns":    llx.IntDataPtr(ts.NumTurns),
					"s3Path":      llx.StringData(loc.objectKey),
					"createdAt":   llx.TimeDataPtr(ts.CreationDateTime),
					"updatedAt":   llx.TimeDataPtr(ts.LastUpdatedDateTime),
				})
				if err != nil {
					return nil, err
				}
				mts := mqlTestSet.(*mqlAwsLexTestSet)
				mts.cacheRoleArn = convert.ToValue(ts.RoleArn)
				mts.cacheBucketName = loc.bucket
				mts.cacheKmsKeyArn = loc.kmsKeyArn
				res = append(res, mts)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsLexTestSet) iamRole() (*mqlAwsIamRole, error) {
	return lexIamRole(a.MqlRuntime, a.cacheRoleArn, &a.IamRole)
}

func (a *mqlAwsLexTestSet) bucket() (*mqlAwsS3Bucket, error) {
	if a.cacheBucketName == "" {
		a.Bucket.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsS3Bucket, map[string]*llx.RawData{"name": llx.StringData(a.cacheBucketName)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsS3Bucket), nil
}

func (a *mqlAwsLexTestSet) kmsKey() (*mqlAwsKmsKey, error) {
	return lexKmsKey(a.MqlRuntime, a.cacheKmsKeyArn, &a.KmsKey)
}

func (a *mqlAwsLexTestSet) tags() (map[string]any, error) {
	return lexTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// --- Shared helpers ---

func lexTags(runtime *plugin.Runtime, region, resourceArn string) (map[string]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	out, err := conn.LexModelsV2(region).ListTagsForResource(context.Background(), &lexmodelsv2.ListTagsForResourceInput{
		ResourceARN: &resourceArn,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("lex:ListTagsForResource"))
		}
		return nil, err
	}
	return toInterfaceMap(out.Tags), nil
}

func lexIamRole(runtime *plugin.Runtime, roleArn string, field *plugin.TValue[*mqlAwsIamRole]) (*mqlAwsIamRole, error) {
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

func lexKmsKey(runtime *plugin.Runtime, keyArn string, field *plugin.TValue[*mqlAwsKmsKey]) (*mqlAwsKmsKey, error) {
	if keyArn == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsKmsKey, map[string]*llx.RawData{"arn": llx.StringData(keyArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

// lexPolicyCache reads a bot's or alias's resource-based policy once.
type lexPolicyCache struct {
	lock    sync.Mutex
	fetched atomic.Bool
	text    string
	absent  bool
	err     error
}

func (c *lexPolicyCache) load(runtime *plugin.Runtime, region, resourceArn string) error {
	if c.fetched.Load() {
		return c.err
	}
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.fetched.Load() {
		return c.err
	}
	defer c.fetched.Store(true)
	conn := runtime.Connection.(*connection.AwsConnection)
	out, err := conn.LexModelsV2(region).DescribeResourcePolicy(context.Background(), &lexmodelsv2.DescribeResourcePolicyInput{
		ResourceArn: &resourceArn,
	})
	if err != nil {
		switch {
		case isLexPolicyAbsent(err):
			c.absent = true
			return nil
		case Is400AccessDeniedError(err):
			c.err = llx.Forbidden(err, llx.WithPermissions("lex:DescribeResourcePolicy"))
		default:
			c.err = err
		}
		return c.err
	}
	c.text = convert.ToValue(out.Policy)
	if strings.TrimSpace(c.text) == "" {
		c.absent = true
	}
	return nil
}

func (c *lexPolicyCache) document(runtime *plugin.Runtime, region, resourceArn string, field *plugin.TValue[string]) (string, error) {
	if err := c.load(runtime, region, resourceArn); err != nil {
		return "", err
	}
	if c.absent {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return c.text, nil
}

func (c *lexPolicyCache) statements(runtime *plugin.Runtime, region, resourceArn string) ([]any, error) {
	if err := c.load(runtime, region, resourceArn); err != nil {
		return nil, err
	}
	if c.absent {
		return []any{}, nil
	}
	return newPolicyStatementResources(runtime, resourceArn, c.text)
}

// isLexPolicyAbsent reports the answer Lex gives for a bot or alias without a
// resource-based policy.
func isLexPolicyAbsent(err error) bool {
	_, ok := errors.AsType[*lextypes.ResourceNotFoundException](err)
	return ok
}

// parseLexBotAliasArn splits arn:aws:lex:<region>:<account>:bot-alias/<botId>/<aliasId>.
func parseLexBotAliasArn(aliasArn string) (region, account, botId, aliasId string, err error) {
	parsed, err := arn.Parse(aliasArn)
	if err != nil {
		return "", "", "", "", fmt.Errorf("invalid lex bot alias arn %q: %w", aliasArn, err)
	}
	parts := strings.Split(parsed.Resource, "/")
	if parsed.Service != "lex" || len(parts) != 3 || parts[0] != "bot-alias" || parts[1] == "" || parts[2] == "" {
		return "", "", "", "", fmt.Errorf("invalid lex bot alias arn %q", aliasArn)
	}
	return parsed.Region, parsed.AccountID, parts[1], parts[2], nil
}

func lexChildDirected(p *lextypes.DataPrivacy) bool {
	return p != nil && p.ChildDirected
}

// lexTextLogDestination returns the log group ARN and stream prefix of a text
// log destination, empty when none is set.
func lexTextLogDestination(d *lextypes.TextLogDestination) (logGroupArn, prefix string) {
	if d == nil || d.CloudWatch == nil {
		return "", ""
	}
	return convert.ToValue(d.CloudWatch.CloudWatchLogGroupArn), convert.ToValue(d.CloudWatch.LogPrefix)
}

type lexAudioDestination struct {
	bucketArn string
	logPrefix string
	kmsKeyArn string
}

func lexAudioLogDestination(d *lextypes.AudioLogDestination) lexAudioDestination {
	if d == nil || d.S3Bucket == nil {
		return lexAudioDestination{}
	}
	return lexAudioDestination{
		bucketArn: convert.ToValue(d.S3Bucket.S3BucketArn),
		logPrefix: convert.ToValue(d.S3Bucket.LogPrefix),
		kmsKeyArn: convert.ToValue(d.S3Bucket.KmsKeyArn),
	}
}

// lexLambdaCodeHook returns the Lambda ARN and interface version of an alias
// locale's code hook, empty when none is configured.
func lexLambdaCodeHook(spec *lextypes.CodeHookSpecification) (lambdaArn, interfaceVersion string) {
	if spec == nil || spec.LambdaCodeHook == nil {
		return "", ""
	}
	return convert.ToValue(spec.LambdaCodeHook.LambdaARN), convert.ToValue(spec.LambdaCodeHook.CodeHookInterfaceVersion)
}

// lambdaFunctionArnWithoutQualifier drops a version or alias qualifier from a
// Lambda function ARN, since aws.lambda.function is keyed by the unqualified ARN.
func lambdaFunctionArnWithoutQualifier(fnArn string) string {
	parsed, err := arn.Parse(fnArn)
	if err != nil || parsed.Service != "lambda" {
		return fnArn
	}
	parts := strings.Split(parsed.Resource, ":")
	if len(parts) > 2 && parts[0] == "function" {
		parsed.Resource = parts[0] + ":" + parts[1]
	}
	return parsed.String()
}

type lexModelFeature struct {
	enabled bool
	model   *lextypes.BedrockModelSpecification
}

type lexGenerativeAI struct {
	assistedNluEnabled        bool
	assistedNluMode           string
	slotResolution            lexModelFeature
	descriptiveBotBuilder     lexModelFeature
	sampleUtteranceGeneration lexModelFeature
}

// decodeLexGenerativeAI flattens a locale's generative AI settings. An absent
// setting means the feature is off.
func decodeLexGenerativeAI(g *lextypes.GenerativeAISettings) lexGenerativeAI {
	res := lexGenerativeAI{}
	if g == nil {
		return res
	}
	if rt := g.RuntimeSettings; rt != nil {
		if rt.NluImprovement != nil && rt.NluImprovement.Enabled {
			res.assistedNluEnabled = true
			res.assistedNluMode = string(rt.NluImprovement.AssistedNluMode)
		}
		if rt.SlotResolutionImprovement != nil {
			res.slotResolution = lexModelFeature{rt.SlotResolutionImprovement.Enabled, rt.SlotResolutionImprovement.BedrockModelSpecification}
		}
	}
	if bt := g.BuildtimeSettings; bt != nil {
		if bt.DescriptiveBotBuilder != nil {
			res.descriptiveBotBuilder = lexModelFeature{bt.DescriptiveBotBuilder.Enabled, bt.DescriptiveBotBuilder.BedrockModelSpecification}
		}
		if bt.SampleUtteranceGeneration != nil {
			res.sampleUtteranceGeneration = lexModelFeature{bt.SampleUtteranceGeneration.Enabled, bt.SampleUtteranceGeneration.BedrockModelSpecification}
		}
	}
	return res
}

func lexGuardrail(g *lextypes.BedrockGuardrailConfiguration) (identifier, version string) {
	if g == nil {
		return "", ""
	}
	return convert.ToValue(g.Identifier), convert.ToValue(g.Version)
}

func lexQnaExactResponse(ds *lextypes.DataSourceConfiguration) bool {
	if ds == nil {
		return false
	}
	switch {
	case ds.BedrockKnowledgeStoreConfiguration != nil:
		return ds.BedrockKnowledgeStoreConfiguration.ExactResponse
	case ds.OpensearchConfiguration != nil:
		return ds.OpensearchConfiguration.ExactResponse
	case ds.KendraConfiguration != nil:
		return ds.KendraConfiguration.ExactResponse
	}
	return false
}

// lexSlotTypeRef splits a slot's slot type ID into a custom slot type ID or
// the name of a built-in slot type. Built-in slot types are named AMAZON.*.
func lexSlotTypeRef(slotTypeId string) (customId, builtIn string) {
	if strings.HasPrefix(slotTypeId, "AMAZON.") {
		return "", slotTypeId
	}
	return slotTypeId, ""
}

type lexGrammarSource struct {
	bucket    string
	objectKey string
	kmsKeyArn string
}

func lexGrammar(s *lextypes.ExternalSourceSetting) lexGrammarSource {
	if s == nil || s.GrammarSlotTypeSetting == nil || s.GrammarSlotTypeSetting.Source == nil {
		return lexGrammarSource{}
	}
	src := s.GrammarSlotTypeSetting.Source
	return lexGrammarSource{
		bucket:    convert.ToValue(src.S3BucketName),
		objectKey: convert.ToValue(src.S3ObjectKey),
		kmsKeyArn: convert.ToValue(src.KmsKeyArn),
	}
}

func lexTestSetLocation(l *lextypes.TestSetStorageLocation) lexGrammarSource {
	if l == nil {
		return lexGrammarSource{}
	}
	return lexGrammarSource{
		bucket:    convert.ToValue(l.S3BucketName),
		objectKey: convert.ToValue(l.S3Path),
		kmsKeyArn: convert.ToValue(l.KmsKeyArn),
	}
}

func lexInputContextNames(ctxs []lextypes.InputContext) []any {
	res := []any{}
	for _, c := range ctxs {
		if n := convert.ToValue(c.Name); n != "" {
			res = append(res, n)
		}
	}
	return res
}

func lexOutputContextNames(ctxs []lextypes.OutputContext) []any {
	res := []any{}
	for _, c := range ctxs {
		if n := convert.ToValue(c.Name); n != "" {
			res = append(res, n)
		}
	}
	return res
}
