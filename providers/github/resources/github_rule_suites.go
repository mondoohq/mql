// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"strings"

	"github.com/google/go-github/v94/github"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/github/connection"
)

// ruleSuitePeriod is the longest history GitHub returns. Without it the API
// reports the last day only.
const ruleSuitePeriod = "month"

type mqlGithubRuleSuiteInternal struct {
	cacheSuite *github.RuleSuite
	// cacheRepository is set when the suite was listed from a repository.
	cacheRepository *mqlGithubRepository
	// cacheOrganization is set when the suite was listed from an organization.
	cacheOrganization *mqlGithubOrganization
	detail            actionsSetting[github.RuleSuite]
}

type mqlGithubRuleEvaluationInternal struct {
	cacheRulesetID int64
	// rulesets lists the rulesets that apply where the suite was listed.
	rulesets func() *plugin.TValue[[]any]
}

func (g *mqlGithubRepository) ruleSuites() ([]any, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	owner, repo, err := repoOwnerAndName(g)
	if err != nil {
		return nil, err
	}
	suites, err := collectPages(func(opts *github.ListOptions) ([]*github.RuleSuite, *github.Response, error) {
		return conn.Client().Repositories.ListRuleSuites(conn.Context(), owner, repo,
			&github.RepositoryListRuleSuitesOptions{TimePeriod: ruleSuitePeriod, ListOptions: *opts})
	})
	if err != nil {
		return unreadList(err, &g.RuleSuites, "rule suites", owner+"/"+repo)
	}
	return ruleSuitesToMql(g.MqlRuntime, suites, g, nil)
}

func (g *mqlGithubOrganization) ruleSuites() ([]any, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	if g.Login.Error != nil {
		return nil, g.Login.Error
	}
	orgLogin := g.Login.Data
	suites, err := collectPages(func(opts *github.ListOptions) ([]*github.RuleSuite, *github.Response, error) {
		return conn.Client().Organizations.ListRuleSuites(conn.Context(), orgLogin,
			&github.ListRuleSuitesOptions{TimePeriod: ruleSuitePeriod, ListOptions: *opts})
	})
	if err != nil {
		return unreadList(err, &g.RuleSuites, "rule suites", orgLogin)
	}
	return ruleSuitesToMql(g.MqlRuntime, suites, nil, g)
}

func ruleSuitesToMql(runtime *plugin.Runtime, suites []*github.RuleSuite, repo *mqlGithubRepository, org *mqlGithubOrganization) ([]any, error) {
	res := make([]any, 0, len(suites))
	for _, s := range suites {
		if s == nil || s.ID == nil {
			continue
		}
		r, err := CreateResource(runtime, "github.ruleSuite", map[string]*llx.RawData{
			"__id":      llx.StringData("github.ruleSuite/" + strconv.FormatInt(*s.ID, 10)),
			"id":        llx.IntDataPtr(s.ID),
			"ref":       llx.StringDataPtr(s.Ref),
			"beforeSha": llx.StringDataPtr(s.BeforeSHA),
			"afterSha":  llx.StringDataPtr(s.AfterSHA),
			"pushedAt":  llx.TimeDataPtr(githubTime(s.PushedAt)),
			"result":    llx.StringDataPtr(s.Result),
		})
		if err != nil {
			return nil, err
		}
		suite := r.(*mqlGithubRuleSuite)
		suite.cacheSuite = s
		if repo != nil {
			suite.cacheRepository = repo
		}
		if org != nil {
			suite.cacheOrganization = org
		}
		res = append(res, r)
	}
	return res, nil
}

func (g *mqlGithubRuleSuite) actor() (*mqlGithubUser, error) {
	return embeddedUser(g.MqlRuntime, &github.User{ID: g.cacheSuite.ActorID, Login: g.cacheSuite.ActorName}, &g.Actor)
}

func (g *mqlGithubRuleSuite) repository() (*mqlGithubRepository, error) {
	if g.cacheRepository != nil {
		return g.cacheRepository, nil
	}
	return repositoryByID(g.MqlRuntime, g.cacheSuite.RepositoryID, &g.Repository)
}

// suiteDetail reads the suite on its own, which is the only response that
// carries the rule evaluations and the evaluate-mode result.
func (g *mqlGithubRuleSuite) suiteDetail() (*github.RuleSuite, error) {
	id := g.cacheSuite.GetID()
	return g.detail.get("rule suite", strconv.FormatInt(id, 10), func() (*github.RuleSuite, error) {
		conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
		if g.cacheRepository != nil {
			owner, repo, err := repoOwnerAndName(g.cacheRepository)
			if err != nil {
				return nil, err
			}
			suite, _, err := conn.Client().Repositories.GetRuleSuite(conn.Context(), owner, repo, id, nil)
			return suite, err
		}
		suite, _, err := conn.Client().Organizations.GetRuleSuite(conn.Context(), g.cacheOrganization.Login.Data, id, nil)
		return suite, err
	})
}

func (g *mqlGithubRuleSuite) evaluationResult() (string, error) {
	detail, err := g.suiteDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return optionalString(nil, &g.EvaluationResult)
	}
	return optionalString(detail.EvaluationResult, &g.EvaluationResult)
}

func (g *mqlGithubRuleSuite) ruleEvaluations() ([]any, error) {
	detail, err := g.suiteDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		g.RuleEvaluations.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	rulesets := func() *plugin.TValue[[]any] { return g.cacheOrganization.GetRulesets() }
	if g.cacheRepository != nil {
		rulesets = func() *plugin.TValue[[]any] { return g.cacheRepository.GetRulesets() }
	}

	res := make([]any, 0, len(detail.RuleEvaluations))
	for i, e := range detail.RuleEvaluations {
		if e == nil {
			continue
		}
		source := e.RuleSource
		if source == nil {
			source = &github.RuleEvaluationSource{}
		}
		r, err := CreateResource(g.MqlRuntime, "github.ruleEvaluation", map[string]*llx.RawData{
			// Two rulesets can apply the same rule, so only the index is unique.
			"__id":        llx.StringData(g.__id + "/" + strconv.Itoa(i)),
			"ruleType":    llx.StringDataPtr(e.RuleType),
			"result":      llx.StringDataPtr(e.Result),
			"enforcement": llx.StringDataPtr(e.Enforcement),
			"details":     llx.StringDataPtr(e.Details),
			"sourceType":  llx.StringDataPtr(source.Type),
			"sourceName":  llx.StringDataPtr(source.Name),
		})
		if err != nil {
			return nil, err
		}
		evaluation := r.(*mqlGithubRuleEvaluation)
		if strings.EqualFold(source.GetType(), "ruleset") {
			evaluation.cacheRulesetID = source.GetID()
		}
		evaluation.rulesets = rulesets
		res = append(res, r)
	}
	return res, nil
}

func (g *mqlGithubRuleEvaluation) ruleset() (*mqlGithubRepositoryRuleset, error) {
	if g.cacheRulesetID != 0 {
		rulesets := g.rulesets()
		if rulesets.Error != nil {
			return nil, rulesets.Error
		}
		for _, r := range rulesets.Data {
			if rs := r.(*mqlGithubRepositoryRuleset); rs.Id.Data == g.cacheRulesetID {
				return rs, nil
			}
		}
	}
	g.Ruleset.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
