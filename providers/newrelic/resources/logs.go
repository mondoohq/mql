// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/newrelic/connection"
	"go.mondoo.com/mql/types"
)

// -----------------------------------------------------------------------------
// wire types
// -----------------------------------------------------------------------------
//
// The SDK's logconfigurations types are not used directly because their
// timestamps are unparsed nrtime.DateTime strings. The user reference keeps
// the SDK's shape: a numeric ID, matching the drop rule creator.

type apiLogUserRef struct {
	ID int `json:"id"`
}

type apiObfuscationExpression struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Regex       string         `json:"regex"`
	CreatedAt   nrTime         `json:"createdAt"`
	UpdatedAt   nrTime         `json:"updatedAt"`
	CreatedBy   *apiLogUserRef `json:"createdBy"`
	UpdatedBy   *apiLogUserRef `json:"updatedBy"`
}

type apiObfuscationAction struct {
	ID         string   `json:"id"`
	Attributes []string `json:"attributes"`
	Method     string   `json:"method"`
	Expression struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"expression"`
}

type apiObfuscationRule struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Enabled     bool                   `json:"enabled"`
	Filter      string                 `json:"filter"`
	Actions     []apiObfuscationAction `json:"actions"`
	CreatedAt   nrTime                 `json:"createdAt"`
	UpdatedAt   nrTime                 `json:"updatedAt"`
	CreatedBy   *apiLogUserRef         `json:"createdBy"`
	UpdatedBy   *apiLogUserRef         `json:"updatedBy"`
}

const obfuscationRulesQuery = `query($accountId: Int!) {
  actor { account(id: $accountId) { logConfigurations { obfuscationRules {
    id
    name
    description
    enabled
    filter
    actions { id attributes method expression { id name } }
    createdAt
    updatedAt
    createdBy { id }
    updatedBy { id }
  } } } }
}`

const obfuscationExpressionsQuery = `query($accountId: Int!) {
  actor { account(id: $accountId) { logConfigurations { obfuscationExpressions {
    id
    name
    description
    regex
    createdAt
    updatedAt
    createdBy { id }
    updatedBy { id }
  } } } }
}`

func fetchObfuscationRules(ctx context.Context, client *connection.Client, accountID int) ([]apiObfuscationRule, error) {
	var resp struct {
		Actor struct {
			Account struct {
				LogConfigurations struct {
					ObfuscationRules []apiObfuscationRule `json:"obfuscationRules"`
				} `json:"logConfigurations"`
			} `json:"account"`
		} `json:"actor"`
	}
	if err := client.Query(ctx, obfuscationRulesQuery, map[string]any{"accountId": accountID}, &resp); err != nil {
		return nil, err
	}
	return resp.Actor.Account.LogConfigurations.ObfuscationRules, nil
}

func fetchObfuscationExpressions(ctx context.Context, client *connection.Client, accountID int) ([]apiObfuscationExpression, error) {
	var resp struct {
		Actor struct {
			Account struct {
				LogConfigurations struct {
					ObfuscationExpressions []apiObfuscationExpression `json:"obfuscationExpressions"`
				} `json:"logConfigurations"`
			} `json:"account"`
		} `json:"actor"`
	}
	if err := client.Query(ctx, obfuscationExpressionsQuery, map[string]any{"accountId": accountID}, &resp); err != nil {
		return nil, err
	}
	return resp.Actor.Account.LogConfigurations.ObfuscationExpressions, nil
}

func cachedObfuscationRules(runtime *plugin.Runtime) ([]apiObfuscationRule, error) {
	return memoized(runtime, "obfuscationRules", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiObfuscationRule, error) {
		return fetchObfuscationRules(ctx, conn.Client(), conn.AccountID())
	})
}

func cachedObfuscationExpressions(runtime *plugin.Runtime) ([]apiObfuscationExpression, error) {
	return memoized(runtime, "obfuscationExpressions", func(ctx context.Context, conn *connection.NewrelicConnection) ([]apiObfuscationExpression, error) {
		return fetchObfuscationExpressions(ctx, conn.Client(), conn.AccountID())
	})
}

// logUserID renders a user reference as the string ID the organization user
// list uses. An absent reference, or one with no ID, yields the empty string,
// which resolves to null.
func logUserID(ref *apiLogUserRef) string {
	if ref == nil || ref.ID <= 0 {
		return ""
	}
	return strconv.Itoa(ref.ID)
}

func obfuscationActionsDict(actions []apiObfuscationAction) []any {
	res := make([]any, 0, len(actions))
	for _, a := range actions {
		res = append(res, map[string]any{
			"attributes":     stringsToAny(a.Attributes),
			"method":         a.Method,
			"expressionName": a.Expression.Name,
		})
	}
	return res
}

// -----------------------------------------------------------------------------
// obfuscation rule
// -----------------------------------------------------------------------------

type mqlNewrelicLogObfuscationRuleInternal struct {
	cachedExpressionIDs []string
	cachedCreatorID     string
	cachedUpdaterID     string
}

func newObfuscationRuleResource(runtime *plugin.Runtime, accountID int, rule apiObfuscationRule) (*mqlNewrelicLogObfuscationRule, error) {
	res, err := CreateResource(runtime, "newrelic.logObfuscationRule", map[string]*llx.RawData{
		"__id":        llx.StringData("logObfuscationRule/" + strconv.Itoa(accountID) + "/" + rule.ID),
		"id":          llx.StringData(rule.ID),
		"name":        llx.StringData(rule.Name),
		"description": llx.StringData(rule.Description),
		"enabled":     llx.BoolData(rule.Enabled),
		"filter":      llx.StringData(rule.Filter),
		"actions":     llx.ArrayData(obfuscationActionsDict(rule.Actions), types.Dict),
		"createdAt":   llx.TimeDataPtr(rule.CreatedAt.Time()),
		"updatedAt":   llx.TimeDataPtr(rule.UpdatedAt.Time()),
	})
	if err != nil {
		return nil, err
	}
	mqlRule := res.(*mqlNewrelicLogObfuscationRule)
	seen := map[string]struct{}{}
	for _, a := range rule.Actions {
		id := a.Expression.ID
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		mqlRule.cachedExpressionIDs = append(mqlRule.cachedExpressionIDs, id)
	}
	mqlRule.cachedCreatorID = logUserID(rule.CreatedBy)
	mqlRule.cachedUpdaterID = logUserID(rule.UpdatedBy)
	return mqlRule, nil
}

// initNewrelicLogObfuscationRule resolves a rule selected by id against the
// account's obfuscation rule list.
func initNewrelicLogObfuscationRule(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	conn, err := newrelicConn(runtime)
	if err != nil {
		return nil, nil, err
	}
	return initFromCache(runtime, args, "newrelic.logObfuscationRule", []string{"id"}, cachedObfuscationRules,
		func(rule apiObfuscationRule, _ string) string { return rule.ID },
		func(rule apiObfuscationRule) (plugin.Resource, error) {
			return newObfuscationRuleResource(runtime, conn.AccountID(), rule)
		})
}

func (r *mqlNewrelic) logObfuscationRules() ([]any, error) {
	conn, err := newrelicConn(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list, err := cachedObfuscationRules(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for _, rule := range list {
		mqlRule, err := newObfuscationRuleResource(r.MqlRuntime, conn.AccountID(), rule)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlRule)
	}
	return res, nil
}

// expressions resolves against the account expression list, read once per
// connection.
func (r *mqlNewrelicLogObfuscationRule) expressions() ([]any, error) {
	if len(r.cachedExpressionIDs) == 0 {
		return []any{}, nil
	}
	conn, err := newrelicConn(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	byID, err := memoizedIndex(r.MqlRuntime, "obfuscationExpressions", cachedObfuscationExpressions,
		func(e *apiObfuscationExpression) string { return e.ID })
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(r.cachedExpressionIDs))
	for _, id := range r.cachedExpressionIDs {
		e, ok := byID[id]
		if !ok {
			continue
		}
		mqlExpr, err := newObfuscationExpressionResource(r.MqlRuntime, conn.AccountID(), *e)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlExpr)
	}
	return res, nil
}

func (r *mqlNewrelicLogObfuscationRule) createdBy() (*mqlNewrelicUser, error) {
	user, found, err := resolveUser(r.MqlRuntime, r.cachedCreatorID)
	if err != nil {
		return nil, err
	}
	if !found {
		r.CreatedBy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return user, nil
}

func (r *mqlNewrelicLogObfuscationRule) updatedBy() (*mqlNewrelicUser, error) {
	user, found, err := resolveUser(r.MqlRuntime, r.cachedUpdaterID)
	if err != nil {
		return nil, err
	}
	if !found {
		r.UpdatedBy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return user, nil
}

// -----------------------------------------------------------------------------
// obfuscation expression
// -----------------------------------------------------------------------------

func newObfuscationExpressionResource(runtime *plugin.Runtime, accountID int, e apiObfuscationExpression) (*mqlNewrelicLogObfuscationExpression, error) {
	res, err := CreateResource(runtime, "newrelic.logObfuscationExpression", map[string]*llx.RawData{
		"__id":        llx.StringData("logObfuscationExpression/" + strconv.Itoa(accountID) + "/" + e.ID),
		"id":          llx.StringData(e.ID),
		"name":        llx.StringData(e.Name),
		"description": llx.StringData(e.Description),
		"regex":       llx.StringData(e.Regex),
		"createdAt":   llx.TimeDataPtr(e.CreatedAt.Time()),
		"updatedAt":   llx.TimeDataPtr(e.UpdatedAt.Time()),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlNewrelicLogObfuscationExpression), nil
}

// initNewrelicLogObfuscationExpression resolves an expression selected by id
// against the account's obfuscation expression list.
func initNewrelicLogObfuscationExpression(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	conn, err := newrelicConn(runtime)
	if err != nil {
		return nil, nil, err
	}
	return initFromCache(runtime, args, "newrelic.logObfuscationExpression", []string{"id"}, cachedObfuscationExpressions,
		func(e apiObfuscationExpression, _ string) string { return e.ID },
		func(e apiObfuscationExpression) (plugin.Resource, error) {
			return newObfuscationExpressionResource(runtime, conn.AccountID(), e)
		})
}

func (r *mqlNewrelic) logObfuscationExpressions() ([]any, error) {
	conn, err := newrelicConn(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list, err := cachedObfuscationExpressions(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for _, e := range list {
		mqlExpr, err := newObfuscationExpressionResource(r.MqlRuntime, conn.AccountID(), e)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlExpr)
	}
	return res, nil
}
