// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://docs.newrelic.com/docs/logs/ui-data/obfuscation-ui/
// (NerdGraph section) and the LogConfigurationsObfuscationRule type in
// newrelic-client-go v2.93.1; no live account showed this.
const obfuscationRulesResponse = `{"data":{"actor":{"account":{"logConfigurations":{"obfuscationRules":[
  {"id":"r1","name":"mask cards","description":"PCI","enabled":true,
   "filter":"SELECT * FROM Log WHERE service = 'checkout'",
   "actions":[
     {"id":"a1","attributes":["message"],"method":"MASK","expression":{"id":"e1","name":"card number"}},
     {"id":"a2","attributes":["user.email","note"],"method":"HASH_SHA256","expression":{"id":"e2","name":"email"}},
     {"id":"a3","attributes":["body"],"method":"MASK","expression":{"id":"e1","name":"card number"}}
   ],
   "createdAt":"2024-04-01T00:00:00Z","updatedAt":"2024-04-02T00:00:00Z",
   "createdBy":{"id":1001},"updatedBy":null},
  {"id":"r2","name":"disabled","enabled":false,"filter":"SELECT * FROM Log","actions":[]}
]}}}}}`

// Synthetic: obfuscation rules shaped after the logConfigurations query; no
// live account showed this.
func TestFetchObfuscationRules(t *testing.T) {
	client, script := newScriptedClient(t, obfuscationRulesResponse)
	got, err := fetchObfuscationRules(context.Background(), client, 1234567)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, float64(1234567), script.requests[0]["accountId"])

	r := got[0]
	assert.True(t, r.Enabled)
	assert.Equal(t, "SELECT * FROM Log WHERE service = 'checkout'", r.Filter)
	require.Len(t, r.Actions, 3)
	assert.Equal(t, "e2", r.Actions[1].Expression.ID)
	assert.Equal(t, "1001", logUserID(r.CreatedBy))
	assert.Equal(t, "", logUserID(r.UpdatedBy), "a null updater resolves to no user")

	assert.False(t, got[1].Enabled)
	assert.Nil(t, got[1].CreatedAt.Time())
}

// Synthetic: actions naming the same expression twice; no live account showed
// this.
func TestObfuscationActionsDict(t *testing.T) {
	client, _ := newScriptedClient(t, obfuscationRulesResponse)
	got, err := fetchObfuscationRules(context.Background(), client, 1)
	require.NoError(t, err)

	actions := obfuscationActionsDict(got[0].Actions)
	require.Len(t, actions, 3)
	assert.Equal(t, map[string]any{
		"attributes":     []any{"user.email", "note"},
		"method":         "HASH_SHA256",
		"expressionName": "email",
	}, actions[1])
	assert.Equal(t, []any{}, obfuscationActionsDict(nil))
}

// Synthetic: from https://docs.newrelic.com/docs/logs/ui-data/obfuscation-ui/;
// no live account showed this.
func TestFetchObfuscationExpressions(t *testing.T) {
	client, _ := newScriptedClient(t, `{"data":{"actor":{"account":{"logConfigurations":{"obfuscationExpressions":[
	  {"id":"e1","name":"card number","description":"16 digits","regex":"\\d{16}","createdAt":"2024-04-01T00:00:00Z"}
	]}}}}}`)
	got, err := fetchObfuscationExpressions(context.Background(), client, 1)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, `\d{16}`, got[0].Regex)
	assert.Nil(t, got[0].UpdatedAt.Time())
}

// Synthetic: absent, zero and set user references; no live account showed this.
func TestLogUserID(t *testing.T) {
	assert.Equal(t, "", logUserID(nil))
	assert.Equal(t, "", logUserID(&apiLogUserRef{}))
	assert.Equal(t, "42", logUserID(&apiLogUserRef{ID: 42}))
}

// Synthetic: rules, expressions and users shaped after their queries; no live
// account showed this.
func TestObfuscationRuleResourceResolvesReferences(t *testing.T) {
	runtime := newRoutedRuntime(t, 1234567, map[string]string{
		"obfuscationRules": obfuscationRulesResponse,
		"obfuscationExpressions": `{"data":{"actor":{"account":{"logConfigurations":{"obfuscationExpressions":[
			{"id":"e1","name":"card number","regex":"\\d{16}"},
			{"id":"e2","name":"email","regex":"[^@]+@[^@]+"},
			{"id":"e3","name":"unused","regex":"x"}]}}}}}`,
		"users {": `{"data":{"actor":{"organization":{"userManagement":{"authenticationDomains":{"nextCursor":null,"authenticationDomains":[
			{"id":"dom1","name":"Default","users":{"nextCursor":null,"users":[{"id":"1001","name":"Ada","email":"ada@example.com","type":{"displayName":"Full platform"}}]}}]}}}}}}`,
	})
	root := &mqlNewrelic{MqlRuntime: runtime}

	list, err := root.logObfuscationRules()
	require.NoError(t, err)
	require.Len(t, list, 2)
	rule := list[0].(*mqlNewrelicLogObfuscationRule)
	assert.True(t, rule.Enabled.Data)
	require.Len(t, rule.Actions.Data, 3)

	expressions, err := rule.expressions()
	require.NoError(t, err)
	// Three actions name two distinct expressions; each is reported once.
	require.Len(t, expressions, 2)
	assert.Equal(t, "card number", expressions[0].(*mqlNewrelicLogObfuscationExpression).Name.Data)
	assert.Equal(t, "email", expressions[1].(*mqlNewrelicLogObfuscationExpression).Name.Data)

	creator, err := rule.createdBy()
	require.NoError(t, err)
	require.NotNil(t, creator)
	assert.Equal(t, "ada@example.com", creator.Email.Data)

	updater, err := rule.updatedBy()
	require.NoError(t, err)
	assert.Nil(t, updater)

	empty, err := list[1].(*mqlNewrelicLogObfuscationRule).expressions()
	require.NoError(t, err)
	assert.Empty(t, empty)
}
