// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseFilterPatternTerms(t *testing.T) {
	type term = filterPatternTerm
	tests := []struct {
		name    string
		pattern string
		want    []term
	}{
		// Measured: the four patterns below were created with PutMetricFilter in
		// us-east-1 on 2026-12-04; DescribeMetricFilters returned them verbatim and
		// a scan of the PR build reported these selectors.
		{
			name:    "unauthorized API calls",
			pattern: `{ ($.errorCode = "*UnauthorizedOperation") || ($.errorCode = "AccessDenied*") }`,
			want: []term{
				{"errorCode", "=", "*UnauthorizedOperation"},
				{"errorCode", "=", "AccessDenied*"},
			},
		},
		{
			name:    "console sign-in without MFA",
			pattern: `{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed != "Yes") }`,
			want: []term{
				{"eventName", "=", "ConsoleLogin"},
				{"additionalEventData.MFAUsed", "!=", "Yes"},
			},
		},
		{
			name:    "root account usage",
			pattern: `{ $.userIdentity.type = "Root" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != "AwsServiceEvent" }`,
			want: []term{
				{"userIdentity.type", "=", "Root"},
				{"userIdentity.invokedBy", "NOT EXISTS", ""},
				{"eventType", "!=", "AwsServiceEvent"},
			},
		},
		{
			name:    "console authentication failures, bare value",
			pattern: `{ ($.eventName = ConsoleLogin) && ($.errorMessage = "Failed authentication") }`,
			want: []term{
				{"eventName", "=", "ConsoleLogin"},
				{"errorMessage", "=", "Failed authentication"},
			},
		},

		// Measured: accepted by PutMetricFilter in us-east-1 on 2026-12-04 and
		// returned verbatim by DescribeMetricFilters.
		{
			name:    "escaped quote in quoted value",
			pattern: `{ $.a = "x\"y" }`,
			want:    []term{{"a", "=", `x"y`}},
		},
		{
			name:    "escaped backslash in quoted value",
			pattern: `{ $.a = "x\\y" }`,
			want:    []term{{"a", "=", `x\y`}},
		},
		{
			name:    "lower-case keyword operators",
			pattern: `{ $.a is null }`,
			want:    []term{{"a", "IS NULL", ""}},
		},
		{
			name:    "lower-case NOT EXISTS",
			pattern: `{ $.a not exists }`,
			want:    []term{{"a", "NOT EXISTS", ""}},
		},
		{
			name:    "regex value and IS TRUE / IS FALSE",
			pattern: `{ $.a = %Tr[a-z]il% && $.b IS TRUE || $.c IS FALSE }`,
			want: []term{
				{"a", "=", "%Tr[a-z]il%"},
				{"b", "IS TRUE", ""},
				{"c", "IS FALSE", ""},
			},
		},
		{
			name:    "bracket selector with a period in the key",
			pattern: `{ $.['cluster.name'] = "c" }`,
			want:    []term{{"['cluster.name']", "=", "c"}},
		},
		{
			name:    "numeric operators, no spaces, signed and scientific values",
			pattern: `{ $.n[0] != 1e-3 && $.x >= -5 && $.y<=+7 && $.z>1 && $.w<2 }`,
			want: []term{
				{"n[0]", "!=", "1e-3"},
				{"x", ">=", "-5"},
				{"y", "<=", "+7"},
				{"z", ">", "1"},
				{"w", "<", "2"},
			},
		},
		{
			name:    "no whitespace anywhere",
			pattern: `{($.a=b)&&($.c!=d)}`,
			want:    []term{{"a", "=", "b"}, {"c", "!=", "d"}},
		},
		{
			name:    "quoted value with a space and bare wildcard",
			pattern: `{ $.a = "a b" && $.b = x* }`,
			want:    []term{{"a", "=", "a b"}, {"b", "=", "x*"}},
		},
		{
			name:    "wildcard selectors",
			pattern: `{ $.* = 1 && $.arr[*].id = 2 }`,
			want:    []term{{"*", "=", "1"}, {"arr[*].id", "=", "2"}},
		},
		{
			name:    "empty quoted value",
			pattern: `{ $.a = "" }`,
			want:    []term{{"a", "=", ""}},
		},
		{
			name:    "operators inside a quoted value",
			pattern: `{ $.a = "x||y&&z)" }`,
			want:    []term{{"a", "=", "x||y&&z)"}},
		},
		{
			name:    "nested parentheses",
			pattern: `{ ((($.a = 1))) }`,
			want:    []term{{"a", "=", "1"}},
		},

		// Synthetic: formatting no target showed.
		{
			name:    "newlines and tabs, leading whitespace",
			pattern: "  {\n\t$.a = 1 &&\n\t$.b = 2\n}  ",
			want:    []term{{"a", "=", "1"}, {"b", "=", "2"}},
		},
		{
			name:    "bracketed selector with operator characters in quotes",
			pattern: `{ $.['a=b)'] = 1 }`,
			want:    []term{{"['a=b)']", "=", "1"}},
		},
		{
			name:    "regex with backslash escapes",
			pattern: `{ $.ip = %10\.0\.0\.[0-9]{1,3}% }`,
			want:    []term{{"ip", "=", `%10\.0\.0\.[0-9]{1,3}%`}},
		},
		{
			name:    "regex alternation is not a logical or",
			pattern: `{ $.a = %gray|grey% || $.b = 1 }`,
			want:    []term{{"a", "=", "%gray|grey%"}, {"b", "=", "1"}},
		},
		{
			name:    "duplicate terms are all kept",
			pattern: `{ $.a = 1 || $.a = 1 }`,
			want:    []term{{"a", "=", "1"}, {"a", "=", "1"}},
		},

		// Measured: PutMetricFilter rejects a JSON-looking pattern without braces
		// ("Invalid character(s) in term"); without braces it is not a JSON pattern.
		{
			name:    "no braces is not a JSON pattern",
			pattern: `($.eventName=DeleteGroupPolicy)||($.eventName=PutGroupPolicy)`,
			want:    nil,
		},
		// Synthetic: other pattern kinds have no JSON terms.
		{name: "plain text", pattern: `ERROR -ARGUMENTS`, want: nil},
		{name: "space-delimited", pattern: `[ip, user, status_code = 4*, bytes]`, want: nil},
		{name: "regex pattern", pattern: `%AUTHORIZED%`, want: nil},
		{name: "empty pattern", pattern: ``, want: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseFilterPatternTerms(tc.pattern)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestParseFilterPatternTermsErrors(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
	}{
		// Measured: PutMetricFilter rejects EXISTS without NOT ("Invalid metric
		// filter pattern"), us-east-1, 2026-12-04.
		{"EXISTS without NOT", `{ $.a EXISTS }`},
		// Synthetic: malformed input.
		{"empty braces", `{ }`},
		{"missing value", `{ $.a = }`},
		{"missing operator", `{ $.a }`},
		{"unknown keyword operator", `{ $.a CONTAINS b }`},
		{"IS without a keyword", `{ $.a IS }`},
		{"IS NOT is not supported", `{ $.a IS NOT NULL }`},
		{"NOT without EXISTS", `{ $.a NOT b }`},
		{"no $. selector", `{ a = 1 }`},
		{"empty selector", `{ $. = 1 }`},
		{"unterminated quote", `{ $.a = "abc }`},
		{"unterminated regex", `{ $.a = %abc }`},
		{"unterminated bracket", `{ $.['a = 1 }`},
		{"missing close paren", `{ ($.a = 1 }`},
		{"stray close paren", `{ $.a = 1) }`},
		{"dangling and", `{ $.a = 1 && }`},
		{"two terms without a logical operator", `{ $.a = 1 $.b = 2 }`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseFilterPatternTerms(tc.pattern)
			assert.Error(t, err)
			assert.Nil(t, got)
		})
	}
}

func TestIsJSONFilterPattern(t *testing.T) {
	assert.True(t, isJSONFilterPattern(`{ $.a = 1 }`))
	assert.True(t, isJSONFilterPattern("\n { $.a = 1 } \n"))
	assert.False(t, isJSONFilterPattern(`[ip, user]`))
	assert.False(t, isJSONFilterPattern(`ERROR`))
	assert.False(t, isJSONFilterPattern(`{`))
	assert.False(t, isJSONFilterPattern(``))
}

func TestFilterPatternEqualityValues(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		field   string
		want    []string
	}{
		{
			name:    "quoted event source",
			pattern: `{ ($.eventSource = "organizations.amazonaws.com") }`,
			field:   "eventSource",
			want:    []string{"organizations.amazonaws.com"},
		},
		{
			name:    "bare values without spaces",
			pattern: `{ ($.eventName=DeleteGroupPolicy)||($.eventName=PutGroupPolicy) }`,
			field:   "eventName",
			want:    []string{"DeleteGroupPolicy", "PutGroupPolicy"},
		},
		{
			name:    "inequality is excluded",
			pattern: `{ ($.errorCode = "AccessDenied*") && ($.eventName != "HeadBucket") }`,
			field:   "eventName",
			want:    []string{},
		},
		{
			name:    "dotted field name must match exactly",
			pattern: `{ $.userIdentity.type = "Root" && $.type = "x" }`,
			field:   "userIdentity.type",
			want:    []string{"Root"},
		},
		{
			name:    "deduplicates repeats",
			pattern: `{ ($.eventName = StopLogging) || ($.eventName = StopLogging) }`,
			field:   "eventName",
			want:    []string{"StopLogging"},
		},
		{
			name:    "value that looks like a selector inside quotes",
			pattern: `{ $.errorMessage = "$.eventName = Fake" }`,
			field:   "eventName",
			want:    []string{},
		},
		{
			name:    "no match",
			pattern: `{ ($.eventName = ConsoleLogin) }`,
			field:   "eventSource",
			want:    []string{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			terms, err := parseFilterPatternTerms(tc.pattern)
			require.NoError(t, err)
			assert.Equal(t, tc.want, filterPatternEqualityValues(terms, tc.field))
		})
	}
}

func TestIsActiveSubscriptionArn(t *testing.T) {
	assert.True(t, isActiveSubscriptionArn("arn:aws:sns:us-east-1:123456789012:topic:uuid"))
	assert.False(t, isActiveSubscriptionArn(""))
	assert.False(t, isActiveSubscriptionArn("PendingConfirmation"))
	assert.False(t, isActiveSubscriptionArn("Deleted"))
}

func TestAlarmNotifiesActiveSubscriber(t *testing.T) {
	const (
		topic      = "arn:aws:sns:us-east-1:123456789012:alerts"
		govTopic   = "arn:aws-us-gov:sns:us-gov-west-1:123456789012:alerts"
		cnTopic    = "arn:aws-cn:sns:cn-north-1:123456789012:alerts"
		pendTopic  = "arn:aws:sns:us-east-1:123456789012:pending"
		emptyTopic = "arn:aws:sns:us-east-1:123456789012:empty"
		asgPolicy  = "arn:aws:autoscaling:us-east-1:123456789012:scalingPolicy:uuid:autoScalingGroupName/asg:policyName/up"
		ec2Stop    = "arn:aws:automate:us-east-1:ec2:stop"
	)
	subs := map[string][]string{
		topic:      {topic + ":11111111-2222-3333-4444-555555555555"},
		govTopic:   {govTopic + ":11111111-2222-3333-4444-555555555555"},
		cnTopic:    {cnTopic + ":11111111-2222-3333-4444-555555555555"},
		pendTopic:  {"PendingConfirmation", "Deleted"},
		emptyTopic: {},
	}
	lookup := func(arn string) ([]string, error) {
		s, ok := subs[arn]
		if !ok {
			return nil, errors.New("subscriptions fetched for a non-SNS action: " + arn)
		}
		return s, nil
	}

	tests := []struct {
		name    string
		enabled bool
		actions []string
		want    bool
	}{
		// Synthetic: commercial-partition topic with a confirmed subscriber.
		{"confirmed subscriber", true, []string{topic}, true},
		// Synthetic: the alarm still lists the topic, but actions are disabled so nothing is sent.
		{"actions disabled", false, []string{topic}, false},
		// Synthetic: GovCloud topic ARNs use the aws-us-gov partition.
		{"aws-us-gov topic", true, []string{govTopic}, true},
		// Synthetic: China topic ARNs use the aws-cn partition.
		{"aws-cn topic", true, []string{cnTopic}, true},
		// Synthetic: SNS reports unconfirmed and deleted subscriptions in place of an ARN.
		{"pending and deleted subscriptions", true, []string{pendTopic}, false},
		{"topic without subscriptions", true, []string{emptyTopic}, false},
		// Synthetic: non-SNS actions are skipped without fetching subscriptions.
		{"only non-SNS actions", true, []string{asgPolicy, ec2Stop}, false},
		{"non-SNS action before confirmed topic", true, []string{asgPolicy, topic}, true},
		{"pending topic before confirmed topic", true, []string{pendTopic, topic}, true},
		{"no actions", true, nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := alarmNotifiesActiveSubscriber(tc.enabled, tc.actions, lookup)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("disabled alarm does not fetch subscriptions", func(t *testing.T) {
		got, err := alarmNotifiesActiveSubscriber(false, []string{topic}, func(string) ([]string, error) {
			return nil, errors.New("must not be called")
		})
		require.NoError(t, err)
		assert.False(t, got)
	})

	t.Run("subscription error is returned", func(t *testing.T) {
		_, err := alarmNotifiesActiveSubscriber(true, []string{topic}, func(string) ([]string, error) {
			return nil, errors.New("access denied")
		})
		assert.EqualError(t, err, "access denied")
	})
}
