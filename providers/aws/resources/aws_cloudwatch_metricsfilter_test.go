// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractFilterPatternValues(t *testing.T) {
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
			name:    "unquoted no spaces",
			pattern: `($.eventName=DeleteGroupPolicy)||($.eventName=PutGroupPolicy)`,
			field:   "eventName",
			want:    []string{"DeleteGroupPolicy", "PutGroupPolicy"},
		},
		{
			name:    "unquoted with spaces",
			pattern: `($.eventName = CreateVpc) || ($.eventName = DeleteVpc)`,
			field:   "eventName",
			want:    []string{"CreateVpc", "DeleteVpc"},
		},
		{
			name:    "inequality is excluded",
			pattern: `($.errorCode = "AccessDenied*") && ($.eventName != "HeadBucket")`,
			field:   "eventName",
			want:    []string{},
		},
		{
			name:    "errorCode with wildcard value",
			pattern: `($.errorCode = "*UnauthorizedOperation") || ($.errorCode = "AccessDenied*")`,
			field:   "errorCode",
			want:    []string{"*UnauthorizedOperation", "AccessDenied*"},
		},
		{
			name:    "dotted field name",
			pattern: `$.userIdentity.type = "Root" && $.eventType != "AwsServiceEvent"`,
			field:   "userIdentity.type",
			want:    []string{"Root"},
		},
		{
			name:    "deduplicates repeats",
			pattern: `($.eventName = StopLogging) || ($.eventName = StopLogging)`,
			field:   "eventName",
			want:    []string{"StopLogging"},
		},
		{
			name:    "no match",
			pattern: `($.eventName = ConsoleLogin)`,
			field:   "eventSource",
			want:    []string{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, extractFilterPatternValues(filterPatternValueRe(tc.field), tc.pattern))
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
