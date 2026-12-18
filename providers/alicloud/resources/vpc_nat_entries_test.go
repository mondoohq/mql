// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	vpcclient "github.com/alibabacloud-go/vpc-20160428/v7/client"
	"github.com/stretchr/testify/assert"
)

func TestNatForwardsAllPorts(t *testing.T) {
	tests := []struct {
		name                       string
		externalPort, internalPort *string
		expected                   bool
	}{
		{"single port mapping", new("443"), new("8443"), false},
		// "any" on either end publishes every listening service on the private
		// address, not the one that was meant to be exposed
		{"any inbound", new("any"), new("any"), true},
		{"any only outside", new("any"), new("22"), true},
		{"any only inside", new("22"), new("any"), true},
		{"case insensitive", new("Any"), new("Any"), true},
		{"whitespace tolerated", new(" any "), new("443"), true},
		{"absent ports", nil, nil, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, natForwardsAllPorts(test.externalPort, test.internalPort))
		})
	}
}

func TestNatPortIsAny(t *testing.T) {
	assert.True(t, natPortIsAny(new("any")))
	assert.True(t, natPortIsAny(new("ANY")))
	assert.False(t, natPortIsAny(new("443")))
	assert.False(t, natPortIsAny(new("")))
	assert.False(t, natPortIsAny(nil))
}

func TestNatRateLimitRuleArgs(t *testing.T) {
	// Synthetic: a CIDR-matched rule with every field the API documents set.
	rule := &vpcclient.ListNatRateLimitRulesResponseBodyRuleInfos{
		RuleId:          new("limit-rule-bp1abc"),
		RuleName:        new("cap-dev"),
		RuleDescription: new("dev subnets"),
		MatchType:       new("CIDR"),
		SourceCIDRs:     []*string{new("10.1.0.0/24"), nil, new("10.2.0.0/24")},
		BandwidthLimit:  new("100"),
		Status:          new("Created"),
	}
	args := natRateLimitRuleArgs(rule)
	assert.Equal(t, "limit-rule-bp1abc", args["__id"].Value)
	assert.Equal(t, "limit-rule-bp1abc", args["ruleId"].Value)
	assert.Equal(t, "cap-dev", args["ruleName"].Value)
	assert.Equal(t, "dev subnets", args["description"].Value)
	assert.Equal(t, "CIDR", args["matchType"].Value)
	assert.Equal(t, []any{"10.1.0.0/24", "10.2.0.0/24"}, args["sourceCidrs"].Value)
	assert.Equal(t, "100", args["bandwidthLimit"].Value)
	assert.Equal(t, "Created", args["status"].Value)
	// Synthetic: tunnelIndex is absent on a CIDR rule and must read null, not "".
	assert.Nil(t, args["tunnelIndex"].Value)
}

func TestNatRateLimitRuleArgsTunnel(t *testing.T) {
	// Synthetic: a TUNNEL-matched rule carries no source CIDR blocks.
	args := natRateLimitRuleArgs(&vpcclient.ListNatRateLimitRulesResponseBodyRuleInfos{
		RuleId:      new("limit-rule-t1"),
		MatchType:   new("TUNNEL"),
		TunnelIndex: new("1"),
	})
	assert.Equal(t, "1", args["tunnelIndex"].Value)
	assert.Equal(t, []any{}, args["sourceCidrs"].Value)
	assert.Nil(t, args["description"].Value)
}

func TestNatRateLimitNextToken(t *testing.T) {
	// Synthetic: pagination cases, including a service that repeats its token.
	tests := []struct {
		name  string
		sent  string
		next  *string
		token string
		more  bool
	}{
		{"first page with more", "", new("tok1"), "tok1", true},
		{"next page with more", "tok1", new("tok2"), "tok2", true},
		{"last page, token absent", "tok2", nil, "", false},
		{"last page, token empty", "tok2", new(""), "", false},
		{"stuck cursor", "tok2", new("tok2"), "", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			token, ok := natRateLimitNextToken(test.sent, test.next)
			assert.Equal(t, test.more, ok)
			assert.Equal(t, test.token, token)
		})
	}
}
