// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/assert"
)

func TestSecondaryNetworkAclEntryArgs(t *testing.T) {
	aclArn := "arn:aws:ec2:us-east-1:123456789012:secondary-network-acl/snacl-1"
	// Synthetic: an ingress rule allowing TCP 443 from anywhere.
	in := secondaryNetworkAclEntryArgs(aclArn, ec2types.SecondaryNetworkAclEntry{
		Direction:     ec2types.SecondaryNetworkAclEntryDirectionIngress,
		RuleNumber:    aws.Int32(100),
		Action:        ec2types.SecondaryNetworkAclEntryActionAllow,
		Protocol:      aws.Int32(6),
		Ipv4CidrBlock: aws.String("0.0.0.0/0"),
		PortRange:     &ec2types.SecondaryNetworkAclEntryPortRange{From: aws.Int32(443), To: aws.Int32(443)},
	})
	assert.Equal(t, aclArn+"/entry/ingress/100", in["__id"].Value)
	assert.Equal(t, "allow", in["action"].Value)
	assert.Equal(t, int64(6), in["protocol"].Value)
	assert.Equal(t, int64(443), in["fromPort"].Value)
	assert.Nil(t, in["icmpType"].Value, "a TCP rule has no ICMP type")

	// Synthetic: the egress rule with the same number is a different entry.
	out := secondaryNetworkAclEntryArgs(aclArn, ec2types.SecondaryNetworkAclEntry{
		Direction:    ec2types.SecondaryNetworkAclEntryDirectionEgress,
		RuleNumber:   aws.Int32(100),
		Protocol:     aws.Int32(1),
		IcmpTypeCode: &ec2types.SecondaryNetworkAclEntryIcmpTypeCode{Type: aws.Int32(8), Code: aws.Int32(0)},
	})
	assert.NotEqual(t, in["__id"].Value, out["__id"].Value)
	assert.Equal(t, int64(8), out["icmpType"].Value)
	assert.Equal(t, int64(0), out["icmpCode"].Value)
	assert.Nil(t, out["fromPort"].Value, "a rule without a port range is null, not 0")
}

// TestSecondaryNetworkAclEntryOpenToInternet checks that the deprecated
// isPublic answers the same as openToInternet.
func TestSecondaryNetworkAclEntryOpenToInternet(t *testing.T) {
	// Synthetic: CIDR arithmetic on fixed ranges; no target showed these.
	cases := []struct {
		ipv4, ipv6 string
		want       bool
	}{
		{"0.0.0.0/0", "", true},
		{"", "::/0", true},
		{"10.0.0.0/8", "", false},
	}
	for _, c := range cases {
		e := &mqlAwsEc2SecondaryNetworkAclEntry{Ipv4CidrBlock: setString(c.ipv4), Ipv6CidrBlock: setString(c.ipv6)}
		got, err := e.openToInternet()
		assert.NoError(t, err)
		assert.Equal(t, c.want, got, "%s %s", c.ipv4, c.ipv6)
		old, err := e.isPublic()
		assert.NoError(t, err)
		assert.Equal(t, got, old, "isPublic must match openToInternet")
	}
}
