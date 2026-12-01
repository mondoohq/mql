// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsEc2) secondaryNetworkAcls() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "ec2/secondaryNetworkAcls", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Ec2(region)
		res := []any{}
		paginator := ec2.NewDescribeSecondaryNetworkAclsPaginator(svc, &ec2.DescribeSecondaryNetworkAclsInput{
			Filters: conn.Filters.General.ToServerSideEc2Filters(),
		})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, acl := range page.SecondaryNetworkAcls {
				if conn.Filters.General.MatchesExcludeTags(ec2TagsToMap(acl.Tags)) {
					log.Debug().Str("secondaryNetworkAcl", convert.ToValue(acl.SecondaryNetworkAclId)).Msg("excluding secondary network acl due to filters")
					continue
				}
				mqlAcl, err := CreateResource(a.MqlRuntime, ResourceAwsEc2SecondaryNetworkAcl, secondaryNetworkAclArgs(region, acl))
				if err != nil {
					return nil, err
				}
				res = append(res, mqlAcl)
			}
		}
		return res, nil
	})
}

func secondaryNetworkAclArgs(region string, acl ec2types.SecondaryNetworkAcl) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":               llx.StringDataPtr(acl.SecondaryNetworkAclArn),
		"arn":                llx.StringDataPtr(acl.SecondaryNetworkAclArn),
		"id":                 llx.StringDataPtr(acl.SecondaryNetworkAclId),
		"region":             llx.StringData(region),
		"addressType":        llx.StringDataPtr(nonEmptyEnum(acl.AddressType)),
		"availabilityZone":   llx.StringDataPtr(acl.AvailabilityZone),
		"availabilityZoneId": llx.StringDataPtr(acl.AvailabilityZoneId),
		"ownerId":            llx.StringDataPtr(acl.OwnerId),
		"secondaryNetworkId": llx.StringDataPtr(acl.SecondaryNetworkId),
		"state":              llx.StringDataPtr(nonEmptyEnum(acl.State)),
		"stateReason":        llx.StringDataPtr(acl.StateReason),
		"tags":               llx.MapData(toInterfaceMap(ec2TagsToMap(acl.Tags)), types.String),
	}
}

// aclFilter scopes a describe call to this secondary network ACL.
func (a *mqlAwsEc2SecondaryNetworkAcl) aclFilter() []ec2types.Filter {
	return []ec2types.Filter{{Name: aws.String("secondary-network-acl-id"), Values: []string{a.Id.Data}}}
}

func (a *mqlAwsEc2SecondaryNetworkAcl) entries() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Ec2(a.Region.Data)
	ctx := context.Background()
	res := []any{}
	paginator := ec2.NewDescribeSecondaryNetworkAclEntriesPaginator(svc, &ec2.DescribeSecondaryNetworkAclEntriesInput{
		Filters: a.aclFilter(),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("ec2:DescribeSecondaryNetworkAclEntries"))
			}
			return nil, err
		}
		for _, e := range page.SecondaryNetworkAclEntries {
			mqlEntry, err := CreateResource(a.MqlRuntime, ResourceAwsEc2SecondaryNetworkAclEntry, secondaryNetworkAclEntryArgs(a.Arn.Data, e))
			if err != nil {
				return nil, err
			}
			res = append(res, mqlEntry)
		}
	}
	return res, nil
}

// secondaryNetworkAclEntryArgs maps one rule. A rule is unique within its ACL
// by direction and rule number, which makes up its key. Port range and ICMP
// type and code stay null when the API leaves them out.
func secondaryNetworkAclEntryArgs(aclArn string, e ec2types.SecondaryNetworkAclEntry) map[string]*llx.RawData {
	direction := string(e.Direction)
	ruleNumber := ""
	if e.RuleNumber != nil {
		ruleNumber = strconv.Itoa(int(*e.RuleNumber))
	}
	args := map[string]*llx.RawData{
		"__id":          llx.StringData(aclArn + "/entry/" + direction + "/" + ruleNumber),
		"direction":     llx.StringData(direction),
		"ruleNumber":    llx.IntDataPtr(e.RuleNumber),
		"action":        llx.StringDataPtr(nonEmptyEnum(e.Action)),
		"protocol":      llx.IntDataPtr(e.Protocol),
		"ipv4CidrBlock": llx.StringDataPtr(e.Ipv4CidrBlock),
		"ipv6CidrBlock": llx.StringDataPtr(e.Ipv6CidrBlock),
		"fromPort":      llx.NilData,
		"toPort":        llx.NilData,
		"icmpType":      llx.NilData,
		"icmpCode":      llx.NilData,
	}
	if pr := e.PortRange; pr != nil {
		args["fromPort"] = llx.IntDataPtr(pr.From)
		args["toPort"] = llx.IntDataPtr(pr.To)
	}
	if ic := e.IcmpTypeCode; ic != nil {
		args["icmpType"] = llx.IntDataPtr(ic.Type)
		args["icmpCode"] = llx.IntDataPtr(ic.Code)
	}
	return args
}

func (a *mqlAwsEc2SecondaryNetworkAclEntry) openToInternet() (bool, error) {
	return cidrEntryIsPublic(a.Ipv4CidrBlock.Data, a.Ipv6CidrBlock.Data), nil
}

// isPublic is the deprecated name of openToInternet.
func (a *mqlAwsEc2SecondaryNetworkAclEntry) isPublic() (bool, error) {
	return a.openToInternet()
}

func (a *mqlAwsEc2SecondaryNetworkAcl) associations() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Ec2(a.Region.Data)
	ctx := context.Background()
	res := []any{}
	paginator := ec2.NewDescribeSecondaryNetworkAclAssociationsPaginator(svc, &ec2.DescribeSecondaryNetworkAclAssociationsInput{
		Filters: a.aclFilter(),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("ec2:DescribeSecondaryNetworkAclAssociations"))
			}
			return nil, err
		}
		for _, assoc := range page.SecondaryNetworkAclAssociations {
			mqlAssoc, err := CreateResource(a.MqlRuntime, ResourceAwsEc2SecondaryNetworkAclAssociation, map[string]*llx.RawData{
				"__id":              llx.StringData("aws.ec2.secondaryNetworkAcl.association/" + convert.ToValue(assoc.SecondaryNetworkAclAssociationArn)),
				"id":                llx.StringDataPtr(assoc.SecondaryNetworkAclAssociationId),
				"arn":               llx.StringDataPtr(assoc.SecondaryNetworkAclAssociationArn),
				"secondarySubnetId": llx.StringDataPtr(assoc.SecondarySubnetId),
				"availabilityZone":  llx.StringDataPtr(assoc.AvailabilityZone),
				"state":             llx.StringDataPtr(nonEmptyEnum(assoc.State)),
				"stateReason":       llx.StringDataPtr(assoc.StateReason),
				"tags":              llx.MapData(toInterfaceMap(ec2TagsToMap(assoc.Tags)), types.String),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlAssoc)
		}
	}
	return res, nil
}
