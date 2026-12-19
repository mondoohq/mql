// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/sesv2"
	sesv2_types "github.com/aws/aws-sdk-go-v2/service/sesv2/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func sesContactListArn(region, accountID, name string) string {
	return fmt.Sprintf("arn:aws:ses:%s:%s:contact-list/%s", region, accountID, name)
}

func (a *mqlAwsSes) contactLists() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return sesRegionalJobs(conn, func(region string) ([]any, error) {
		svc := conn.Sesv2(region)
		ctx := context.Background()
		res := []any{}
		paginator := sesv2.NewListContactListsPaginator(svc, &sesv2.ListContactListsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				if sesRegionSkipped(err, region, "ListContactLists") {
					return res, nil
				}
				return nil, err
			}
			for _, cl := range page.ContactLists {
				if cl.ContactListName == nil {
					continue
				}
				detail, err := svc.GetContactList(ctx, &sesv2.GetContactListInput{ContactListName: cl.ContactListName})
				if err != nil {
					if _, ok := errors.AsType[*sesv2_types.NotFoundException](err); ok {
						// deleted between the list and the get
						continue
					}
					if sesRegionSkipped(err, region, "GetContactList") {
						return res, nil
					}
					return nil, err
				}
				mqlList, err := newMqlAwsSesContactList(a.MqlRuntime, region, conn.AccountId(), detail)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlList)
			}
		}
		return res, nil
	})
}

func newMqlAwsSesContactList(runtime *plugin.Runtime, region, accountID string, detail *sesv2.GetContactListOutput) (*mqlAwsSesContactList, error) {
	name := convert.ToValue(detail.ContactListName)
	listArn := sesContactListArn(region, accountID, name)

	topics := make([]any, 0, len(detail.Topics))
	for _, t := range detail.Topics {
		topic, err := CreateResource(runtime, "aws.ses.contactList.topic",
			map[string]*llx.RawData{
				"__id":                          llx.StringData(listArn + "/topic/" + convert.ToValue(t.TopicName)),
				"name":                          llx.StringDataPtr(t.TopicName),
				"displayName":                   llx.StringDataPtr(t.DisplayName),
				"description":                   llx.StringDataPtr(t.Description),
				"defaultSubscriptionStatus":     llx.StringDataPtr(nonEmptyEnum(t.DefaultSubscriptionStatus)),
				"subscriptionManagementEnabled": llx.BoolDataPtr(sesFeatureEnabled(t.SubscriptionManagement)),
			})
		if err != nil {
			return nil, err
		}
		topics = append(topics, topic)
	}

	res, err := CreateResource(runtime, "aws.ses.contactList",
		map[string]*llx.RawData{
			"__id":             llx.StringData(listArn),
			"arn":              llx.StringData(listArn),
			"name":             llx.StringData(name),
			"region":           llx.StringData(region),
			"description":      llx.StringDataPtr(detail.Description),
			"createdAt":        llx.TimeDataPtr(detail.CreatedTimestamp),
			"updatedAt":        llx.TimeDataPtr(detail.LastUpdatedTimestamp),
			"topics":           llx.ArrayData(topics, types.Resource("aws.ses.contactList.topic")),
			"attributesSchema": llx.MapData(sesContactAttributeTypes(detail.AttributesSchemaDetails), types.String),
			"tags":             llx.MapData(sesTagsToMap(detail.Tags), types.String),
		})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsSesContactList), nil
}

// sesFeatureEnabled turns an SES ENABLED/DISABLED status into a bool, and an
// absent status into nil so the field reads null.
func sesFeatureEnabled(s sesv2_types.FeatureStatus) *bool {
	switch s {
	case sesv2_types.FeatureStatusEnabled:
		return convert.ToPtr(true)
	case sesv2_types.FeatureStatusDisabled:
		return convert.ToPtr(false)
	}
	return nil
}

// sesContactAttributeTypes maps each custom contact attribute to its type.
func sesContactAttributeTypes(schema map[string]sesv2_types.ContactAttributesSchemaDetail) map[string]any {
	res := make(map[string]any, len(schema))
	for name, d := range schema {
		res[name] = string(d.Type)
	}
	return res
}

func (a *mqlAwsSesContactList) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsSesContactListTopic) id() (string, error) {
	return a.__id, nil
}

func initAwsSesContactList(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to fetch aws ses contact list")
	}
	arnVal, _ := args["arn"].Value.(string)

	obj, err := CreateResource(runtime, "aws.ses", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	lists := obj.(*mqlAwsSes).GetContactLists()
	if lists.Error != nil {
		return nil, nil, lists.Error
	}
	for _, raw := range lists.Data {
		cl := raw.(*mqlAwsSesContactList)
		if cl.Arn.Data == arnVal {
			return args, cl, nil
		}
	}
	return nil, nil, fmt.Errorf("aws.ses.contactList with arn %q not found", arnVal)
}
