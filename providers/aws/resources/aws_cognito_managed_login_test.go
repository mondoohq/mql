// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	cognitoidentityprovidertypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestCognitoTokenList(t *testing.T) {
	// Synthetic: a cursor that never moves; no target showed this.
	calls := 0
	_, err := cognitoTokenList(func(*string) ([]int, *string, error) {
		calls++
		return []int{calls}, aws.String("same"), nil
	})
	assert.ErrorContains(t, err, "same page token twice")
	assert.Equal(t, 2, calls)
}

func TestCognitoManagedLogin(t *testing.T) {
	pool := func(rt *plugin.Runtime) *mqlAwsCognitoUserPool {
		return &mqlAwsCognitoUserPool{
			MqlRuntime: rt, Arn: setString("arn:pool"), Region: setString("us-east-1"), Id: setString("us-east-1_AbCdEf"),
			Clients: plugin.TValue[[]any]{State: plugin.StateIsSet, Data: []any{
				&mqlAwsCognitoUserPoolClient{ClientId: setString("web")},
				&mqlAwsCognitoUserPoolClient{ClientId: setString("mobile")},
			}},
		}
	}
	// Synthetic: two pages of styles, each shown by one app client, and a terms
	// document shown by none; no target showed this.
	answer := func(params any) (any, error) {
		switch in := params.(type) {
		case *cognitoidentityprovider.ListManagedLoginBrandingsInput:
			if in.NextToken == nil {
				return &cognitoidentityprovider.ListManagedLoginBrandingsOutput{NextToken: aws.String("p2"), ManagedLoginBrandings: []cognitoidentityprovidertypes.ManagedLoginBrandingsDescriptionType{
					{ManagedLoginBrandingId: aws.String("b1"), UseCognitoProvidedValues: true},
				}}, nil
			}
			return &cognitoidentityprovider.ListManagedLoginBrandingsOutput{ManagedLoginBrandings: []cognitoidentityprovidertypes.ManagedLoginBrandingsDescriptionType{
				{ManagedLoginBrandingId: aws.String("b2"), ManagedLoginBrandingName: aws.String("corp")},
			}}, nil
		case *cognitoidentityprovider.ListManagedLoginBrandingAssociationsInput:
			client := map[string]string{"b1": "web", "b2": "mobile"}[aws.ToString(in.ManagedLoginBrandingId)]
			return &cognitoidentityprovider.ListManagedLoginBrandingAssociationsOutput{ManagedLoginBrandingAssociations: []cognitoidentityprovidertypes.ManagedLoginBrandingAssociationType{{ClientId: &client}}}, nil
		case *cognitoidentityprovider.ListTermsInput:
			return &cognitoidentityprovider.ListTermsOutput{Terms: []cognitoidentityprovidertypes.TermsDescriptionType{
				{TermsId: aws.String("t1"), TermsName: aws.String("terms-of-use"), Enforcement: cognitoidentityprovidertypes.TermsEnforcementTypeNone},
			}}, nil
		case *cognitoidentityprovider.ListTermsAssociationsInput:
			return &cognitoidentityprovider.ListTermsAssociationsOutput{}, nil
		}
		return nil, fmt.Errorf("unexpected operation %T", params)
	}
	rt := testRuntime()
	rt.Connection = stubAwsConn(t, answer)
	p := pool(rt)

	brandings := p.GetManagedLoginBrandings()
	require.NoError(t, brandings.Error)
	require.Len(t, brandings.Data, 2)
	custom := brandings.Data[1].(*mqlAwsCognitoUserPoolManagedLoginBranding)
	assert.True(t, brandings.Data[0].(*mqlAwsCognitoUserPoolManagedLoginBranding).IsCognitoDefault.Data)
	assert.Equal(t, "corp", custom.Name.Data)
	clients := custom.GetClients()
	require.NoError(t, clients.Error)
	require.Len(t, clients.Data, 1)
	assert.Equal(t, "mobile", clients.Data[0].(*mqlAwsCognitoUserPoolClient).ClientId.Data)

	terms := p.GetTermsDocuments()
	require.NoError(t, terms.Error)
	require.Len(t, terms.Data, 1)
	doc := terms.Data[0].(*mqlAwsCognitoUserPoolTermsDocument)
	assert.Equal(t, "terms-of-use", doc.Name.Data)
	assert.Equal(t, "NONE", doc.Enforcement.Data)
	assert.Empty(t, doc.GetClients().Data)

	testRefusedRead(t, "cognito-idp:ListManagedLoginBrandings", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] { return pool(rt).GetManagedLoginBrandings() })
	testRefusedRead(t, "cognito-idp:ListTerms", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] { return pool(rt).GetTermsDocuments() })
}
