// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	cognitoidentityprovidertypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
)

// cognitoTokenList walks a Cognito NextToken listing, for the operations the
// SDK has no paginator for.
func cognitoTokenList[T any](fetch func(token *string) ([]T, *string, error)) ([]T, error) {
	res := []T{}
	var token *string
	for {
		items, next, err := fetch(token)
		if err != nil {
			return nil, err
		}
		res = append(res, items...)
		if aws.ToString(next) == "" {
			return res, nil
		}
		if token != nil && *token == *next {
			return nil, errors.New("aws.cognito: the API returned the same page token twice")
		}
		token = next
	}
}

func (a *mqlAwsCognitoUserPool) managedLoginBrandings() ([]any, error) {
	svc := a.MqlRuntime.Connection.(*connection.AwsConnection).CognitoIdentityProvider(a.Region.Data)
	brandings, err := cognitoTokenList(func(token *string) ([]cognitoidentityprovidertypes.ManagedLoginBrandingsDescriptionType, *string, error) {
		out, err := svc.ListManagedLoginBrandings(context.Background(), &cognitoidentityprovider.ListManagedLoginBrandingsInput{
			UserPoolId: &a.Id.Data,
			NextToken:  token,
		})
		if err != nil {
			return nil, nil, err
		}
		return out.ManagedLoginBrandings, out.NextToken, nil
	})
	if err != nil {
		return readError(err, "cognito-idp:ListManagedLoginBrandings", &a.ManagedLoginBrandings)
	}
	res := make([]any, 0, len(brandings))
	for _, b := range brandings {
		r, err := CreateResource(a.MqlRuntime, "aws.cognito.userPool.managedLoginBranding", map[string]*llx.RawData{
			"__id":             llx.StringData(a.Arn.Data + "/managedLoginBranding/" + aws.ToString(b.ManagedLoginBrandingId)),
			"id":               llx.StringDataPtr(b.ManagedLoginBrandingId),
			"name":             llx.StringDataPtr(b.ManagedLoginBrandingName),
			"isCognitoDefault": llx.BoolData(b.UseCognitoProvidedValues),
			"createdAt":        llx.TimeDataPtr(b.CreationDate),
			"updatedAt":        llx.TimeDataPtr(b.LastModifiedDate),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlAwsCognitoUserPoolManagedLoginBranding).cachePool = a
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlAwsCognitoUserPool) termsDocuments() ([]any, error) {
	svc := a.MqlRuntime.Connection.(*connection.AwsConnection).CognitoIdentityProvider(a.Region.Data)
	terms, err := cognitoTokenList(func(token *string) ([]cognitoidentityprovidertypes.TermsDescriptionType, *string, error) {
		out, err := svc.ListTerms(context.Background(), &cognitoidentityprovider.ListTermsInput{
			UserPoolId: &a.Id.Data,
			NextToken:  token,
		})
		if err != nil {
			return nil, nil, err
		}
		return out.Terms, out.NextToken, nil
	})
	if err != nil {
		return readError(err, "cognito-idp:ListTerms", &a.TermsDocuments)
	}
	res := make([]any, 0, len(terms))
	for _, d := range terms {
		r, err := CreateResource(a.MqlRuntime, "aws.cognito.userPool.termsDocument", map[string]*llx.RawData{
			"__id":        llx.StringData(a.Arn.Data + "/termsDocument/" + aws.ToString(d.TermsId)),
			"id":          llx.StringDataPtr(d.TermsId),
			"name":        llx.StringDataPtr(d.TermsName),
			"enforcement": llx.StringData(string(d.Enforcement)),
			"createdAt":   llx.TimeDataPtr(d.CreationDate),
			"updatedAt":   llx.TimeDataPtr(d.LastModifiedDate),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlAwsCognitoUserPoolTermsDocument).cachePool = a
		res = append(res, r)
	}
	return res, nil
}

type mqlAwsCognitoUserPoolManagedLoginBrandingInternal struct {
	cachePool *mqlAwsCognitoUserPool
}

type mqlAwsCognitoUserPoolTermsDocumentInternal struct {
	cachePool *mqlAwsCognitoUserPool
}

func (a *mqlAwsCognitoUserPoolManagedLoginBranding) clients() ([]any, error) {
	pool := a.cachePool
	svc := a.MqlRuntime.Connection.(*connection.AwsConnection).CognitoIdentityProvider(pool.Region.Data)
	associations, err := cognitoTokenList(func(token *string) ([]cognitoidentityprovidertypes.ManagedLoginBrandingAssociationType, *string, error) {
		out, err := svc.ListManagedLoginBrandingAssociations(context.Background(), &cognitoidentityprovider.ListManagedLoginBrandingAssociationsInput{
			UserPoolId:             &pool.Id.Data,
			ManagedLoginBrandingId: &a.Id.Data,
			NextToken:              token,
		})
		if err != nil {
			return nil, nil, err
		}
		return out.ManagedLoginBrandingAssociations, out.NextToken, nil
	})
	if err != nil {
		return readError(err, "cognito-idp:ListManagedLoginBrandingAssociations", &a.Clients)
	}
	ids := make([]string, 0, len(associations))
	for _, as := range associations {
		ids = append(ids, aws.ToString(as.ClientId))
	}
	return cognitoPoolClients(pool, ids, &a.Clients)
}

func (a *mqlAwsCognitoUserPoolTermsDocument) clients() ([]any, error) {
	pool := a.cachePool
	svc := a.MqlRuntime.Connection.(*connection.AwsConnection).CognitoIdentityProvider(pool.Region.Data)
	associations, err := cognitoTokenList(func(token *string) ([]cognitoidentityprovidertypes.TermsAssociationType, *string, error) {
		out, err := svc.ListTermsAssociations(context.Background(), &cognitoidentityprovider.ListTermsAssociationsInput{
			UserPoolId: &pool.Id.Data,
			TermsId:    &a.Id.Data,
			NextToken:  token,
		})
		if err != nil {
			return nil, nil, err
		}
		return out.TermsAssociations, out.NextToken, nil
	})
	if err != nil {
		return readError(err, "cognito-idp:ListTermsAssociations", &a.Clients)
	}
	ids := make([]string, 0, len(associations))
	for _, as := range associations {
		ids = append(ids, aws.ToString(as.ClientId))
	}
	return cognitoPoolClients(pool, ids, &a.Clients)
}

// cognitoPoolClients picks app clients by ID from the pool's cached list. The
// field is null when the pool's own list is, which is how a refused read shows.
func cognitoPoolClients(pool *mqlAwsCognitoUserPool, ids []string, field *plugin.TValue[[]any]) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	clients := pool.GetClients()
	if clients.Error != nil {
		return nil, clients.Error
	}
	if clients.IsNull() {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	wanted := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		wanted[id] = struct{}{}
	}
	res := []any{}
	for _, raw := range clients.Data {
		if _, ok := wanted[raw.(*mqlAwsCognitoUserPoolClient).ClientId.Data]; ok {
			res = append(res, raw)
		}
	}
	return res, nil
}
