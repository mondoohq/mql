// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	cognitoidentityprovidertypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// TestCognitoUserPoolArn pins the ARN shape the listing path and the reference
// resolver share. It is also the pool's __id, so the two have to agree or a
// sub-resource's userPool reference misses the cache and re-fetches.
func TestCognitoUserPoolArn(t *testing.T) {
	assert.Equal(t,
		"arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_AbCdEf",
		cognitoUserPoolArn("us-east-1", "123456789012", "us-east-1_AbCdEf"))
}

func TestCognitoAcrConfigurationToMap(t *testing.T) {
	t.Run("absent configuration stays nil", func(t *testing.T) {
		assert.Nil(t, cognitoAcrConfigurationToMap(nil))
	})

	t.Run("flattens level to ACR value", func(t *testing.T) {
		got := cognitoAcrConfigurationToMap(map[string]cognitoidentityprovidertypes.AcrLevelConfigType{
			"Level1": {AcrValue: aws.String("urn:example:acr:low")},
			"Level3": {AcrValue: aws.String("urn:example:acr:high")},
		})
		assert.Equal(t, map[string]any{
			"Level1": "urn:example:acr:low",
			"Level3": "urn:example:acr:high",
		}, got)
	})

	t.Run("level without a value is skipped", func(t *testing.T) {
		got := cognitoAcrConfigurationToMap(map[string]cognitoidentityprovidertypes.AcrLevelConfigType{
			"Level1": {AcrValue: aws.String("urn:example:acr:low")},
			"Level2": {},
		})
		assert.Equal(t, map[string]any{"Level1": "urn:example:acr:low"}, got)
	})
}

func TestCognitoAcrMappingData(t *testing.T) {
	t.Run("unset mapping is null", func(t *testing.T) {
		assert.Nil(t, cognitoAcrMappingData(nil).Value)
	})

	t.Run("mapping keeps level to provider value", func(t *testing.T) {
		got := cognitoAcrMappingData(map[string]string{"Level2": "urn:idp:mfa"})
		assert.Equal(t, map[string]any{"Level2": "urn:idp:mfa"}, got.Value)
	})

	t.Run("empty mapping is empty, not null", func(t *testing.T) {
		got := cognitoAcrMappingData(map[string]string{})
		assert.Equal(t, map[string]any{}, got.Value)
	})
}

func TestCognitoUserPoolRegion(t *testing.T) {
	// Synthetic: user pool ids carry their region before the underscore.
	assert.Equal(t, "us-east-1", cognitoUserPoolRegion("us-east-1_AbCdEfGhI"))
	assert.Equal(t, "eu-central-1", cognitoUserPoolRegion("eu-central-1_x"))
	assert.Equal(t, "", cognitoUserPoolRegion("no-underscore"))
	assert.Equal(t, "", cognitoUserPoolRegion("_suffix"))
	assert.Equal(t, "", cognitoUserPoolRegion("us-east-1_"))
	assert.Equal(t, "", cognitoUserPoolRegion(""))
}

// Synthetic: the list call is refused, or it succeeds and describing each item
// is refused. Neither may read as a user pool without clients or providers.
func TestCognitoUserPoolRefusedLists(t *testing.T) {
	pool := func(rt *plugin.Runtime) *mqlAwsCognitoUserPool {
		return &mqlAwsCognitoUserPool{MqlRuntime: rt, Region: setString("us-east-1"), Id: setString("us-east-1_AbCdEf")}
	}
	clients := func(rt *plugin.Runtime) *plugin.TValue[[]any] { return pool(rt).GetClients() }
	providers := func(rt *plugin.Runtime) *plugin.TValue[[]any] { return pool(rt).GetIdentityProviders() }
	listOnly := func(params any) (any, error) {
		switch params.(type) {
		case *cognitoidentityprovider.ListUserPoolClientsInput:
			return &cognitoidentityprovider.ListUserPoolClientsOutput{
				UserPoolClients: []cognitoidentityprovidertypes.UserPoolClientDescription{{ClientId: aws.String("c1"), UserPoolId: aws.String("us-east-1_AbCdEf")}},
			}, nil
		case *cognitoidentityprovider.ListIdentityProvidersInput:
			return &cognitoidentityprovider.ListIdentityProvidersOutput{
				Providers: []cognitoidentityprovidertypes.ProviderDescription{{ProviderName: aws.String("corp-saml")}},
			}, nil
		case *cognitoidentityprovider.DescribeUserPoolClientInput, *cognitoidentityprovider.DescribeIdentityProviderInput:
			return refuseAll(params)
		}
		return nil, fmt.Errorf("unexpected operation %T", params)
	}

	t.Run("clients list", func(t *testing.T) {
		testRefusedRead(t, "cognito-idp:ListUserPoolClients", refuseAll, clients)
	})
	t.Run("clients describe", func(t *testing.T) {
		testRefusedRead(t, "cognito-idp:DescribeUserPoolClient", listOnly, clients)
	})
	t.Run("identity providers list", func(t *testing.T) {
		testRefusedRead(t, "cognito-idp:ListIdentityProviders", refuseAll, providers)
	})
	t.Run("identity providers describe", func(t *testing.T) {
		testRefusedRead(t, "cognito-idp:DescribeIdentityProvider", listOnly, providers)
	})
}

func TestCognitoUserPoolMfaMethodsAndPasskeys(t *testing.T) {
	pool := func(rt *plugin.Runtime) *mqlAwsCognitoUserPool {
		return &mqlAwsCognitoUserPool{MqlRuntime: rt, Region: setString("us-east-1"), Id: setString("us-east-1_AbCdEf")}
	}
	calls := 0
	read := func(cfg *cognitoidentityprovider.GetUserPoolMfaConfigOutput) *mqlAwsCognitoUserPool {
		calls = 0
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			calls++
			if _, ok := params.(*cognitoidentityprovider.GetUserPoolMfaConfigInput); !ok {
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			return cfg, nil
		})
		return pool(rt)
	}

	// Synthetic: every method and passkeys that satisfy MFA.
	p := read(&cognitoidentityprovider.GetUserPoolMfaConfigOutput{
		MfaConfiguration:              cognitoidentityprovidertypes.UserPoolMfaTypeOn,
		SmsMfaConfiguration:           &cognitoidentityprovidertypes.SmsMfaConfigType{SmsConfiguration: &cognitoidentityprovidertypes.SmsConfigurationType{}},
		SoftwareTokenMfaConfiguration: &cognitoidentityprovidertypes.SoftwareTokenMfaConfigType{Enabled: true},
		EmailMfaConfiguration:         &cognitoidentityprovidertypes.EmailMfaConfigType{},
		WebAuthnConfiguration: &cognitoidentityprovidertypes.WebAuthnConfigurationType{
			RelyingPartyId:      aws.String("login.example.com"),
			UserVerification:    cognitoidentityprovidertypes.UserVerificationTypeRequired,
			FactorConfiguration: cognitoidentityprovidertypes.WebAuthnFactorConfigurationTypeMultiFactorWithUserVerification,
		},
	})
	assert.Equal(t, "ON", p.GetMfaConfiguration().Data)
	assert.Equal(t, []any{"SMS_MFA", "SOFTWARE_TOKEN_MFA", "EMAIL_OTP"}, p.GetMfaMethods().Data)
	assert.Equal(t, "login.example.com", p.GetWebAuthnRelyingPartyId().Data)
	assert.Equal(t, "required", p.GetWebAuthnUserVerification().Data)
	assert.Equal(t, "MULTI_FACTOR_WITH_USER_VERIFICATION", p.GetWebAuthnFactorConfiguration().Data)
	assert.Equal(t, 1, calls, "the MFA configuration is read once")

	// Synthetic: TOTP reported as off, and no other method.
	p = read(&cognitoidentityprovider.GetUserPoolMfaConfigOutput{
		SoftwareTokenMfaConfiguration: &cognitoidentityprovidertypes.SoftwareTokenMfaConfigType{},
	})
	assert.False(t, p.GetMfaMethods().IsNull())
	assert.Empty(t, p.GetMfaMethods().Data)
	assert.True(t, p.GetWebAuthnRelyingPartyId().IsNull())
	assert.True(t, p.GetWebAuthnUserVerification().IsNull())
	assert.True(t, p.GetWebAuthnFactorConfiguration().IsNull())

	// Synthetic: a passkey configuration that names only its domain.
	p = read(&cognitoidentityprovider.GetUserPoolMfaConfigOutput{
		WebAuthnConfiguration: &cognitoidentityprovidertypes.WebAuthnConfigurationType{RelyingPartyId: aws.String("login.example.com")},
	})
	assert.Equal(t, "SINGLE_FACTOR", p.GetWebAuthnFactorConfiguration().Data)
	assert.True(t, p.GetWebAuthnUserVerification().IsNull())

	// Synthetic: GetUserPoolMfaConfig is refused.
	testRefusedRead(t, "cognito-idp:GetUserPoolMfaConfig", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
		return pool(rt).GetMfaMethods()
	})
	testRefusedRead(t, "cognito-idp:GetUserPoolMfaConfig", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[string] {
		return pool(rt).GetWebAuthnFactorConfiguration()
	})
}

func TestCognitoUserPoolAdminCreateUserOnly(t *testing.T) {
	read := func(cfg *cognitoidentityprovidertypes.AdminCreateUserConfigType) *plugin.TValue[bool] {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(any) (any, error) {
			return &cognitoidentityprovider.DescribeUserPoolOutput{UserPool: &cognitoidentityprovidertypes.UserPoolType{AdminCreateUserConfig: cfg}}, nil
		})
		p := &mqlAwsCognitoUserPool{MqlRuntime: rt, Region: setString("us-east-1"), Id: setString("us-east-1_AbCdEf")}
		return p.GetAdminCreateUserOnly()
	}
	// Synthetic: sign-up closed, sign-up open, and no settings returned.
	assert.True(t, read(&cognitoidentityprovidertypes.AdminCreateUserConfigType{AllowAdminCreateUserOnly: true}).Data)
	open := read(&cognitoidentityprovidertypes.AdminCreateUserConfigType{})
	assert.False(t, open.IsNull())
	assert.False(t, open.Data)
	assert.True(t, read(nil).IsNull())

	// Synthetic: DescribeUserPool is refused, also when another field asked first.
	testRefusedRead(t, "cognito-idp:DescribeUserPool", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[bool] {
		p := &mqlAwsCognitoUserPool{MqlRuntime: rt, Region: setString("us-east-1"), Id: setString("us-east-1_AbCdEf")}
		p.GetDeletionProtection()
		return p.GetAdminCreateUserOnly()
	})
}

func TestCognitoUserPoolClientDefaults(t *testing.T) {
	// Measured: an app client created with the service defaults, us-west-2,
	// 2026-12-30. DescribeUserPoolClient returns no AccessTokenValidity or
	// IdTokenValidity and an empty TokenValidityUnits object.
	// The client and pool ids are placeholders.
	res, err := newMqlAwsCognitoUserPoolClient(testRuntime(), "us-west-2", &cognitoidentityprovidertypes.UserPoolClientType{
		ClientId:             aws.String("exampleclientid0000000000"),
		UserPoolId:           aws.String("us-west-2_EXAMPLE01"),
		RefreshTokenValidity: 30,
		AuthSessionValidity:  aws.Int32(3),
		TokenValidityUnits:   &cognitoidentityprovidertypes.TokenValidityUnitsType{},
	})
	if !assert.NoError(t, err) {
		return
	}
	client := res.(*mqlAwsCognitoUserPoolClient)
	assert.True(t, client.AccessTokenValidity.IsNull(), "an unset validity reads null, not 0")
	assert.True(t, client.IdTokenValidity.IsNull())
	assert.True(t, client.ValidityUnits.IsNull(), "an empty units object is no units")
	assert.Empty(t, client.TokenValidityUnits.Data)
	assert.Equal(t, int64(3), client.AuthSessionValidity.Data)
	assert.Equal(t, int64(30), client.RefreshTokenValidity.Data)

	// Synthetic: a client that sets one unit and a validity; no target showed this.
	res, err = newMqlAwsCognitoUserPoolClient(testRuntime(), "us-west-2", &cognitoidentityprovidertypes.UserPoolClientType{
		ClientId:            aws.String("client2"),
		UserPoolId:          aws.String("us-west-2_EXAMPLE01"),
		AccessTokenValidity: aws.Int32(15),
		TokenValidityUnits:  &cognitoidentityprovidertypes.TokenValidityUnitsType{AccessToken: cognitoidentityprovidertypes.TimeUnitsTypeMinutes},
	})
	if !assert.NoError(t, err) {
		return
	}
	client = res.(*mqlAwsCognitoUserPoolClient)
	assert.Equal(t, int64(15), client.AccessTokenValidity.Data)
	assert.False(t, client.ValidityUnits.IsNull())
	assert.True(t, client.AuthSessionValidity.IsNull())
}
