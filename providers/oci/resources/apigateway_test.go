// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/apigateway"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unknownAuthPolicy is a stand-in for a future SDK authentication type the
// deployment code hasn't mapped yet. Satisfies apigateway.AuthenticationPolicy.
type unknownAuthPolicy struct {
	anonymous *bool
}

func (u unknownAuthPolicy) GetIsAnonymousAccessAllowed() *bool { return u.anonymous }

func TestFlattenAuthenticationType(t *testing.T) {
	tests := []struct {
		name string
		rp   *apigateway.ApiSpecificationRequestPolicies
		want string
	}{
		{
			name: "nil policies returns NONE",
			rp:   nil,
			want: "NONE",
		},
		{
			name: "nil authentication returns NONE",
			rp:   &apigateway.ApiSpecificationRequestPolicies{},
			want: "NONE",
		},
		{
			name: "JWT maps to JWT_AUTHENTICATION",
			rp: &apigateway.ApiSpecificationRequestPolicies{
				Authentication: apigateway.JwtAuthenticationPolicy{},
			},
			want: "JWT_AUTHENTICATION",
		},
		{
			name: "Token maps to TOKEN_AUTHENTICATION",
			rp: &apigateway.ApiSpecificationRequestPolicies{
				Authentication: apigateway.TokenAuthenticationPolicy{},
			},
			want: "TOKEN_AUTHENTICATION",
		},
		{
			name: "Custom maps to CUSTOM_AUTHENTICATION",
			rp: &apigateway.ApiSpecificationRequestPolicies{
				Authentication: apigateway.CustomAuthenticationPolicy{},
			},
			want: "CUSTOM_AUTHENTICATION",
		},
		{
			name: "dynamic authentication maps to DYNAMIC_AUTHENTICATION",
			rp: &apigateway.ApiSpecificationRequestPolicies{
				DynamicAuthentication: &apigateway.DynamicAuthenticationPolicy{},
			},
			want: "DYNAMIC_AUTHENTICATION",
		},
		{
			name: "unknown SDK type maps to UNKNOWN",
			rp: &apigateway.ApiSpecificationRequestPolicies{
				Authentication: unknownAuthPolicy{},
			},
			want: "UNKNOWN",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, flattenAuthenticationType(tc.rp))
		})
	}
}

func TestFlattenIsAnonymousAccessAllowed(t *testing.T) {
	yes := true
	no := false
	tests := []struct {
		name string
		rp   *apigateway.ApiSpecificationRequestPolicies
		want bool
	}{
		// No authentication policy means nothing is enforced, so every
		// request reaches the backend unauthenticated.
		{"nil policies", nil, true},
		{"nil authentication", &apigateway.ApiSpecificationRequestPolicies{}, true},
		{
			name: "JWT with anonymous=true",
			rp: &apigateway.ApiSpecificationRequestPolicies{
				Authentication: apigateway.JwtAuthenticationPolicy{IsAnonymousAccessAllowed: &yes},
			},
			want: true,
		},
		{
			name: "JWT with anonymous=false",
			rp: &apigateway.ApiSpecificationRequestPolicies{
				Authentication: apigateway.JwtAuthenticationPolicy{IsAnonymousAccessAllowed: &no},
			},
			want: false,
		},
		{
			name: "dynamic authentication with every server closed",
			rp: &apigateway.ApiSpecificationRequestPolicies{
				DynamicAuthentication: &apigateway.DynamicAuthenticationPolicy{
					AuthenticationServers: []apigateway.AuthenticationServerPolicy{
						{AuthenticationServerDetail: apigateway.JwtAuthenticationPolicy{IsAnonymousAccessAllowed: &no}},
						{AuthenticationServerDetail: apigateway.CustomAuthenticationPolicy{}},
					},
				},
			},
			want: false,
		},
		{
			name: "dynamic authentication with one server open",
			rp: &apigateway.ApiSpecificationRequestPolicies{
				DynamicAuthentication: &apigateway.DynamicAuthenticationPolicy{
					AuthenticationServers: []apigateway.AuthenticationServerPolicy{
						{AuthenticationServerDetail: apigateway.JwtAuthenticationPolicy{IsAnonymousAccessAllowed: &no}},
						{AuthenticationServerDetail: apigateway.TokenAuthenticationPolicy{IsAnonymousAccessAllowed: &yes}},
					},
				},
			},
			want: true,
		},
		{
			name: "dynamic authentication with no servers",
			rp: &apigateway.ApiSpecificationRequestPolicies{
				DynamicAuthentication: &apigateway.DynamicAuthenticationPolicy{},
			},
			want: true,
		},
		{
			name: "JWT with unset anonymous flag",
			rp: &apigateway.ApiSpecificationRequestPolicies{
				Authentication: apigateway.JwtAuthenticationPolicy{},
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, flattenIsAnonymousAccessAllowed(tc.rp))
		})
	}
}

func TestFlattenJwtAudiencesAndIssuers(t *testing.T) {
	t.Run("nil policies returns empty slices", func(t *testing.T) {
		assert.Equal(t, []any{}, flattenJwtAudiences(nil))
		assert.Equal(t, []any{}, flattenJwtIssuers(nil))
	})

	t.Run("non-JWT auth returns empty slices", func(t *testing.T) {
		rp := &apigateway.ApiSpecificationRequestPolicies{
			Authentication: apigateway.TokenAuthenticationPolicy{},
		}
		assert.Equal(t, []any{}, flattenJwtAudiences(rp))
		assert.Equal(t, []any{}, flattenJwtIssuers(rp))
	})

	t.Run("JWT populates both lists", func(t *testing.T) {
		rp := &apigateway.ApiSpecificationRequestPolicies{
			Authentication: apigateway.JwtAuthenticationPolicy{
				Audiences: []string{"aud-a", "aud-b"},
				Issuers:   []string{"https://issuer.example.com"},
			},
		}
		assert.Equal(t, []any{"aud-a", "aud-b"}, flattenJwtAudiences(rp))
		assert.Equal(t, []any{"https://issuer.example.com"}, flattenJwtIssuers(rp))
	})
}

func TestFlattenMutualTls(t *testing.T) {
	t.Run("nil policies yields (false, empty)", func(t *testing.T) {
		required, sans := flattenMutualTls(nil)
		assert.False(t, required)
		assert.Equal(t, []any{}, sans)
	})

	t.Run("nil mTLS block yields (false, empty)", func(t *testing.T) {
		required, sans := flattenMutualTls(&apigateway.ApiSpecificationRequestPolicies{})
		assert.False(t, required)
		assert.Equal(t, []any{}, sans)
	})

	t.Run("partial: required flag only", func(t *testing.T) {
		required, sans := flattenMutualTls(&apigateway.ApiSpecificationRequestPolicies{
			MutualTls: &apigateway.MutualTlsDetails{
				IsVerifiedCertificateRequired: new(true),
			},
		})
		assert.True(t, required)
		assert.Equal(t, []any{}, sans)
	})

	t.Run("partial: SANs only", func(t *testing.T) {
		required, sans := flattenMutualTls(&apigateway.ApiSpecificationRequestPolicies{
			MutualTls: &apigateway.MutualTlsDetails{
				AllowedSans: []string{"cn-one", "cn-two"},
			},
		})
		assert.False(t, required)
		assert.Equal(t, []any{"cn-one", "cn-two"}, sans)
	})

	t.Run("populated: both fields", func(t *testing.T) {
		required, sans := flattenMutualTls(&apigateway.ApiSpecificationRequestPolicies{
			MutualTls: &apigateway.MutualTlsDetails{
				IsVerifiedCertificateRequired: new(true),
				AllowedSans:                   []string{"client.example.com"},
			},
		})
		assert.True(t, required)
		assert.Equal(t, []any{"client.example.com"}, sans)
	})

	t.Run("required explicitly false is preserved", func(t *testing.T) {
		required, _ := flattenMutualTls(&apigateway.ApiSpecificationRequestPolicies{
			MutualTls: &apigateway.MutualTlsDetails{
				IsVerifiedCertificateRequired: new(false),
			},
		})
		assert.False(t, required)
	})
}

func TestFlattenCors(t *testing.T) {
	t.Run("nil policies yields (false, empty)", func(t *testing.T) {
		allow, origins := flattenCors(nil)
		assert.False(t, allow)
		assert.Equal(t, []any{}, origins)
	})

	t.Run("nil Cors block yields (false, empty)", func(t *testing.T) {
		allow, origins := flattenCors(&apigateway.ApiSpecificationRequestPolicies{})
		assert.False(t, allow)
		assert.Equal(t, []any{}, origins)
	})

	t.Run("populated", func(t *testing.T) {
		allow, origins := flattenCors(&apigateway.ApiSpecificationRequestPolicies{
			Cors: &apigateway.CorsPolicy{
				AllowedOrigins:            []string{"https://a.example.com", "https://b.example.com"},
				IsAllowCredentialsEnabled: new(true),
			},
		})
		assert.True(t, allow)
		assert.Equal(t, []any{"https://a.example.com", "https://b.example.com"}, origins)
	})

	t.Run("partial: origins without credentials flag defaults to false", func(t *testing.T) {
		allow, origins := flattenCors(&apigateway.ApiSpecificationRequestPolicies{
			Cors: &apigateway.CorsPolicy{
				AllowedOrigins: []string{"*"},
			},
		})
		assert.False(t, allow)
		assert.Equal(t, []any{"*"}, origins)
	})
}

func TestFlattenRateLimiting(t *testing.T) {
	t.Run("nil policies yields (nil, empty)", func(t *testing.T) {
		rate, key := flattenRateLimiting(nil)
		assert.Nil(t, rate)
		assert.Equal(t, "", key)
	})

	t.Run("nil rate-limiting block yields (nil, empty)", func(t *testing.T) {
		rate, key := flattenRateLimiting(&apigateway.ApiSpecificationRequestPolicies{})
		assert.Nil(t, rate)
		assert.Equal(t, "", key)
	})

	t.Run("populated", func(t *testing.T) {
		perSec := 500
		rate, key := flattenRateLimiting(&apigateway.ApiSpecificationRequestPolicies{
			RateLimiting: &apigateway.RateLimitingPolicy{
				RateInRequestsPerSecond: &perSec,
				RateKey:                 apigateway.RateLimitingPolicyRateKeyEnum("CLIENT_IP"),
			},
		})
		require.NotNil(t, rate)
		assert.Equal(t, 500, *rate)
		assert.Equal(t, "CLIENT_IP", key)
	})

	t.Run("rate unset, key present", func(t *testing.T) {
		rate, key := flattenRateLimiting(&apigateway.ApiSpecificationRequestPolicies{
			RateLimiting: &apigateway.RateLimitingPolicy{
				RateKey: apigateway.RateLimitingPolicyRateKeyEnum("TOTAL"),
			},
		})
		assert.Nil(t, rate)
		assert.Equal(t, "TOTAL", key)
	})
}

func TestHasDynamicAuthentication(t *testing.T) {
	t.Run("nil policies", func(t *testing.T) {
		assert.False(t, hasDynamicAuthentication(nil))
	})
	t.Run("nil dynamic authentication", func(t *testing.T) {
		assert.False(t, hasDynamicAuthentication(&apigateway.ApiSpecificationRequestPolicies{}))
	})
	t.Run("dynamic authentication configured", func(t *testing.T) {
		rp := &apigateway.ApiSpecificationRequestPolicies{
			DynamicAuthentication: &apigateway.DynamicAuthenticationPolicy{},
		}
		assert.True(t, hasDynamicAuthentication(rp))
	})
}

func TestFlattenExecutionLogLevel(t *testing.T) {
	// Synthetic: the spec shapes a GetDeployment response can carry.
	assert.Equal(t, "", flattenExecutionLogLevel(nil))
	assert.Equal(t, "", flattenExecutionLogLevel(&apigateway.ApiSpecification{}))
	assert.Equal(t, "", flattenExecutionLogLevel(&apigateway.ApiSpecification{
		LoggingPolicies: &apigateway.ApiSpecificationLoggingPolicies{},
	}))
	assert.Equal(t, "WARN", flattenExecutionLogLevel(&apigateway.ApiSpecification{
		LoggingPolicies: &apigateway.ApiSpecificationLoggingPolicies{
			ExecutionLog: &apigateway.ExecutionLogPolicy{LogLevel: apigateway.ExecutionLogPolicyLogLevelWarn},
		},
	}))
}

// decodeApiRoutes runs a deployment specification through the SDK's own
// decoder, which is what turns the polymorphic backends and authorization
// policies into concrete types.
func decodeApiRoutes(t *testing.T, body string) []apigateway.ApiSpecificationRoute {
	t.Helper()
	var spec apigateway.ApiSpecification
	require.NoError(t, json.Unmarshal([]byte(body), &spec))
	return spec.Routes
}

func TestFlattenApiRoute(t *testing.T) {
	// Synthetic: route shapes from the API Gateway deployment specification reference.
	routes := decodeApiRoutes(t, `{"routes":[
		{"path":"/insecure","methods":["GET","POST"],"backend":{"type":"HTTP_BACKEND","url":"https://backend.example.com","isSslVerifyDisabled":true},"requestPolicies":{"authorization":{"type":"ANONYMOUS"}}},
		{"path":"/verified","backend":{"type":"HTTP_BACKEND","url":"https://backend.example.com"}},
		{"path":"/scoped","methods":["GET"],"backend":{"type":"STOCK_RESPONSE_BACKEND","status":200},"requestPolicies":{"authorization":{"type":"ANY_OF","allowedScope":["read","admin"]}}},
		{"path":"/fn","backend":{"type":"ORACLE_FUNCTIONS_BACKEND","functionId":"ocid1.fnfunc.oc1..x"},"requestPolicies":{"authorization":{"type":"AUTHENTICATION_ONLY"}}}
	]}`)
	require.Len(t, routes, 4)

	insecure := flattenApiRoute(routes[0])
	assert.Equal(t, "/insecure", insecure.Path)
	assert.Equal(t, []string{"GET", "POST"}, insecure.Methods)
	assert.Equal(t, "HTTP_BACKEND", insecure.BackendType)
	assert.Equal(t, "https://backend.example.com", insecure.BackendURL)
	require.NotNil(t, insecure.IsSslVerifyDisabled)
	assert.True(t, *insecure.IsSslVerifyDisabled)
	assert.Equal(t, "ANONYMOUS", insecure.AuthorizationType)

	verified := flattenApiRoute(routes[1])
	assert.Empty(t, verified.Methods)
	require.NotNil(t, verified.IsSslVerifyDisabled)
	assert.False(t, *verified.IsSslVerifyDisabled)
	assert.Equal(t, "", verified.AuthorizationType)

	scoped := flattenApiRoute(routes[2])
	assert.Equal(t, "STOCK_RESPONSE_BACKEND", scoped.BackendType)
	assert.Nil(t, scoped.IsSslVerifyDisabled)
	assert.Equal(t, "ANY_OF", scoped.AuthorizationType)
	assert.Equal(t, []string{"read", "admin"}, scoped.AllowedScopes)

	fn := flattenApiRoute(routes[3])
	assert.Equal(t, "ORACLE_FUNCTIONS_BACKEND", fn.BackendType)
	assert.Empty(t, fn.BackendURL)
	assert.Equal(t, "AUTHENTICATION_ONLY", fn.AuthorizationType)
}

func TestOciApiRouteID(t *testing.T) {
	// Synthetic: two routes on one path that split the methods between them.
	get := ociApiRouteID("dep", ociApiRoute{Path: "/a", Methods: []string{"GET"}})
	post := ociApiRouteID("dep", ociApiRoute{Path: "/a", Methods: []string{"POST"}})
	assert.NotEqual(t, get, post)
	// Method order in the specification does not change the key.
	assert.Equal(t,
		ociApiRouteID("dep", ociApiRoute{Path: "/a", Methods: []string{"POST", "GET"}}),
		ociApiRouteID("dep", ociApiRoute{Path: "/a", Methods: []string{"GET", "POST"}}))
	assert.NotEqual(t, get, ociApiRouteID("other", ociApiRoute{Path: "/a", Methods: []string{"GET"}}))
}

func TestFlattenApiRouteDynamicBackend(t *testing.T) {
	// Synthetic: dynamic routing backend shape from the deployment specification reference.
	routes := decodeApiRoutes(t, `{"routes":[
		{"path":"/mixed","backend":{"type":"DYNAMIC_ROUTING_BACKEND",
			"selectionSource":{"type":"SINGLE","selector":"request.headers[tier]"},
			"routingBackends":[
				{"key":{"type":"ANY_OF","values":["gold"],"name":"gold"},"backend":{"type":"HTTP_BACKEND","url":"https://gold.example.com"}},
				{"key":{"type":"ANY_OF","values":["silver"],"name":"silver"},"backend":{"type":"HTTP_BACKEND","url":"https://silver.example.com","isSslVerifyDisabled":true}},
				{"key":{"type":"ANY_OF","values":["stock"],"name":"stock","isDefault":true},"backend":{"type":"STOCK_RESPONSE_BACKEND","status":404}}
			]}},
		{"path":"/verified","backend":{"type":"DYNAMIC_ROUTING_BACKEND",
			"selectionSource":{"type":"SINGLE","selector":"request.headers[tier]"},
			"routingBackends":[
				{"key":{"type":"ANY_OF","values":["gold"],"name":"gold"},"backend":{"type":"HTTP_BACKEND","url":"https://gold.example.com","isSslVerifyDisabled":false}}
			]}},
		{"path":"/stock-only","backend":{"type":"DYNAMIC_ROUTING_BACKEND",
			"selectionSource":{"type":"SINGLE","selector":"request.headers[tier]"},
			"routingBackends":[
				{"key":{"type":"ANY_OF","values":["x"],"name":"x"},"backend":{"type":"STOCK_RESPONSE_BACKEND","status":200}}
			]}}
	]}`)
	require.Len(t, routes, 3)

	mixed := flattenApiRoute(routes[0])
	assert.Equal(t, "DYNAMIC_ROUTING_BACKEND", mixed.BackendType)
	assert.Empty(t, mixed.BackendURL)
	assert.Equal(t, []string{"https://gold.example.com", "https://silver.example.com"}, mixed.BackendURLs)
	require.NotNil(t, mixed.IsSslVerifyDisabled)
	assert.True(t, *mixed.IsSslVerifyDisabled)

	verified := flattenApiRoute(routes[1])
	require.NotNil(t, verified.IsSslVerifyDisabled)
	assert.False(t, *verified.IsSslVerifyDisabled)

	stockOnly := flattenApiRoute(routes[2])
	assert.Nil(t, stockOnly.IsSslVerifyDisabled)
	assert.Empty(t, stockOnly.BackendURLs)
}

func TestApigatewayCertificateSubjectNames(t *testing.T) {
	// Measured: OCI API Gateway us-sanjose-1, list vs get, 2026-12-09.
	// ListCertificates returned "subject-names": null for a certificate whose
	// GetCertificate returned the two names below (CN and SAN, both the same
	// host).
	t.Run("listing null, detail has names", func(t *testing.T) {
		calls := 0
		got, err := apigatewayCertificateSubjectNames(nil, true, func() ([]string, error) {
			calls++
			return []string{"mqlv-gw.example.com", "mqlv-gw.example.com"}, nil
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"mqlv-gw.example.com", "mqlv-gw.example.com"}, got)
		assert.Equal(t, 1, calls)
	})

	// Synthetic: a listing that does carry the names; no target showed this.
	t.Run("listing has names, no fetch", func(t *testing.T) {
		got, err := apigatewayCertificateSubjectNames([]string{"a.example.com"}, true, func() ([]string, error) {
			t.Fatal("fetch must not run when the listing has names")
			return nil, nil
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"a.example.com"}, got)
	})

	// Synthetic: no region to call GetCertificate in; no target showed this.
	t.Run("no region, no fetch", func(t *testing.T) {
		got, err := apigatewayCertificateSubjectNames(nil, false, func() ([]string, error) {
			t.Fatal("fetch must not run without a region")
			return nil, nil
		})
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	// Synthetic: GetCertificate fails; no target showed this.
	t.Run("detail error is returned", func(t *testing.T) {
		_, err := apigatewayCertificateSubjectNames(nil, true, func() ([]string, error) {
			return nil, errors.New("denied")
		})
		assert.EqualError(t, err, "denied")
	})
}

func TestDeploymentRateLimitPerSecond(t *testing.T) {
	deployment := func(rl *apigateway.RateLimitingPolicy) *mqlOciApigatewayDeployment {
		d := &mqlOciApigatewayDeployment{}
		// Fill the lazy spec, so the accessor makes no API call.
		_, err := d.spec.get(func() (*apigateway.ApiSpecification, error) {
			return &apigateway.ApiSpecification{RequestPolicies: &apigateway.ApiSpecificationRequestPolicies{RateLimiting: rl}}, nil
		})
		require.NoError(t, err)
		return d
	}

	limited := deployment(&apigateway.RateLimitingPolicy{RateInRequestsPerSecond: new(500)})
	rate, err := limited.rateLimitPerSecond()
	require.NoError(t, err)
	assert.Equal(t, int64(500), rate)
	assert.False(t, limited.RateLimitPerSecond.IsNull())

	unlimited := deployment(nil)
	_, err = unlimited.rateLimitPerSecond()
	require.NoError(t, err)
	assert.True(t, unlimited.RateLimitPerSecond.IsNull())
}
