// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/pem"
	"errors"
	"testing"

	"cloud.google.com/go/dialogflow/cx/apiv3/cxpb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"google.golang.org/api/iterator"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestDialogflowCxEndpoint(t *testing.T) {
	// Synthetic: the global location uses the global endpoint, every region its regional one.
	ep, err := dialogflowCxEndpoint("global")
	require.NoError(t, err)
	assert.Equal(t, "dialogflow.googleapis.com:443", ep)
	ep, err = dialogflowCxEndpoint("europe-west1")
	require.NoError(t, err)
	assert.Equal(t, "europe-west1-dialogflow.googleapis.com:443", ep)

	// Synthetic: anything that is not global or a region never reaches a host name.
	for _, bad := range []string{"", "evil.com/", "us-central1.attacker.example", "us-central1:443", "US-CENTRAL1", "../global", "us-central1 "} {
		_, err := dialogflowCxEndpoint(bad)
		assert.Error(t, err, bad)
	}
}

func TestDialogflowCxOwnName(t *testing.T) {
	number := func() string { return "123456" }

	// Synthetic: a name in the scanned project passes unchanged.
	name, ok := dialogflowCxOwnName("projects/p1/locations/us-central1/inspectTemplates/t", "p1", number)
	assert.True(t, ok)
	assert.Equal(t, "projects/p1/locations/us-central1/inspectTemplates/t", name)

	// Synthetic: the scanned project's number is rewritten to its ID.
	name, ok = dialogflowCxOwnName("projects/123456/secrets/s/versions/1", "p1", number)
	assert.True(t, ok)
	assert.Equal(t, "projects/p1/secrets/s/versions/1", name)

	// Synthetic: another project, by ID or by number, is refused.
	_, ok = dialogflowCxOwnName("projects/other/secrets/s/versions/1", "p1", number)
	assert.False(t, ok)
	_, ok = dialogflowCxOwnName("projects/999/secrets/s/versions/1", "p1", number)
	assert.False(t, ok)

	// Synthetic: an organization-scoped name is not the project's.
	_, ok = dialogflowCxOwnName("organizations/1/locations/global/inspectTemplates/t", "p1", number)
	assert.False(t, ok)

	// Synthetic: a location that is not global or a region is refused.
	_, ok = dialogflowCxOwnName("projects/p1/locations/evil.example/inspectTemplates/t", "p1", number)
	assert.False(t, ok)

	// Synthetic: empty names and a bare project are refused.
	_, ok = dialogflowCxOwnName("", "p1", number)
	assert.False(t, ok)
	_, ok = dialogflowCxOwnName("projects/p1", "p1", number)
	assert.False(t, ok)
}

func TestDialogflowCxOwnSecret(t *testing.T) {
	number := func() string { return "123456" }

	// Synthetic: a regional secret version of the scanned project, referenced by number.
	ref := dialogflowCxOwnSecret("projects/123456/locations/europe-west1/secrets/s/versions/latest", "p1", number)
	assert.Equal(t, secretVersionRef{project: "p1", location: "europe-west1", secret: "s", version: "latest"}, ref)

	// Synthetic: a secret of another project resolves to nothing.
	assert.Equal(t, secretVersionRef{}, dialogflowCxOwnSecret("projects/other/secrets/s/versions/1", "p1", number))

	// Synthetic: a name that is not a secret version resolves to nothing.
	assert.Equal(t, secretVersionRef{}, dialogflowCxOwnSecret("projects/p1/secrets/s", "p1", number))
}

func TestDialogflowCxLocationsOrDefault(t *testing.T) {
	// Synthetic: listed locations are de-duplicated and sorted, empty and malformed IDs dropped.
	assert.Equal(t, []string{"global", "us-central1"}, dialogflowCxLocationsOrDefault([]string{"us-central1", "", "global", "evil.example/", "us-central1"}))
	// Synthetic: nothing listed falls back to the built-in list.
	assert.Equal(t, dialogflowCxLocations, dialogflowCxLocationsOrDefault(nil))
	assert.Equal(t, dialogflowCxLocations, dialogflowCxLocationsOrDefault([]string{""}))
}

func TestSameDialogflowCxName(t *testing.T) {
	number := func() string { return "123456" }
	// Synthetic: a reference by project number matches the listed name by project ID.
	assert.True(t, sameDialogflowCxName(
		"projects/123456/locations/global/securitySettings/s1",
		"projects/my-proj/locations/global/securitySettings/s1", "my-proj", number))
	// Synthetic: the number of another project does not match.
	assert.False(t, sameDialogflowCxName(
		"projects/999/locations/global/securitySettings/s1",
		"projects/my-proj/locations/global/securitySettings/s1", "my-proj", number))
	// Synthetic: a different resource in the same project does not match.
	assert.False(t, sameDialogflowCxName(
		"projects/my-proj/locations/global/agents/a/flows/f1",
		"projects/my-proj/locations/global/agents/a/flows/f2", "my-proj", number))
	// Synthetic: an empty reference matches nothing, not even another empty one.
	assert.False(t, sameDialogflowCxName("", "", "my-proj", number))
	// Synthetic: the number is not looked up for names that carry an ID.
	assert.True(t, sameDialogflowCxName("projects/p/locations/l/agents/a", "projects/p/locations/l/agents/a", "p", func() string {
		t.Fatal("project number read for a name without a number")
		return ""
	}))
}

func TestDerCertificatesToPem(t *testing.T) {
	// Synthetic: arbitrary bytes stand in for a DER certificate; the PEM must round-trip them.
	der := []byte{0x30, 0x82, 0x01, 0x0a}
	pems := derCertificatesToPem([][]byte{der, nil, {}})
	require.Len(t, pems, 1)
	block, rest := pem.Decode([]byte(pems[0]))
	require.NotNil(t, block)
	assert.Empty(t, rest)
	assert.Equal(t, "CERTIFICATE", block.Type)
	assert.Equal(t, der, block.Bytes)
}

type fakeDialogflowCxIterator struct {
	items []string
	err   error
}

func (f *fakeDialogflowCxIterator) Next() (string, error) {
	if len(f.items) > 0 {
		item := f.items[0]
		f.items = f.items[1:]
		return item, nil
	}
	if f.err != nil {
		return "", f.err
	}
	return "", iterator.Done
}

func TestCollectDialogflowCxPages(t *testing.T) {
	// Synthetic: every item up to Done is collected.
	got, err := collectDialogflowCxPages((&fakeDialogflowCxIterator{items: []string{"a", "b"}}).Next)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b"}, got)

	// Synthetic: an error mid-listing fails the listing rather than returning a short list.
	got, err = collectDialogflowCxPages((&fakeDialogflowCxIterator{items: []string{"a"}, err: errors.New("boom")}).Next)
	assert.Error(t, err)
	assert.Nil(t, got)
}

func TestDialogflowCxListError(t *testing.T) {
	// Synthetic: a parent the call does not apply to reads as empty.
	res, err := dialogflowCxListError(status.Error(codes.NotFound, "no such agent"), "flows", "dialogflow.flows.list")
	require.NoError(t, err)
	assert.Equal(t, []any{}, res)

	// Synthetic: any other failure is returned.
	_, err = dialogflowCxListError(status.Error(codes.Internal, "boom"), "flows", "dialogflow.flows.list")
	assert.Error(t, err)

	// Synthetic: a refusal is never read as an empty list once structured errors are on.
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	_, err = dialogflowCxListError(status.Error(codes.PermissionDenied, "denied"), "flows", "dialogflow.flows.list")
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden))
}

func newTestDialogflowCxService(locations []string) *mqlGcpProjectDialogflowCxService {
	svc := &mqlGcpProjectDialogflowCxService{}
	svc.locationsOnce.Do(func() { svc.locations = locations })
	return svc
}

func TestDialogflowCxAcrossLocations(t *testing.T) {
	// Synthetic: a failing location is skipped and the others are still reported.
	svc := newTestDialogflowCxService([]string{"global", "us-central1", "europe-west1"})
	got, err := svc.acrossLocations("agents", func(l string) ([]any, error) {
		if l == "us-central1" {
			return nil, status.Error(codes.PermissionDenied, "denied")
		}
		if l == "europe-west1" {
			return nil, status.Error(codes.InvalidArgument, "location not supported")
		}
		return []any{l}, nil
	})
	require.NoError(t, err)
	assert.Equal(t, []any{"global"}, got)

	// Synthetic: every location refuses, so the refusal is returned rather than an empty list.
	_, err = svc.acrossLocations("agents", func(string) ([]any, error) {
		return nil, status.Error(codes.PermissionDenied, "denied")
	})
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// Synthetic: locations that do not offer the API are not failures.
	got, err = svc.acrossLocations("agents", func(string) ([]any, error) {
		return nil, status.Error(codes.NotFound, "not here")
	})
	require.NoError(t, err)
	assert.Equal(t, []any{}, got)
}

func TestDialogflowCxStackdriverLogging(t *testing.T) {
	// Synthetic: logging settings enable Cloud Logging.
	assert.True(t, dialogflowCxStackdriverLogging(&cxpb.Agent{AdvancedSettings: &cxpb.AdvancedSettings{
		LoggingSettings: &cxpb.AdvancedSettings_LoggingSettings{EnableStackdriverLogging: true},
	}}))
	// Synthetic: an older agent carrying only the deprecated flag still counts.
	assert.True(t, dialogflowCxStackdriverLogging(&cxpb.Agent{EnableStackdriverLogging: true})) //nolint:staticcheck
	// Synthetic: neither set.
	assert.False(t, dialogflowCxStackdriverLogging(&cxpb.Agent{}))
}

func TestDialogflowCxGitOf(t *testing.T) {
	// Synthetic: no Git integration.
	git := dialogflowCxGitOf(&cxpb.Agent{})
	assert.Equal(t, "", git.provider)
	assert.Equal(t, []any{}, git.branches)

	// Synthetic: GitHub integration is reported without its access token.
	git = dialogflowCxGitOf(&cxpb.Agent{GitIntegrationSettings: &cxpb.Agent_GitIntegrationSettings{
		GitSettings: &cxpb.Agent_GitIntegrationSettings_GithubSettings_{GithubSettings: &cxpb.Agent_GitIntegrationSettings_GithubSettings{
			RepositoryUri:  "https://github.com/example/agent",
			TrackingBranch: "main",
			Branches:       []string{"main", "dev"},
			AccessToken:    "ghp_secret",
		}},
	}})
	assert.Equal(t, "github", git.provider)
	assert.Equal(t, "https://github.com/example/agent", git.repositoryUri)
	assert.Equal(t, "main", git.trackingBranch)
	assert.Equal(t, []any{"main", "dev"}, git.branches)
	assert.NotContains(t, []string{git.provider, git.repositoryUri, git.trackingBranch}, "ghp_secret")
}

func TestDialogflowCxPersonalizationKeys(t *testing.T) {
	// Synthetic: only the sorted keys are read, never the values.
	md, err := structpb.NewStruct(map[string]any{"tier": "gold", "accountId": "12345"})
	require.NoError(t, err)
	keys := dialogflowCxPersonalizationKeys(&cxpb.Agent{PersonalizationSettings: &cxpb.Agent_PersonalizationSettings{DefaultEndUserMetadata: md}})
	assert.Equal(t, []any{"accountId", "tier"}, keys)
	// Synthetic: no personalization settings.
	assert.Equal(t, []any{}, dialogflowCxPersonalizationKeys(&cxpb.Agent{}))
}

func TestDialogflowCxGenerativePostureOf(t *testing.T) {
	// Synthetic: no generative settings read as nothing configured.
	p := dialogflowCxGenerativePostureOf(nil)
	assert.False(t, p.promptSecurityEnabled)
	assert.Equal(t, []any{}, p.bannedPhrases)
	assert.Equal(t, "", p.bannedPhraseMatchStrategy)
	assert.Equal(t, map[string]any{}, p.raiFilterLevels)

	// Synthetic: every safety and model setting is read.
	p = dialogflowCxGenerativePostureOf(&cxpb.GenerativeSettings{
		GenerativeSafetySettings: &cxpb.SafetySettings{
			DefaultBannedPhraseMatchStrategy: cxpb.SafetySettings_WORD_MATCH,
			BannedPhrases:                    []*cxpb.SafetySettings_Phrase{{Text: "internal only", LanguageCode: "en"}},
			PromptSecuritySettings:           &cxpb.SafetySettings_PromptSecuritySettings{EnablePromptSecurity: true},
			RaiSettings: &cxpb.SafetySettings_RaiSettings{CategoryFilters: []*cxpb.SafetySettings_RaiSettings_CategoryFilter{
				{Category: cxpb.SafetySettings_RaiSettings_HATE_SPEECH, FilterLevel: cxpb.SafetySettings_RaiSettings_BLOCK_MOST},
				{Category: cxpb.SafetySettings_RaiSettings_DANGEROUS_CONTENT, FilterLevel: cxpb.SafetySettings_RaiSettings_BLOCK_NONE},
				{Category: cxpb.SafetySettings_RaiSettings_SAFETY_CATEGORY_UNSPECIFIED, FilterLevel: cxpb.SafetySettings_RaiSettings_BLOCK_FEW},
			}},
		},
		LlmModelSettings:           &cxpb.LlmModelSettings{Model: "gemini-2.0-flash-001"},
		KnowledgeConnectorSettings: &cxpb.GenerativeSettings_KnowledgeConnectorSettings{DisableDataStoreFallback: true},
	})
	assert.True(t, p.promptSecurityEnabled)
	assert.Equal(t, []any{"internal only"}, p.bannedPhrases)
	assert.Equal(t, "WORD_MATCH", p.bannedPhraseMatchStrategy)
	assert.Equal(t, map[string]any{"HATE_SPEECH": "BLOCK_MOST", "DANGEROUS_CONTENT": "BLOCK_NONE"}, p.raiFilterLevels)
	assert.Equal(t, "gemini-2.0-flash-001", p.generativeModel)
	assert.True(t, p.dataStoreFallbackDisabled)
}

func TestDialogflowCxRetentionOf(t *testing.T) {
	// Synthetic: a retention window of 0 days is a set value, not absent.
	days, strategy := dialogflowCxRetentionOf(&cxpb.SecuritySettings{DataRetention: &cxpb.SecuritySettings_RetentionWindowDays{RetentionWindowDays: 0}})
	require.NotNil(t, days)
	assert.Equal(t, int64(0), *days)
	assert.Equal(t, "", strategy)

	// Synthetic: a retention strategy leaves the window null.
	days, strategy = dialogflowCxRetentionOf(&cxpb.SecuritySettings{DataRetention: &cxpb.SecuritySettings_RetentionStrategy_{
		RetentionStrategy: cxpb.SecuritySettings_REMOVE_AFTER_CONVERSATION,
	}})
	assert.Nil(t, days)
	assert.Equal(t, "REMOVE_AFTER_CONVERSATION", strategy)

	// Synthetic: neither set.
	days, strategy = dialogflowCxRetentionOf(&cxpb.SecuritySettings{})
	assert.Nil(t, days)
	assert.Equal(t, "", strategy)
}

func TestDialogflowCxWebhookOf(t *testing.T) {
	// Synthetic: basic auth with a password stored in the webhook.
	p := dialogflowCxWebhookOf(&cxpb.Webhook{Webhook: &cxpb.Webhook_GenericWebService_{GenericWebService: &cxpb.Webhook_GenericWebService{
		Uri:            "https://hooks.example.com/df",
		Username:       "bot",             //nolint:staticcheck
		Password:       "synthetic-value", //nolint:staticcheck
		RequestHeaders: map[string]string{"X-Api-Key": "abc", "Accept": "json"},
		WebhookType:    cxpb.Webhook_GenericWebService_FLEXIBLE,
		HttpMethod:     cxpb.Webhook_GenericWebService_POST,
	}}})
	assert.Equal(t, "https://hooks.example.com/df", p.url)
	assert.True(t, p.basicAuthConfigured)
	assert.True(t, p.inlineCredential)
	assert.Empty(t, p.secretVersions)
	assert.Equal(t, []string{"Accept", "X-Api-Key"}, p.requestHeaderNames)
	assert.Equal(t, "FLEXIBLE", p.webhookType)
	assert.Equal(t, "POST", p.httpMethod)
	assert.Equal(t, "", p.serviceAgentAuth)

	// Synthetic: the API leaves the password out of a read; a username without a secret version is still inline.
	p = dialogflowCxWebhookOf(&cxpb.Webhook{Webhook: &cxpb.Webhook_GenericWebService_{GenericWebService: &cxpb.Webhook_GenericWebService{
		Uri: "https://hooks.example.com/df", Username: "bot", //nolint:staticcheck
	}}})
	assert.True(t, p.inlineCredential)

	// Synthetic: credentials and secret headers in Secret Manager, reached through Service Directory.
	p = dialogflowCxWebhookOf(&cxpb.Webhook{Webhook: &cxpb.Webhook_ServiceDirectory{ServiceDirectory: &cxpb.Webhook_ServiceDirectoryConfig{
		Service: "projects/p/locations/us-central1/namespaces/n/services/s",
		GenericWebService: &cxpb.Webhook_GenericWebService{
			Uri:                              "https://10.0.0.5/df",
			SecretVersionForUsernamePassword: "projects/p/secrets/basic/versions/1",
			OauthConfig: &cxpb.Webhook_GenericWebService_OAuthConfig{
				ClientId:                     "client",
				TokenEndpoint:                "https://auth.example.com/token",
				Scopes:                       []string{"read"},
				SecretVersionForClientSecret: "projects/p/secrets/oauth/versions/2",
			},
			SecretVersionsForRequestHeaders: map[string]*cxpb.Webhook_GenericWebService_SecretVersionHeaderValue{
				"Authorization": {SecretVersion: "projects/p/secrets/hdr/versions/latest"},
			},
			ServiceAgentAuth:         cxpb.Webhook_GenericWebService_ID_TOKEN,
			ServiceAccountAuthConfig: &cxpb.Webhook_GenericWebService_ServiceAccountAuthConfig{ServiceAccount: "hook@p.iam.gserviceaccount.com"},
		},
	}}})
	assert.Equal(t, "projects/p/locations/us-central1/namespaces/n/services/s", p.serviceDirectoryService)
	assert.Equal(t, "https://10.0.0.5/df", p.url)
	assert.True(t, p.basicAuthConfigured)
	assert.False(t, p.inlineCredential)
	assert.Equal(t, []string{
		"projects/p/secrets/basic/versions/1",
		"projects/p/secrets/oauth/versions/2",
		"projects/p/secrets/hdr/versions/latest",
	}, p.secretVersions)
	assert.Equal(t, []string{"Authorization"}, p.secretHeaderNames)
	assert.Empty(t, p.requestHeaderNames)
	assert.Equal(t, "client", p.oauthClientId)
	assert.Equal(t, "https://auth.example.com/token", p.oauthTokenEndpoint)
	assert.Equal(t, []string{"read"}, p.oauthScopes)
	assert.Equal(t, "ID_TOKEN", p.serviceAgentAuth)
	assert.Equal(t, "hook@p.iam.gserviceaccount.com", p.serviceAccount)

	// Synthetic: OAuth with the client secret in the webhook.
	p = dialogflowCxWebhookOf(&cxpb.Webhook{Webhook: &cxpb.Webhook_GenericWebService_{GenericWebService: &cxpb.Webhook_GenericWebService{
		OauthConfig: &cxpb.Webhook_GenericWebService_OAuthConfig{ClientId: "client"},
	}}})
	assert.False(t, p.basicAuthConfigured)
	assert.True(t, p.inlineCredential)

	// Synthetic: an unauthenticated webhook with a custom CA.
	p = dialogflowCxWebhookOf(&cxpb.Webhook{Timeout: durationpb.New(0), Webhook: &cxpb.Webhook_GenericWebService_{GenericWebService: &cxpb.Webhook_GenericWebService{
		Uri: "https://hooks.example.com", AllowedCaCerts: [][]byte{{0x30, 0x01}},
	}}})
	assert.False(t, p.basicAuthConfigured)
	assert.False(t, p.inlineCredential)
	assert.Len(t, p.caCertificates, 1)
}

func TestDialogflowCxLoggingOverride(t *testing.T) {
	// Synthetic: no override reads as null for both settings.
	s, i := dialogflowCxLoggingOverride(&cxpb.Flow{})
	assert.Nil(t, s)
	assert.Nil(t, i)

	// Synthetic: an override that turns logging off is false, not null.
	s, i = dialogflowCxLoggingOverride(&cxpb.Flow{AdvancedSettings: &cxpb.AdvancedSettings{
		LoggingSettings: &cxpb.AdvancedSettings_LoggingSettings{EnableInteractionLogging: true},
	}})
	require.NotNil(t, s)
	require.NotNil(t, i)
	assert.False(t, *s)
	assert.True(t, *i)
}

func TestDialogflowCxToolOf(t *testing.T) {
	openApi := func(auth *cxpb.Tool_Authentication) *cxpb.Tool {
		return &cxpb.Tool{Specification: &cxpb.Tool_OpenApiSpec{OpenApiSpec: &cxpb.Tool_OpenApiTool{
			Authentication:         auth,
			ServiceDirectoryConfig: &cxpb.Tool_ServiceDirectoryConfig{Service: "projects/p/locations/l/namespaces/n/services/s"},
			TlsConfig:              &cxpb.Tool_TLSConfig{CaCerts: []*cxpb.Tool_TLSConfig_CACert{{DisplayName: "ca", Cert: []byte{0x30, 0x01}}}},
		}}}
	}

	// Synthetic: an API key stored in the tool.
	p := dialogflowCxToolOf(openApi(&cxpb.Tool_Authentication{AuthConfig: &cxpb.Tool_Authentication_ApiKeyConfig_{ApiKeyConfig: &cxpb.Tool_Authentication_ApiKeyConfig{
		KeyName: "key", ApiKey: "sk-secret", RequestLocation: cxpb.Tool_Authentication_QUERY_STRING,
	}}}))
	assert.Equal(t, "openApi", p.specType)
	assert.Equal(t, "API_KEY", p.authType)
	assert.Equal(t, "key", p.apiKeyName)
	assert.Equal(t, "QUERY_STRING", p.apiKeyRequestLocation)
	assert.True(t, p.inlineCredential)
	assert.Equal(t, "projects/p/locations/l/namespaces/n/services/s", p.serviceDirectoryService)
	assert.Len(t, p.caCertificates, 1)

	// Synthetic: an API key in Secret Manager.
	p = dialogflowCxToolOf(openApi(&cxpb.Tool_Authentication{AuthConfig: &cxpb.Tool_Authentication_ApiKeyConfig_{ApiKeyConfig: &cxpb.Tool_Authentication_ApiKeyConfig{
		KeyName: "key", SecretVersionForApiKey: "projects/p/secrets/k/versions/1",
	}}}))
	assert.False(t, p.inlineCredential)
	assert.Equal(t, "projects/p/secrets/k/versions/1", p.secretVersion)

	// Synthetic: OAuth client credentials with the secret in Secret Manager.
	p = dialogflowCxToolOf(openApi(&cxpb.Tool_Authentication{AuthConfig: &cxpb.Tool_Authentication_OauthConfig{OauthConfig: &cxpb.Tool_Authentication_OAuthConfig{
		OauthGrantType: cxpb.Tool_Authentication_OAuthConfig_CLIENT_CREDENTIAL, ClientId: "c", TokenEndpoint: "https://t", Scopes: []string{"s"},
		SecretVersionForClientSecret: "projects/p/secrets/o/versions/1",
	}}}))
	assert.Equal(t, "OAUTH", p.authType)
	assert.Equal(t, "CLIENT_CREDENTIAL", p.oauthGrantType)
	assert.Equal(t, "c", p.oauthClientId)
	assert.False(t, p.inlineCredential)

	// Synthetic: a bearer token taken from a session parameter is not stored.
	p = dialogflowCxToolOf(openApi(&cxpb.Tool_Authentication{AuthConfig: &cxpb.Tool_Authentication_BearerTokenConfig_{BearerTokenConfig: &cxpb.Tool_Authentication_BearerTokenConfig{
		Token: "$session.params.token",
	}}}))
	assert.Equal(t, "BEARER_TOKEN", p.authType)
	assert.False(t, p.inlineCredential)

	// Synthetic: a literal bearer token is stored in the tool.
	p = dialogflowCxToolOf(openApi(&cxpb.Tool_Authentication{AuthConfig: &cxpb.Tool_Authentication_BearerTokenConfig_{BearerTokenConfig: &cxpb.Tool_Authentication_BearerTokenConfig{
		Token: "abc",
	}}}))
	assert.True(t, p.inlineCredential)

	// Synthetic: service agent and service account authentication.
	p = dialogflowCxToolOf(openApi(&cxpb.Tool_Authentication{AuthConfig: &cxpb.Tool_Authentication_ServiceAgentAuthConfig_{ServiceAgentAuthConfig: &cxpb.Tool_Authentication_ServiceAgentAuthConfig{
		ServiceAgentAuth: cxpb.Tool_Authentication_ServiceAgentAuthConfig_ACCESS_TOKEN,
	}}}))
	assert.Equal(t, "SERVICE_AGENT", p.authType)
	assert.Equal(t, "ACCESS_TOKEN", p.serviceAgentAuth)
	p = dialogflowCxToolOf(openApi(&cxpb.Tool_Authentication{AuthConfig: &cxpb.Tool_Authentication_ServiceAccountAuthConfig_{ServiceAccountAuthConfig: &cxpb.Tool_Authentication_ServiceAccountAuthConfig{
		ServiceAccount: "tool@p.iam.gserviceaccount.com",
	}}}))
	assert.Equal(t, "SERVICE_ACCOUNT", p.authType)
	assert.Equal(t, "tool@p.iam.gserviceaccount.com", p.serviceAccount)
	assert.False(t, p.inlineCredential)

	// Synthetic: an unauthenticated OpenAPI tool.
	p = dialogflowCxToolOf(openApi(nil))
	assert.Equal(t, "", p.authType)
	assert.False(t, p.inlineCredential)

	// Synthetic: a data store tool names its data stores.
	p = dialogflowCxToolOf(&cxpb.Tool{Specification: &cxpb.Tool_DataStoreSpec{DataStoreSpec: &cxpb.Tool_DataStoreTool{
		DataStoreConnections: []*cxpb.DataStoreConnection{
			{DataStore: "projects/p/locations/global/collections/default_collection/dataStores/ds1"},
			{DataStore: ""},
		},
	}}})
	assert.Equal(t, "dataStore", p.specType)
	assert.Equal(t, []string{"projects/p/locations/global/collections/default_collection/dataStores/ds1"}, p.dataStores)
	assert.Empty(t, p.caCertificates)

	// Synthetic: a function tool.
	assert.Equal(t, "function", dialogflowCxToolOf(&cxpb.Tool{Specification: &cxpb.Tool_FunctionSpec{FunctionSpec: &cxpb.Tool_FunctionTool{}}}).specType)
}
