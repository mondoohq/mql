// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
	"go.mongodb.org/atlas-sdk/v20250312029/admin"
)

// projectConfigFlags lists every boolean field of mongodbatlas.projectConfig
// alongside the GroupSettings pointer it is read from.
var projectConfigFlags = []struct {
	field string
	set   func(s *admin.GroupSettings, v *bool)
}{
	{"isDataExplorerEnabled", func(s *admin.GroupSettings, v *bool) { s.IsDataExplorerEnabled = v }},
	{"isDataExplorerGenAIFeaturesEnabled", func(s *admin.GroupSettings, v *bool) { s.IsDataExplorerGenAIFeaturesEnabled = v }},
	{"isExtendedStorageSizesEnabled", func(s *admin.GroupSettings, v *bool) { s.IsExtendedStorageSizesEnabled = v }},
	{"isPerformanceAdvisorEnabled", func(s *admin.GroupSettings, v *bool) { s.IsPerformanceAdvisorEnabled = v }},
	{"isRealtimePerformancePanelEnabled", func(s *admin.GroupSettings, v *bool) { s.IsRealtimePerformancePanelEnabled = v }},
	{"isSchemaAdvisorEnabled", func(s *admin.GroupSettings, v *bool) { s.IsSchemaAdvisorEnabled = v }},
	{"isCollectDatabaseSpecificsStatisticsEnabled", func(s *admin.GroupSettings, v *bool) {
		s.IsCollectDatabaseSpecificsStatisticsEnabled = v
	}},
	{"isDataExplorerGenAISampleDocumentPassingEnabled", func(s *admin.GroupSettings, v *bool) {
		s.IsDataExplorerGenAISampleDocumentPassingEnabled = v
	}},
	{"isClusterAiAssistantEnabled", func(s *admin.GroupSettings, v *bool) { s.IsClusterAiAssistantEnabled = v }},
	{"isNativeRerankingEnabled", func(s *admin.GroupSettings, v *bool) { s.IsNativeRerankingEnabled = v }},
	{"isDataValidationEnabled", func(s *admin.GroupSettings, v *bool) { s.IsDataValidationEnabled = v }},
}

func TestProjectConfigFieldsID(t *testing.T) {
	got := projectConfigFields("p1", &admin.GroupSettings{})
	require.Contains(t, got, "__id")
	assert.Equal(t, "mongodbatlas.projectConfig/p1", got["__id"].Value)
}

// TestProjectConfigFieldsUnreported pins the behaviour that a flag Atlas did not
// report stays null instead of becoming a fabricated false. Reading the flags
// through the SDK's Get accessors instead of the pointer fields regresses this:
// the accessors dereference a *bool and return the zero value when it is nil, so
// an unreported flag would read as false. Because `null && null` evaluates to
// true in MQL, a fabricated false on a flag whose secure reading is false makes
// a "must be disabled" assertion pass on a project where nothing was read.
func TestProjectConfigFieldsUnreported(t *testing.T) {
	// An empty payload: the API reported none of the flags.
	got := projectConfigFields("p1", &admin.GroupSettings{})

	for _, f := range projectConfigFlags {
		t.Run(f.field, func(t *testing.T) {
			raw, ok := got[f.field]
			require.True(t, ok, "field is mapped")
			assert.Equal(t, types.Nil, raw.Type, "an unreported flag stays null, never a fabricated false")
			assert.Nil(t, raw.Value)
			assert.NotEqual(t, llx.BoolData(false), raw, "must not report false for a flag the API did not return")
		})
	}
}

func TestProjectConfigFieldsReported(t *testing.T) {
	for _, want := range []bool{false, true} {
		for _, f := range projectConfigFlags {
			t.Run(f.field, func(t *testing.T) {
				s := &admin.GroupSettings{}
				f.set(s, new(want))

				raw, ok := projectConfigFields("p1", s)[f.field]
				require.True(t, ok, "field is mapped")
				assert.Equal(t, types.Bool, raw.Type)
				assert.Equal(t, want, raw.Value, "a reported flag keeps its value")
			})
		}
	}
}

// TestProjectConfigFieldsPartial covers the mixed payload: the flags Atlas
// reported keep their values while the rest stay null. Atlas gates several of
// these settings on the cluster tier and the organization's feature flags, so a
// partial payload is the normal case, not an edge case.
func TestProjectConfigFieldsPartial(t *testing.T) {
	got := projectConfigFields("p1", &admin.GroupSettings{
		IsDataExplorerEnabled:       new(true),
		IsPerformanceAdvisorEnabled: new(false),
	})

	assert.Equal(t, true, got["isDataExplorerEnabled"].Value)
	assert.Equal(t, false, got["isPerformanceAdvisorEnabled"].Value)
	assert.Equal(t, types.Nil, got["isDataExplorerGenAIFeaturesEnabled"].Type)
	assert.Equal(t, types.Nil, got["isSchemaAdvisorEnabled"].Type)
	assert.Equal(t, types.Nil, got["isDataValidationEnabled"].Type)
}

// enableStructuredErrors turns structured errors on for one test.
func enableStructuredErrors(t *testing.T) {
	t.Helper()
	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
}

// Synthetic: status codes only; the bodies Atlas sends do not change the outcome.
func TestNullOnDenied(t *testing.T) {
	denied := []*http.Response{
		{StatusCode: http.StatusUnauthorized},
		{StatusCode: http.StatusForbidden},
	}
	notDenied := []*http.Response{
		nil,
		{StatusCode: http.StatusNotFound},
		{StatusCode: http.StatusInternalServerError},
	}

	t.Run("v13 behavior keeps the null", func(t *testing.T) {
		for _, r := range denied {
			assert.True(t, nullOnDenied(r), "status %d", r.StatusCode)
		}
		for _, r := range notDenied {
			assert.False(t, nullOnDenied(r))
		}
	})

	t.Run("structured errors report the refusal", func(t *testing.T) {
		enableStructuredErrors(t)
		for _, r := range append(denied, notDenied...) {
			assert.False(t, nullOnDenied(r), "a refusal is an error, never a null")
		}
	})
}

// Synthetic: status codes only; the bodies Atlas sends do not change the outcome.
func TestAtlasError(t *testing.T) {
	sdkErr := errors.New("atlas said no")

	assert.NoError(t, atlasError(&http.Response{StatusCode: http.StatusForbidden}, nil))

	err := atlasError(&http.Response{StatusCode: http.StatusForbidden}, sdkErr)
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.ErrorIs(t, err, sdkErr, "the SDK error stays in the chain")

	// Atlas answers 401 for a role that lacks the endpoint as well as for a
	// rejected credential, so it is left unclassified.
	for _, r := range []*http.Response{nil, {StatusCode: http.StatusUnauthorized}, {StatusCode: http.StatusNotFound}, {StatusCode: http.StatusInternalServerError}} {
		got := atlasError(r, sdkErr)
		assert.Same(t, sdkErr, got)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(got))
	}
}

// encryptionAtRestPayload is a GetEncryptionAtRest response with all three
// sections configured, including the write-only credentials a caller may echo.
// Synthetic: shaped after the EncryptionAtRest schema and examples in the
// vendored Atlas SDK's openapi/atlas-api.yaml; no Atlas project was available.
const encryptionAtRestPayload = `{
  "awsKms": {
    "enabled": true,
    "valid": true,
    "accessKeyID": "aws-access-key-id-must-not-leak",
    "secretAccessKey": "aws-secret-must-not-leak",
    "customerMasterKeyID": "1234abcd-12ab-34cd-56ef-1234567890ab",
    "region": "US_EAST_1",
    "requirePrivateNetworking": true
  },
  "azureKeyVault": {
    "enabled": true,
    "valid": false,
    "azureEnvironment": "AZURE",
    "clientID": "11111111-2222-3333-4444-555555555555",
    "keyIdentifier": "https://atlas-vault.vault.azure.net/keys/atlas-cmk/0123456789abcdef0123456789abcdef",
    "keyVaultName": "atlas-vault",
    "resourceGroupName": "atlas-rg",
    "subscriptionID": "66666666-7777-8888-9999-000000000000",
    "tenantID": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    "secret": "azure-secret-must-not-leak",
    "requirePrivateNetworking": false,
    "roleId": "32b6e34b3d91647abb20e7b1"
  },
  "googleCloudKms": {
    "enabled": true,
    "valid": true,
    "keyVersionResourceID": "projects/my-project-common-0/locations/us-east4/keyRings/my-key-ring-0/cryptoKeys/my-key-0/cryptoKeyVersions/1",
    "serviceAccountKey": "{\"private_key\":\"gcp-key-must-not-leak\"}",
    "roleId": "32b6e34b3d91647abb20e7b8"
  },
  "enabledForSearchNodes": true
}`

func TestEncryptionConfigFieldsReported(t *testing.T) {
	var e admin.EncryptionAtRest
	require.NoError(t, json.Unmarshal([]byte(encryptionAtRestPayload), &e))

	got := encryptionConfigFields("p1", &e)
	want := map[string]any{
		"__id":                                  "mongodbatlas.encryptionConfig/p1",
		"awsKmsEnabled":                         true,
		"awsKmsValid":                           true,
		"awsKmsCustomerMasterKeyId":             "1234abcd-12ab-34cd-56ef-1234567890ab",
		"awsKmsRegion":                          "US_EAST_1",
		"awsKmsRequirePrivateNetworking":        true,
		"azureKeyVaultEnabled":                  true,
		"azureKeyVaultValid":                    false,
		"azureKeyVaultKeyIdentifier":            "https://atlas-vault.vault.azure.net/keys/atlas-cmk/0123456789abcdef0123456789abcdef",
		"azureKeyVaultName":                     "atlas-vault",
		"azureKeyVaultResourceGroupName":        "atlas-rg",
		"azureKeyVaultSubscriptionId":           "66666666-7777-8888-9999-000000000000",
		"azureKeyVaultTenantId":                 "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		"azureKeyVaultEnvironment":              "AZURE",
		"azureKeyVaultRequirePrivateNetworking": false,
		"googleCloudKmsEnabled":                 true,
		"googleCloudKmsValid":                   true,
		"googleCloudKmsKeyVersionResourceId":    "projects/my-project-common-0/locations/us-east4/keyRings/my-key-ring-0/cryptoKeys/my-key-0/cryptoKeyVersions/1",
		"enabledForSearchNodes":                 true,
	}
	require.Len(t, got, len(want))
	for field, v := range want {
		require.Contains(t, got, field)
		assert.Equal(t, v, got[field].Value, field)
	}

	azure, gcp := encryptionRoleIDs(&e)
	assert.Equal(t, "32b6e34b3d91647abb20e7b1", azure)
	assert.Equal(t, "32b6e34b3d91647abb20e7b8", gcp)
}

// TestEncryptionConfigFieldsNoSecrets fails if any mapped field carries one of
// the write-only credentials from the payload.
func TestEncryptionConfigFieldsNoSecrets(t *testing.T) {
	var e admin.EncryptionAtRest
	require.NoError(t, json.Unmarshal([]byte(encryptionAtRestPayload), &e))

	for field, raw := range encryptionConfigFields("p1", &e) {
		s, ok := raw.Value.(string)
		if !ok {
			continue
		}
		for _, secret := range []string{"aws-secret-must-not-leak", "azure-secret-must-not-leak", "gcp-key-must-not-leak", "aws-access-key-id-must-not-leak", "11111111-2222-3333-4444-555555555555"} {
			assert.NotContains(t, s, secret, field)
		}
	}
}

// TestEncryptionConfigFieldsUnreported pins that a project with no customer key
// configured reports null key references and networking flags, not empty
// strings or a fabricated false.
// Synthetic: Atlas omits a section that was never configured; no project showed this.
func TestEncryptionConfigFieldsUnreported(t *testing.T) {
	var e admin.EncryptionAtRest
	require.NoError(t, json.Unmarshal([]byte(`{"awsKms":{"enabled":false},"enabledForSearchNodes":false}`), &e))

	got := encryptionConfigFields("p1", &e)
	for _, field := range []string{
		"awsKmsCustomerMasterKeyId", "awsKmsRegion", "awsKmsRequirePrivateNetworking",
		"azureKeyVaultKeyIdentifier", "azureKeyVaultName", "azureKeyVaultResourceGroupName",
		"azureKeyVaultSubscriptionId", "azureKeyVaultTenantId", "azureKeyVaultEnvironment",
		"azureKeyVaultRequirePrivateNetworking", "googleCloudKmsKeyVersionResourceId",
	} {
		require.Contains(t, got, field)
		assert.Nil(t, got[field].Value, field)
	}
	assert.Equal(t, false, got["awsKmsEnabled"].Value)

	azure, gcp := encryptionRoleIDs(&e)
	assert.Empty(t, azure)
	assert.Empty(t, gcp)
}
