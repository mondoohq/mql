// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
)

func TestFeatureFlagEnvironmentArgs(t *testing.T) {
	// Synthetic: a production environment requiring approval, field names
	// from the SDK's Environment; no target showed this.
	e := decodeAs[datadogV2.Environment](t, `{
		"id": "44444444-4444-4444-4444-444444444444", "type": "environments",
		"attributes": {"name": "production", "is_production": true, "require_feature_flag_approval": true,
			"queries": ["env:prod"], "subject_authorization_state": "enabled",
			"subject_authorization_oidc_provider_id": "55555555-5555-5555-5555-555555555555",
			"terraform_managed": true}
	}`)
	args := featureFlagEnvironmentArgs(e)
	for field, want := range map[string]any{
		"id":                                 "44444444-4444-4444-4444-444444444444",
		"isProduction":                       true,
		"requireFeatureFlagApproval":         true,
		"subjectAuthorizationState":          "enabled",
		"subjectAuthorizationOidcProviderId": "55555555-5555-5555-5555-555555555555",
		"terraformManaged":                   true,
	} {
		if got := args[field].Value; got != want {
			t.Errorf("expected %s %v, got %v", field, want, got)
		}
	}

	// Synthetic: an environment reporting none of the optional settings. An
	// unknown approval requirement read as false would fail a correct check.
	bare := featureFlagEnvironmentArgs(decodeAs[datadogV2.Environment](t, `{"id":"66666666-6666-6666-6666-666666666666","type":"environments","attributes":{"name":"dev","subject_authorization_oidc_provider_id":null}}`))
	for _, field := range []string{"isProduction", "requireFeatureFlagApproval", "subjectAuthorizationState", "subjectAuthorizationOidcProviderId", "terraformManaged"} {
		if v := bare[field].Value; v != nil {
			t.Errorf("expected %s to be null, got %v", field, v)
		}
	}
}

func TestListFeatureFlagEnvironmentsWalksOffsets(t *testing.T) {
	size := int(featureFlagEnvironmentPageSize)
	total := size + 2
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		n := max(min(total-offset, size), 0)
		records := make([]string, 0, n)
		for i := range n {
			records = append(records, fmt.Sprintf(`{"id":"00000000-0000-0000-0000-%012d","type":"environments","attributes":{"name":"e"}}`, offset+i+1))
		}
		fmt.Fprintf(w, `{"data":[%s],"meta":{"page":{"total_count":%d}}}`, strings.Join(records, ","), total)
	}))
	defer srv.Close()

	client, ctx := testApiClient(t, srv)
	envs, _, err := listFeatureFlagEnvironments(ctx, datadogV2.NewFeatureFlagsApi(client))
	if err != nil {
		t.Fatal(err)
	}
	if len(envs) != total {
		t.Fatalf("expected %d environments, got %d", total, len(envs))
	}
}
