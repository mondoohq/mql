// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"go.mondoo.com/mql/providers/circleci/connection"
)

// The CircleCI API records this provider maps are decoded by struct tag
// alone. A mistyped tag compiles, lints, and yields a zero value, which
// surfaces as a confident "false" or "" rather than an error. Go's
// encoding/json also matches field names case-insensitively, so a payload
// written with the wrong casing passes against a wrong tag and proves
// nothing. These tests therefore use the exact key spelling of CircleCI's
// OpenAPI document (the project settings block is snake_case, checkout keys
// are hyphenated, and webhooks are read in both spellings), and pair each
// security-relevant field with a negative case that decodes a deliberately
// wrong key and asserts the field stays null.
//
// Synthetic: every payload in this file is written from that document (read
// 2026-12-16). None is a captured response; no target was read.

func wantBool(t *testing.T, label string, got *bool, want bool) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: expected %v, got nil", label, want)
	}
	if *got != want {
		t.Fatalf("%s: expected %v, got %v", label, want, *got)
	}
}

func wantNilBool(t *testing.T, label string, got *bool) {
	t.Helper()
	if got != nil {
		t.Fatalf("%s: expected nil (key absent means never read), got %v", label, *got)
	}
}

// advancedSettingsFields is the complete set of *bool flags on
// connection.AdvancedSettings, keyed by the JSON name CircleCI returns under
// the "advanced" block of GET /project/{project-slug}/settings.
var advancedSettingsFields = []struct {
	key string
	get func(connection.AdvancedSettings) *bool
}{
	{"build_fork_prs", func(s connection.AdvancedSettings) *bool { return s.BuildForkPrs }},
	{"forks_receive_secret_env_vars", func(s connection.AdvancedSettings) *bool { return s.ForksReceiveSecretEnvVars }},
	{"build_prs_only", func(s connection.AdvancedSettings) *bool { return s.BuildPrsOnly }},
	{"write_settings_requires_admin", func(s connection.AdvancedSettings) *bool { return s.WriteSettingsRequiresAdmin }},
	{"disable_ssh", func(s connection.AdvancedSettings) *bool { return s.DisableSsh }},
	{"set_github_status", func(s connection.AdvancedSettings) *bool { return s.SetGithubStatus }},
	{"autocancel_builds", func(s connection.AdvancedSettings) *bool { return s.AutocancelBuilds }},
	{"oss", func(s connection.AdvancedSettings) *bool { return s.Oss }},
	{"setup_workflows", func(s connection.AdvancedSettings) *bool { return s.SetupWorkflows }},
}

// TestAdvancedSettingsPinsEachBooleanTag decodes a settings payload carrying
// exactly one advanced flag and asserts that only the matching Go field
// receives it. Isolating one key per subtest catches both a wrong tag (the
// field stays nil) and two fields whose tags are swapped (the wrong field
// lights up), which a payload setting every key to the same value cannot.
func TestAdvancedSettingsPinsEachBooleanTag(t *testing.T) {
	for _, tc := range advancedSettingsFields {
		t.Run(tc.key, func(t *testing.T) {
			payload := fmt.Sprintf(`{"advanced":{%q:true}}`, tc.key)

			var rec connection.ProjectSettings
			if err := json.Unmarshal([]byte(payload), &rec); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}

			wantBool(t, tc.key, tc.get(rec.Advanced), true)

			for _, other := range advancedSettingsFields {
				if other.key == tc.key {
					continue
				}
				wantNilBool(t, "sibling "+other.key, other.get(rec.Advanced))
			}
		})
	}
}

// TestAdvancedSettingsDecodesFullPayload pins every tag at once against a
// payload shaped like GET /project/{project-slug}/settings, with mixed
// values so a flag reported as disabled is distinguishable from one that was
// never returned.
func TestAdvancedSettingsDecodesFullPayload(t *testing.T) {
	const payload = `{
		"advanced": {
			"build_fork_prs": true,
			"forks_receive_secret_env_vars": false,
			"build_prs_only": true,
			"write_settings_requires_admin": false,
			"disable_ssh": true,
			"set_github_status": false,
			"autocancel_builds": true,
			"pr_only_branch_overrides": ["main", "release"]
		}
	}`

	var rec connection.ProjectSettings
	if err := json.Unmarshal([]byte(payload), &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	s := rec.Advanced

	wantBool(t, "build_fork_prs", s.BuildForkPrs, true)
	// A false here is the whole point of the pointer: it is the provider's
	// headline audit finding, and it must never be produced by an absent key.
	wantBool(t, "forks_receive_secret_env_vars", s.ForksReceiveSecretEnvVars, false)
	wantBool(t, "build_prs_only", s.BuildPrsOnly, true)
	wantBool(t, "write_settings_requires_admin", s.WriteSettingsRequiresAdmin, false)
	wantBool(t, "disable_ssh", s.DisableSsh, true)
	wantBool(t, "set_github_status", s.SetGithubStatus, false)
	wantBool(t, "autocancel_builds", s.AutocancelBuilds, true)

	want := []string{"main", "release"}
	if !reflect.DeepEqual(s.PrOnlyBranchOverrides, want) {
		t.Fatalf("pr_only_branch_overrides: expected %v, got %v", want, s.PrOnlyBranchOverrides)
	}
}

// TestAdvancedSettingsAbsentKeysStayNull is the case that makes the pointers
// worth having: a settings response that omits the flags must leave every
// field null so the accessors report null rather than a clean bill of health
// on data that was never read.
func TestAdvancedSettingsAbsentKeysStayNull(t *testing.T) {
	cases := map[string]string{
		"empty advanced block": `{"advanced":{}}`,
		"advanced key absent":  `{}`,
		"advanced is null":     `{"advanced":null}`,
	}

	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			var rec connection.ProjectSettings
			if err := json.Unmarshal([]byte(payload), &rec); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			for _, f := range advancedSettingsFields {
				wantNilBool(t, f.key, f.get(rec.Advanced))
			}
			if rec.Advanced.PrOnlyBranchOverrides != nil {
				t.Fatalf("pr_only_branch_overrides: expected nil, got %v", rec.Advanced.PrOnlyBranchOverrides)
			}
		})
	}
}

// TestAdvancedSettingsRejectsWrongKeySpelling is the negative half of the
// tag pin. camelCase is the spelling a Go author reaches for by reflex, and
// encoding/json's case-insensitive matching does not bridge the missing
// underscores, so each of these must decode to nothing. If any of them
// populates a field, the production tag is the camelCase one and every real
// response reads as null.
func TestAdvancedSettingsRejectsWrongKeySpelling(t *testing.T) {
	const payload = `{
		"advanced": {
			"buildForkPrs": true,
			"forksReceiveSecretEnvVars": true,
			"buildPrsOnly": true,
			"writeSettingsRequiresAdmin": true,
			"disableSsh": true,
			"setGithubStatus": true,
			"autocancelBuilds": true,
			"prOnlyBranchOverrides": ["main"]
		}
	}`

	var rec connection.ProjectSettings
	if err := json.Unmarshal([]byte(payload), &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, f := range advancedSettingsFields {
		wantNilBool(t, "camelCase "+f.key, f.get(rec.Advanced))
	}
	if rec.Advanced.PrOnlyBranchOverrides != nil {
		t.Fatalf("camelCase pr_only_branch_overrides leaked: %v", rec.Advanced.PrOnlyBranchOverrides)
	}
}

// TestProjectSettingsRequiresAdvancedWrapper pins the wrapper key itself. A
// wrong tag on ProjectSettings.Advanced makes every flag read null on every
// project, which looks identical to a permission problem.
func TestProjectSettingsRequiresAdvancedWrapper(t *testing.T) {
	t.Run("correct wrapper", func(t *testing.T) {
		var rec connection.ProjectSettings
		if err := json.Unmarshal([]byte(`{"advanced":{"disable_ssh":true}}`), &rec); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		wantBool(t, "disable_ssh", rec.Advanced.DisableSsh, true)
	})

	t.Run("flags at the top level are not read", func(t *testing.T) {
		var rec connection.ProjectSettings
		if err := json.Unmarshal([]byte(`{"disable_ssh":true}`), &rec); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		wantNilBool(t, "disable_ssh", rec.Advanced.DisableSsh)
	})
}

// webhookSpellings are the two ways CircleCI has spelled the webhook keys
// that carry a separator. The first is the response schema of its OpenAPI
// document, the second the request body of the same document.
var webhookSpellings = []struct {
	name          string
	verifyTLS     string
	signingSecret string
	createdAt     string
	updatedAt     string
}{
	{"underscore", "verify_tls", "signing_secret", "created_at", "updated_at"},
	{"hyphen", "verify-tls", "signing-secret", "created-at", "updated-at"},
}

// TestWebhookDecodesBothSpellings pins the webhook record. A key that is not
// read makes verifyTls null and signingSecretSet false for every webhook, so
// each spelling has to reach the field.
//
// Synthetic: key names from the webhook schemas of CircleCI's OpenAPI
// document (read 2026-12-16); no target showed this.
func TestWebhookDecodesBothSpellings(t *testing.T) {
	for _, sp := range webhookSpellings {
		t.Run(sp.name, func(t *testing.T) {
			payload := fmt.Sprintf(`{
				"id": "00000000-0000-0000-0000-000000000001",
				"name": "example-webhook",
				"url": "https://example.com/hook",
				%q: false,
				%q: "****",
				%q: "2026-01-02T03:04:05Z",
				%q: "2026-02-03T04:05:06Z",
				"events": ["workflow-completed", "job-completed"],
				"scope": {"id": "00000000-0000-0000-0000-000000000002", "type": "project"}
			}`, sp.verifyTLS, sp.signingSecret, sp.createdAt, sp.updatedAt)

			var rec connection.Webhook
			if err := json.Unmarshal([]byte(payload), &rec); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if rec.ID != "00000000-0000-0000-0000-000000000001" {
				t.Errorf("id: got %q", rec.ID)
			}
			if rec.Name != "example-webhook" {
				t.Errorf("name: got %q", rec.Name)
			}
			if rec.URL != "https://example.com/hook" {
				t.Errorf("url: got %q", rec.URL)
			}
			// A reported false is the finding; it must be distinguishable from nil.
			wantBool(t, sp.verifyTLS, rec.VerifyTLS, false)
			if rec.CreatedAt != "2026-01-02T03:04:05Z" || rec.UpdatedAt != "2026-02-03T04:05:06Z" {
				t.Errorf("timestamps: got created %q, updated %q", rec.CreatedAt, rec.UpdatedAt)
			}
			if rec.SigningSecret != "****" {
				t.Errorf("%s: got %q", sp.signingSecret, rec.SigningSecret)
			}
			if !reflect.DeepEqual(rec.Events, []string{"workflow-completed", "job-completed"}) {
				t.Errorf("events: got %v", rec.Events)
			}
			if rec.Scope.ID != "00000000-0000-0000-0000-000000000002" || rec.Scope.Type != "project" {
				t.Errorf("scope: got %+v", rec.Scope)
			}
		})
	}
}

// Synthetic: absent and null keys, and spellings CircleCI does not use; no
// target showed this.
func TestWebhookVerifyTLSAbsentStaysNull(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    *bool
	}{
		{"verify_tls true", `{"verify_tls":true}`, boolRef(true)},
		{"verify_tls false", `{"verify_tls":false}`, boolRef(false)},
		{"verify-tls true", `{"verify-tls":true}`, boolRef(true)},
		{"verify-tls false", `{"verify-tls":false}`, boolRef(false)},
		// the documented response key wins over the other spelling
		{"both, documented key wins", `{"verify_tls":false,"verify-tls":true}`, boolRef(false)},
		{"absent", `{"id":"00000000-0000-0000-0000-000000000001"}`, nil},
		{"null", `{"verify_tls":null}`, nil},
		{"verifyTls camelCase is not a key", `{"verifyTls":true}`, nil},
		{"verifytls without separator is not a key", `{"verifytls":true}`, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rec connection.Webhook
			if err := json.Unmarshal([]byte(tc.payload), &rec); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if tc.want == nil {
				wantNilBool(t, "verifyTls", rec.VerifyTLS)
				return
			}
			wantBool(t, "verifyTls", rec.VerifyTLS, *tc.want)
		})
	}
}

// TestSigningSecretSetPredicate covers the derived predicate that
// project.webhooks computes for the signingSecretSet field. CircleCI never
// returns the configured secret, so "is a secret configured" is inferred
// from whether the masked placeholder came back non-empty.
//
// Synthetic: the placeholder text is invented; no target showed this.
func TestSigningSecretSetPredicate(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    bool
	}{
		{"key absent", `{"id":"00000000-0000-0000-0000-000000000001"}`, false},
		{"explicit null", `{"signing_secret":null}`, false},
		{"empty string means no secret configured", `{"signing_secret":""}`, false},
		{"masked placeholder means a secret is configured", `{"signing_secret":"****"}`, true},
		{"hyphenated key is read too", `{"signing-secret":"****"}`, true},
		{"camelCase is not a key", `{"signingSecret":"****"}`, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rec connection.Webhook
			if err := json.Unmarshal([]byte(tc.payload), &rec); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if got := signingSecretSet(rec); got != tc.want {
				t.Fatalf("signingSecretSet: expected %v, got %v", tc.want, got)
			}
		})
	}
}

// TestCollaborationDecodes pins the organization record of
// GET /me/collaborations. Its slug addresses every project and pipeline
// lookup of the organization, and a VCS type that is not read leaves the
// slug fallback with nothing to build from.
//
// Synthetic: key names from the Collaboration schema of CircleCI's OpenAPI
// document (read 2026-12-16), whose required keys are id, vcs-type, name,
// avatar_url and slug; no target showed this.
func TestCollaborationDecodes(t *testing.T) {
	cases := []struct {
		name        string
		payload     string
		wantVcsType string
		wantSlug    string
	}{
		{
			name:        "github oauth organization",
			payload:     `{"id":"00000000-0000-0000-0000-000000000001","vcs-type":"github","name":"example-org","slug":"gh/example-org"}`,
			wantVcsType: "github",
			wantSlug:    "gh/example-org",
		},
		{
			// the slug of a GitHub App or GitLab organization carries its
			// ID, which name and VCS type cannot rebuild
			name:        "circleci organization is addressed by its id",
			payload:     `{"id":"00000000-0000-0000-0000-000000000002","vcs-type":"circleci","name":"Example Org","slug":"circleci/43G3lM5RtfFE7v5sa4nWAU"}`,
			wantVcsType: "circleci",
			wantSlug:    "circleci/43G3lM5RtfFE7v5sa4nWAU",
		},
		{
			name:        "vcs_type with an underscore is read too",
			payload:     `{"id":"00000000-0000-0000-0000-000000000003","vcs_type":"bitbucket","name":"example-org","slug":"bb/example-org"}`,
			wantVcsType: "bitbucket",
			wantSlug:    "bb/example-org",
		},
		{
			name:        "without a slug it is built from VCS type and name",
			payload:     `{"id":"00000000-0000-0000-0000-000000000004","vcs-type":"github","name":"example-org"}`,
			wantVcsType: "github",
			wantSlug:    "gh/example-org",
		},
		{
			name:        "without a slug and a VCS type there is no slug",
			payload:     `{"id":"00000000-0000-0000-0000-000000000005","name":"example-org"}`,
			wantVcsType: "",
			wantSlug:    "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rec connection.Collaboration
			if err := json.Unmarshal([]byte(tc.payload), &rec); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if rec.VcsType != tc.wantVcsType {
				t.Errorf("vcsType: expected %q, got %q", tc.wantVcsType, rec.VcsType)
			}
			if got := rec.OrgSlug(); got != tc.wantSlug {
				t.Errorf("slug: expected %q, got %q", tc.wantSlug, got)
			}
		})
	}
}

// TestCheckoutKeyDecodesHyphenatedTags pins the checkout-key record. These
// keys are hyphenated too. A wrong tag on fingerprint is the worst of them:
// the fingerprint is half of the resource's cache key, so an empty value
// collapses every key on a project onto the same __id and only one survives.
func TestCheckoutKeyDecodesHyphenatedTags(t *testing.T) {
	const payload = `{
		"public-key": "ssh-rsa xxxx",
		"type": "deploy-key",
		"fingerprint": "aa:bb:cc:dd",
		"preferred": false,
		"created-at": "2026-01-02T03:04:05Z"
	}`

	var rec connection.CheckoutKey
	if err := json.Unmarshal([]byte(payload), &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if rec.PublicKey != "ssh-rsa xxxx" {
		t.Errorf("public-key: got %q", rec.PublicKey)
	}
	if rec.Type != "deploy-key" {
		t.Errorf("type: got %q", rec.Type)
	}
	if rec.Fingerprint != "aa:bb:cc:dd" {
		t.Errorf("fingerprint: got %q", rec.Fingerprint)
	}
	wantBool(t, "preferred", rec.Preferred, false)
	if rec.CreatedAt != "2026-01-02T03:04:05Z" {
		t.Errorf("created-at: got %q", rec.CreatedAt)
	}
}

func TestCheckoutKeyRejectsWrongKeySpelling(t *testing.T) {
	// every key here is the snake_case or camelCase spelling, which is what
	// the rest of the API uses and therefore what a wrong tag would be
	const payload = `{
		"public_key": "ssh-rsa xxxx",
		"created_at": "2026-01-02T03:04:05Z",
		"finger_print": "aa:bb:cc:dd",
		"isPreferred": true
	}`

	var rec connection.CheckoutKey
	if err := json.Unmarshal([]byte(payload), &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if rec.PublicKey != "" {
		t.Errorf("public_key (underscore) must not decode, got %q", rec.PublicKey)
	}
	if rec.CreatedAt != "" {
		t.Errorf("created_at (underscore) must not decode, got %q", rec.CreatedAt)
	}
	if rec.Fingerprint != "" {
		t.Errorf("finger_print must not decode, got %q", rec.Fingerprint)
	}
	wantNilBool(t, "isPreferred", rec.Preferred)
}

func TestCheckoutKeyPreferredAbsentStaysNull(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    *bool
	}{
		{"preferred true", `{"preferred":true}`, boolRef(true)},
		{"preferred false", `{"preferred":false}`, boolRef(false)},
		{"preferred absent", `{"fingerprint":"aa:bb:cc:dd"}`, nil},
		{"preferred null", `{"preferred":null}`, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rec connection.CheckoutKey
			if err := json.Unmarshal([]byte(tc.payload), &rec); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if tc.want == nil {
				wantNilBool(t, "preferred", rec.Preferred)
				return
			}
			wantBool(t, "preferred", rec.Preferred, *tc.want)
		})
	}
}

// TestProjectEnvVarDoesNotDecodeValue pins the deliberate omission. The
// envvar endpoint returns a truncated suffix of the value, which is real
// secret material, so the record decodes the name only. The assertion walks
// every field by reflection rather than naming them, so re-adding a field
// that captures the value fails here instead of shipping the secret into a
// scan report.
func TestProjectEnvVarDoesNotDecodeValue(t *testing.T) {
	const sentinel = "xxxx"
	payload := fmt.Sprintf(`{"name":"EXAMPLE_VAR","value":%q,"truncated_value":%q}`, sentinel, sentinel)

	var rec connection.ProjectEnvVar
	if err := json.Unmarshal([]byte(payload), &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if rec.Name != "EXAMPLE_VAR" {
		t.Fatalf("name: expected EXAMPLE_VAR, got %q", rec.Name)
	}

	v := reflect.ValueOf(rec)
	typ := v.Type()
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if strings.EqualFold(field.Name, "value") {
			t.Fatalf("ProjectEnvVar must not carry a %s field: the API's value suffix is secret material", field.Name)
		}
		if got := fmt.Sprint(v.Field(i).Interface()); strings.Contains(got, sentinel) {
			t.Fatalf("field %s captured the secret value %q", field.Name, got)
		}
	}
}

func boolRef(b bool) *bool { return &b }

// The sibling fields of a checkout key are hyphenated, so the wrong spelling
// an author actually reaches for is "finger-print"; the API spells it
// "fingerprint" and the tag has to stay that way.
func TestCheckoutKeyRejectsHyphenatedFingerprint(t *testing.T) {
	var rec connection.CheckoutKey
	if err := json.Unmarshal([]byte(`{"finger-print":"aa:bb:cc:dd"}`), &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if rec.Fingerprint != "" {
		t.Fatalf("finger-print must not decode into Fingerprint, got %q", rec.Fingerprint)
	}
}

// TestOIDCClaimsDecodes pins the tags of the OIDC custom-claims response.
// Synthetic: from https://circleci.com/docs/api/v2/ (ClaimResponse schema).
func TestOIDCClaimsDecodes(t *testing.T) {
	const payload = `{"audience":["sts.amazonaws.com","example-aud"],"audience_updated_at":"2026-01-02T03:04:05Z","org_id":"9f0b6c4e-0000-4000-8000-000000000001","ttl":"1h30m","ttl_updated_at":"2026-01-02T03:04:05Z"}`
	var rec connection.OIDCClaims
	if err := json.Unmarshal([]byte(payload), &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if want := []string{"sts.amazonaws.com", "example-aud"}; !reflect.DeepEqual(rec.Audience, want) {
		t.Fatalf("audience: expected %v, got %v", want, rec.Audience)
	}
	if rec.TTL != "1h30m" {
		t.Fatalf("ttl: expected 1h30m, got %q", rec.TTL)
	}
}
