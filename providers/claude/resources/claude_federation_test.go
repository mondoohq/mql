// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServiceAccountArgs(t *testing.T) {
	var sa anthropic.BetaServiceAccount
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "svac_0000",
		"type": "service_account",
		"name": "ci-deployer",
		"description": "runs deployments",
		"organization_role": "admin",
		"created_at": "2026-03-01T10:00:00Z",
		"updated_at": "2026-04-01T10:00:00Z",
		"created_by_actor_id": "user_0001"
	}`), &sa))

	args := serviceAccountArgs(sa)
	assert.Equal(t, "svac_0000", args["id"].Value)
	assert.Equal(t, "ci-deployer", args["name"].Value)
	// An admin service account administers the organization with no person
	// involved, so this value is the point of the resource.
	assert.Equal(t, "admin", args["organizationRole"].Value)
	assert.Equal(t, "user_0001", args["createdByActorId"].Value)
}

// A live service account has no archive timestamp and no archiving actor.
// Reporting the zero time would date the archival to year 1, making every
// active account look long retired.
func TestServiceAccountArgsActiveAccountReadsNull(t *testing.T) {
	var sa anthropic.BetaServiceAccount
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "svac_0001",
		"type": "service_account",
		"name": "live",
		"organization_role": "developer",
		"created_at": "2026-03-01T10:00:00Z",
		"created_by_actor_id": "user_0001"
	}`), &sa))

	args := serviceAccountArgs(sa)
	assert.Nil(t, args["archivedAt"].Value)
	assert.Nil(t, args["archivedByActorId"].Value)
	assert.Nil(t, args["updatedByActorId"].Value)
}

// Synthetic: poll_status shaped after the SDK's BetaFederationIssuerPollStatus
// (consecutive_failures, last_fetched_at, next_poll_at); no live issuer measured.
func TestFederationIssuerArgs(t *testing.T) {
	var iss anthropic.BetaFederationIssuer
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "fediss_0000",
		"type": "federation_issuer",
		"name": "github-actions",
		"issuer_url": "https://token.actions.githubusercontent.com",
		"check_jti": true,
		"max_jwt_lifetime_seconds": 900,
		"created_at": "2026-03-01T10:00:00Z",
		"created_by_actor_id": "user_0001",
		"poll_status": {"consecutive_failures": 2, "last_fetched_at": "2026-03-02T08:00:00Z", "next_poll_at": "2026-03-02T09:00:00Z"}
	}`), &iss))

	args, err := federationIssuerArgs(iss)
	require.NoError(t, err)

	assert.Equal(t, "https://token.actions.githubusercontent.com", args["issuerUrl"].Value,
		"the issuer URL names whose tokens are trusted and is the whole trust decision")
	assert.Equal(t, true, args["checkJti"].Value)
	assert.Equal(t, int64(900), args["maxJwtLifetimeSeconds"].Value)
	assert.Nil(t, args["jwksPollingDisabledAt"].Value)

	poll, ok := args["pollStatus"].Value.(map[string]any)
	require.True(t, ok)
	assert.Equal(t, float64(2), poll["consecutive_failures"])
	assert.Equal(t, "2026-03-02T08:00:00Z", poll["last_fetched_at"])
	assert.Equal(t, "2026-03-02T09:00:00Z", poll["next_poll_at"])

	assert.Equal(t, int64(2), args["pollConsecutiveFailures"].Value)
	assert.Equal(t, time.Date(2026, 3, 2, 8, 0, 0, 0, time.UTC), *args["pollLastFetchedAt"].Value.(*time.Time))
	assert.Equal(t, time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC), *args["pollNextAt"].Value.(*time.Time))
}

// Synthetic: a paused poller (next_poll_at null) that has never failed; no
// live issuer measured. Zero failures is a reported value and must stay
// distinct from an absent poll status.
func TestFederationIssuerArgsPausedPolling(t *testing.T) {
	var iss anthropic.BetaFederationIssuer
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "fediss_0002",
		"type": "federation_issuer",
		"name": "paused",
		"issuer_url": "https://issuer.example.com",
		"created_at": "2026-03-01T10:00:00Z",
		"created_by_actor_id": "user_0001",
		"poll_status": {"consecutive_failures": 0, "last_fetched_at": "2026-03-02T08:00:00Z", "next_poll_at": null}
	}`), &iss))

	args, err := federationIssuerArgs(iss)
	require.NoError(t, err)
	assert.Equal(t, int64(0), args["pollConsecutiveFailures"].Value)
	assert.NotNil(t, args["pollLastFetchedAt"].Value)
	assert.Nil(t, args["pollNextAt"].Value)
}

// An issuer whose nested objects the API omitted must read as null rather than
// as an empty object, so "we did not get a poll status" stays distinct from
// "the poll status came back empty".
func TestFederationIssuerArgsAbsentNestedObjectsReadNull(t *testing.T) {
	var iss anthropic.BetaFederationIssuer
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "fediss_0001",
		"type": "federation_issuer",
		"name": "minimal",
		"issuer_url": "https://issuer.example.com",
		"created_at": "2026-03-01T10:00:00Z",
		"created_by_actor_id": "user_0001"
	}`), &iss))

	args, err := federationIssuerArgs(iss)
	require.NoError(t, err)
	assert.Nil(t, args["pollStatus"].Value)
	assert.Nil(t, args["jwks"].Value)
	assert.Nil(t, args["pollConsecutiveFailures"].Value)
	assert.Nil(t, args["pollLastFetchedAt"].Value)
	assert.Nil(t, args["pollNextAt"].Value)
}

// Synthetic: inline JWKS shaped after RFC 7517 and the SDK's BetaJWKSInline,
// with a custom CA on a discovery issuer; no live issuer measured.
func TestFederationIssuerJWKSUnionCarriesCAAndKeys(t *testing.T) {
	var discovery anthropic.BetaFederationIssuer
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "fediss_0003",
		"jwks": {"type": "discovery", "ca_cert_pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}
	}`), &discovery))
	assert.Contains(t, discovery.JWKS.CACertPEM, "BEGIN CERTIFICATE")
	assert.Empty(t, discovery.JWKS.Keys)

	var inline anthropic.BetaFederationIssuer
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "fediss_0004",
		"jwks": {"type": "inline", "keys": [{"kty": "EC", "crv": "P-256", "kid": "k1"}]}
	}`), &inline))
	assert.Empty(t, inline.JWKS.CACertPEM)
	require.Len(t, inline.JWKS.Keys, 1)
	assert.Equal(t, "k1", inline.JWKS.Keys[0]["kid"])
}

// Synthetic: JWK members per RFC 7517 and RFC 7518; no live issuer measured.
func TestJwkArgs(t *testing.T) {
	args := jwkArgs(map[string]any{
		"kty": "EC", "crv": "P-384", "kid": "key-1", "alg": "ES384", "use": "sig",
		"x": "AAAA", "y": "AAAA",
	})
	assert.Equal(t, "key-1", args["keyId"].Value)
	assert.Equal(t, "EC", args["keyType"].Value)
	assert.Equal(t, "ES384", args["algorithm"].Value)
	assert.Equal(t, "sig", args["publicKeyUse"].Value)
	assert.Equal(t, "P-384", args["curve"].Value)
	assert.Equal(t, int64(384), args["keySize"].Value)

	// A key that names neither kid, alg, use nor crv reads null for each.
	bare := jwkArgs(map[string]any{"kty": "RSA", "kid": "", "alg": 5})
	assert.Equal(t, "RSA", bare["keyType"].Value)
	assert.Nil(t, bare["keyId"].Value)
	assert.Nil(t, bare["algorithm"].Value)
	assert.Nil(t, bare["publicKeyUse"].Value)
	assert.Nil(t, bare["curve"].Value)
	assert.Nil(t, bare["keySize"].Value)
}

// Synthetic: RSA moduli from generated keys, named curves per RFC 7518 and
// RFC 8037.
func TestJwkKeySize(t *testing.T) {
	for _, bits := range []int{1024, 2048, 3072} {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		require.NoError(t, err)
		n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
		size := jwkKeySize(map[string]any{"kty": "RSA", "n": n})
		require.NotNil(t, size)
		assert.Equal(t, int64(bits), *size)

		// A padded encoding is tolerated.
		padded := base64.URLEncoding.EncodeToString(key.N.Bytes())
		size = jwkKeySize(map[string]any{"kty": "RSA", "n": padded})
		require.NotNil(t, size)
		assert.Equal(t, int64(bits), *size)
	}

	for crv, want := range map[string]int64{"P-256": 256, "P-521": 521, "Ed25519": 256, "Ed448": 456} {
		size := jwkKeySize(map[string]any{"kty": "OKP", "crv": crv})
		require.NotNil(t, size, crv)
		assert.Equal(t, want, *size, crv)
	}

	assert.Nil(t, jwkKeySize(map[string]any{"kty": "RSA"}), "missing modulus")
	assert.Nil(t, jwkKeySize(map[string]any{"kty": "RSA", "n": "not base64!"}), "malformed modulus")
	assert.Nil(t, jwkKeySize(map[string]any{"kty": "EC", "crv": "brainpoolP256r1"}), "unknown curve")
	assert.Nil(t, jwkKeySize(map[string]any{"kty": "oct", "k": "AAAA"}), "symmetric key")
}

// Synthetic: an x5c chain built from a generated self-signed certificate.
func TestX5cPEM(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "issuer.example.com"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	b64 := base64.StdEncoding.EncodeToString(der)

	bundle, err := x5cPEM([]any{b64, b64})
	require.NoError(t, err)
	rest := []byte(bundle)
	for range 2 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		require.NotNil(t, block)
		assert.Equal(t, "CERTIFICATE", block.Type)
		assert.Equal(t, der, block.Bytes)
	}
	assert.Empty(t, rest)

	// Line-wrapped base64 still decodes.
	wrapped, err := x5cPEM([]any{b64[:40] + "\n" + b64[40:]})
	require.NoError(t, err)
	assert.Equal(t, bundle[:len(bundle)/2], wrapped)

	empty, err := x5cPEM(nil)
	require.NoError(t, err)
	assert.Empty(t, empty)

	_, err = x5cPEM([]any{"not base64!"})
	assert.Error(t, err)
	_, err = x5cPEM([]any{42})
	assert.Error(t, err)
	_, err = x5cPEM("MIIB")
	assert.Error(t, err)
}

func TestFederationRuleArgs(t *testing.T) {
	var rule anthropic.BetaFederationRule
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "fedrule_0000",
		"type": "federation_rule",
		"name": "prod-deploy",
		"description": "deploys from the release workflow",
		"issuer_id": "fediss_0000",
		"applies_to_all_workspaces": false,
		"oauth_scope": "user:inference",
		"token_lifetime_seconds": 3600,
		"created_at": "2026-03-01T10:00:00Z",
		"created_by_actor_id": "user_0001",
		"match": {
			"audience": "https://api.anthropic.com",
			"subject_prefix": "repo:acme/app:ref:refs/heads/main",
			"claims": {"repository_owner": "acme"},
			"condition": "claims.environment == 'production'"
		}
	}`), &rule))

	args, err := federationRuleArgs(rule)
	require.NoError(t, err)

	// These four together decide how narrowly the rule matches, which is what
	// separates a scoped grant from a standing one.
	assert.Equal(t, "https://api.anthropic.com", args["matchAudience"].Value)
	assert.Equal(t, "repo:acme/app:ref:refs/heads/main", args["matchSubjectPrefix"].Value)
	assert.Equal(t, map[string]any{"repository_owner": "acme"}, args["matchClaims"].Value)
	assert.Equal(t, "claims.environment == 'production'", args["matchCondition"].Value)

	assert.Equal(t, false, args["appliesToAllWorkspaces"].Value)
	assert.Equal(t, int64(3600), args["tokenLifetimeSeconds"].Value)
}

// A rule that constrains nothing must report null for each unset matcher, not
// "". An empty string reads as a configured constraint that happens to be
// blank, which hides exactly the rule an audit is looking for.
func TestFederationRuleArgsUnconstrainedMatchersReadNull(t *testing.T) {
	var rule anthropic.BetaFederationRule
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "fedrule_0001",
		"type": "federation_rule",
		"name": "wide-open",
		"issuer_id": "fediss_0000",
		"applies_to_all_workspaces": true,
		"created_at": "2026-03-01T10:00:00Z",
		"created_by_actor_id": "user_0001",
		"match": {}
	}`), &rule))

	args, err := federationRuleArgs(rule)
	require.NoError(t, err)
	assert.Nil(t, args["matchAudience"].Value)
	assert.Nil(t, args["matchSubjectPrefix"].Value)
	assert.Nil(t, args["matchCondition"].Value)
	assert.Equal(t, true, args["appliesToAllWorkspaces"].Value)
}

// The API reports a rule's workspaces on either the singular workspace_id or
// the plural workspace_ids. Reading only one of them under-reports how far the
// rule reaches, and reading both naively double-counts the overlap.
func TestFederationRuleWorkspaceIDsMergesBothShapes(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    []string
	}{
		{"singular only", `{"workspace_id": "wrkspc_a"}`, []string{"wrkspc_a"}},
		{"plural only", `{"workspace_ids": ["wrkspc_a", "wrkspc_b"]}`, []string{"wrkspc_a", "wrkspc_b"}},
		{"both, overlapping", `{"workspace_id": "wrkspc_a", "workspace_ids": ["wrkspc_a", "wrkspc_b"]}`, []string{"wrkspc_a", "wrkspc_b"}},
		{"neither", `{}`, []string{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rule anthropic.BetaFederationRule
			require.NoError(t, json.Unmarshal([]byte(tc.payload), &rule))
			assert.Equal(t, tc.want, federationRuleWorkspaceIDs(rule))
		})
	}
}

func TestNullableTimeAndString(t *testing.T) {
	assert.Nil(t, nullableTime(time.Time{}))
	assert.Nil(t, nullableString(""))

	now := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	require.NotNil(t, nullableTime(now))
	assert.Equal(t, now, *nullableTime(now))

	require.NotNil(t, nullableString("x"))
	assert.Equal(t, "x", *nullableString("x"))
}
