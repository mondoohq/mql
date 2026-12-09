// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/api/iam/v1"
)

func TestWifProviderPathSuffix(t *testing.T) {
	// Synthetic: the format live provider listings return, with the project
	// spelled as a project number; no real project is named.
	assert.Equal(t, "workloadIdentityPools/github/providers/actions",
		wifProviderPathSuffix("projects/123456789012/locations/global/workloadIdentityPools/github/providers/actions"))
	// Synthetic: a full resource name with the service prefix.
	assert.Equal(t, "workloadIdentityPools/github/providers/actions",
		wifProviderPathSuffix("//iam.googleapis.com/projects/my-project/locations/global/workloadIdentityPools/github/providers/actions"))
	// Synthetic: a pool name without a provider segment, and garbage.
	assert.Equal(t, "", wifProviderPathSuffix("projects/1/locations/global/workloadIdentityPools/github"))
	assert.Equal(t, "", wifProviderPathSuffix("actions"))
	assert.Equal(t, "", wifProviderPathSuffix(""))
}

func TestResolveWifActorProviders(t *testing.T) {
	const (
		actions = "projects/123456789012/locations/global/workloadIdentityPools/github/providers/actions"
		broker  = "projects/123456789012/locations/global/workloadIdentityPools/github/providers/broker"
	)
	pool := map[string]string{actions: "actions", broker: "broker"}

	t.Run("no actor providers configured", func(t *testing.T) {
		// Synthetic: every provider seen live had no actorProviders.
		resolved, unresolved := resolveWifActorProviders(nil, pool)
		assert.Empty(t, resolved)
		assert.NotNil(t, resolved, "an unconfigured list is empty, not null")
		assert.Empty(t, unresolved)
	})

	t.Run("exact names resolve in order", func(t *testing.T) {
		// Synthetic: no target had actor providers configured.
		resolved, unresolved := resolveWifActorProviders([]string{broker, actions}, pool)
		assert.Equal(t, []string{"broker", "actions"}, resolved)
		assert.Empty(t, unresolved)
	})

	t.Run("a project ID spelling resolves by pool-relative suffix", func(t *testing.T) {
		// Synthetic: the listing names providers by project number, so a
		// reference spelled with the project ID must still match.
		resolved, unresolved := resolveWifActorProviders(
			[]string{"projects/my-project/locations/global/workloadIdentityPools/github/providers/broker"}, pool)
		assert.Equal(t, []string{"broker"}, resolved)
		assert.Empty(t, unresolved)
	})

	t.Run("a provider of another pool does not match", func(t *testing.T) {
		// Synthetic: same provider ID, different pool.
		other := "projects/123456789012/locations/global/workloadIdentityPools/gitlab/providers/broker"
		resolved, unresolved := resolveWifActorProviders([]string{other}, pool)
		assert.Empty(t, resolved)
		assert.Equal(t, []string{other}, unresolved)
	})

	t.Run("a purged provider is reported unresolved and left out", func(t *testing.T) {
		// Synthetic: a reference to a provider no longer in the pool listing.
		purged := "projects/123456789012/locations/global/workloadIdentityPools/github/providers/gone"
		resolved, unresolved := resolveWifActorProviders([]string{purged, actions, ""}, pool)
		assert.Equal(t, []string{"actions"}, resolved)
		assert.Equal(t, []string{purged}, unresolved)
	})
}

func TestWifPoolTrustConfigAnchorPems(t *testing.T) {
	// Synthetic: two trust domains returned out of order; anchors follow the
	// sorted domain order and intermediates are not collected.
	got := wifPoolTrustConfig(&iam.InlineTrustConfig{
		AdditionalTrustBundles: map[string]iam.TrustStore{
			"zeta.example":  {TrustAnchors: []*iam.TrustAnchor{{PemCertificate: "Z1"}}},
			"alpha.example": {TrustAnchors: []*iam.TrustAnchor{{PemCertificate: "A1"}, nil, {PemCertificate: "A2"}}, IntermediateCas: []*iam.IntermediateCA{{PemCertificate: "INT"}}},
		},
	})
	assert.Equal(t, []string{"A1", "A2", "Z1"}, got.anchorPems)
	assert.Empty(t, wifPoolTrustConfig(nil).anchorPems)
}

func TestWifPoolCertIssuanceSettings(t *testing.T) {
	// Synthetic: values in the formats the API documents.
	got := wifPoolCertIssuance(&iam.InlineCertificateIssuanceConfig{
		CaPools: map[string]string{
			"us-east1":    "projects/p/locations/us-east1/caPools/east",
			"europe-west": "projects/p/locations/europe-west/caPools/eu",
		},
		KeyAlgorithm:             "RSA_3072",
		Lifetime:                 "172800s",
		RotationWindowPercentage: 70,
	})
	assert.Equal(t, []string{"projects/p/locations/europe-west/caPools/eu", "projects/p/locations/us-east1/caPools/east"}, got.caPoolNames)
	assert.Equal(t, "RSA_3072", got.keyAlgorithm)
	assert.Equal(t, "172800s", got.lifetime)
	assert.Equal(t, int64(70), got.rotationWindowPercentage)

	none := wifPoolCertIssuance(nil)
	assert.Empty(t, none.caPoolNames)
	assert.Equal(t, "", none.keyAlgorithm)
	assert.Equal(t, int64(0), none.rotationWindowPercentage)
}

func TestWifProviderX509Pems(t *testing.T) {
	// Synthetic: an X.509 provider's trust store and a non-X.509 provider.
	anchors, intermediates := wifProviderX509Pems(&iam.WorkloadIdentityPoolProvider{
		X509: &iam.X509{TrustStore: &iam.TrustStore{
			TrustAnchors:    []*iam.TrustAnchor{{PemCertificate: "ROOT"}, nil},
			IntermediateCas: []*iam.IntermediateCA{{PemCertificate: "INT"}},
		}},
	})
	assert.Equal(t, []string{"ROOT"}, anchors)
	assert.Equal(t, []string{"INT"}, intermediates)

	anchors, intermediates = wifProviderX509Pems(&iam.WorkloadIdentityPoolProvider{Saml: &iam.Saml{IdpMetadataXml: "<x/>"}})
	assert.Empty(t, anchors)
	assert.Empty(t, intermediates)
}
