// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEksOidcIssuer(t *testing.T) {
	const issuer = "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLECLUSTERONE"

	// Synthetic: a cluster whose identity block holds an issuer.
	assert.Equal(t, issuer, eksOidcIssuer(&ekstypes.Cluster{
		Identity: &ekstypes.Identity{Oidc: &ekstypes.OIDC{Issuer: aws.String(issuer)}},
	}))
	// Synthetic: a cluster without an identity block.
	assert.Empty(t, eksOidcIssuer(&ekstypes.Cluster{}))
	// Synthetic: an identity block without OIDC information.
	assert.Empty(t, eksOidcIssuer(&ekstypes.Cluster{Identity: &ekstypes.Identity{}}))
	// Synthetic: OIDC information without an issuer.
	assert.Empty(t, eksOidcIssuer(&ekstypes.Cluster{Identity: &ekstypes.Identity{Oidc: &ekstypes.OIDC{}}}))
	// Synthetic: no cluster.
	assert.Empty(t, eksOidcIssuer(nil))
}

func TestEksClusterIamOidcProviderWithoutIssuer(t *testing.T) {
	// Synthetic: a cluster whose details were read and held no issuer. The
	// provider is null, and the account's provider list, which needs a
	// runtime that this cluster does not have, is not read.
	c := &mqlAwsEksCluster{}
	c.fetched = true
	provider, err := c.iamOidcProvider()
	require.NoError(t, err)
	assert.Nil(t, provider)
	assert.True(t, c.IamOidcProvider.IsNull())
}
