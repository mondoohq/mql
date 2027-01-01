// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	sctypes "github.com/aws/aws-sdk-go-v2/service/servicecatalog/types"
	"github.com/stretchr/testify/assert"
)

func TestPortfolioShareID(t *testing.T) {
	const portfolio = "arn:aws:catalog:eu-west-3:111122223333:portfolio/port-example"
	id := func(shareType sctypes.DescribePortfolioShareType, principal string) string {
		return portfolioShareID(portfolio, sctypes.PortfolioShareDetail{Type: shareType, PrincipalId: aws.String(principal)})
	}

	// Synthetic: one account with a direct share and one through the
	// organization, and a second account. A shared ID would drop a share.
	direct := id(sctypes.DescribePortfolioShareTypeAccount, "444455556666")
	assert.NotEqual(t, direct, id(sctypes.DescribePortfolioShareTypeOrganizationMemberAccount, "444455556666"))
	assert.NotEqual(t, direct, id(sctypes.DescribePortfolioShareTypeAccount, "777788889999"))
}
