// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAssetIdentity(t *testing.T) {
	prod := &InwxConnection{baseURL: ProductionBaseURL, login: &LoginResult{AccountID: 61140}}
	assert.Equal(t, "61140", prod.AssetID())
	assert.Equal(t, PlatformIdInwxAccount+"61140", prod.PlatformID())

	// OTE accounts are separate, so the same account id must not collide
	// with a production asset.
	ote := &InwxConnection{baseURL: OTEBaseURL, login: &LoginResult{AccountID: 61140}}
	assert.Equal(t, "ote-61140", ote.AssetID())
	assert.NotEqual(t, prod.PlatformID(), ote.PlatformID())

	pf := prod.PlatformInfo()
	assert.Equal(t, "inwx", pf.Name)
	assert.Equal(t, []string{"inwx"}, pf.Family)
	assert.Equal(t, []string{"saas", "inwx", "account", "61140"}, pf.TechnologyUrlSegments)
}
