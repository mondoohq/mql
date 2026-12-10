// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMemorystoreCertificateAuthorityRequest(t *testing.T) {
	// Measured: Memorystore for Valkey instance in us-central1, 2026-12-10. The
	// API answered 404 for .../instances/<i>/certificateAuthority/certificateAuthority
	// and returned the CA for the bare instance name.
	req := memorystoreCertificateAuthorityRequest("projects/p/locations/us-central1/instances/mqlv1210-valkey")
	assert.Equal(t, "projects/p/locations/us-central1/instances/mqlv1210-valkey", req.GetName())
}
