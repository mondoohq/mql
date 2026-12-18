// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Measured: Jenkins 2.580.3 in Docker, testdata/admin.json (the recording carries no date).
func TestRecordedAdmin_Security(t *testing.T) {
	runtime := newRecordedRuntime(t, "admin.json")
	res, err := NewResource(runtime, "jenkins.security", map[string]*llx.RawData{})
	require.NoError(t, err)
	sec := res.(*mqlJenkinsSecurity)

	assert.True(t, sec.GetSecurityEnabled().Data)
	assert.True(t, sec.GetCsrfProtectionEnabled().Data)
	assert.Equal(t, int64(50000), sec.GetAgentPort().Data)
}
