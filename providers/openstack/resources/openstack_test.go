// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestConnectionScope(t *testing.T) {
	// Synthetic: the project and domain ids each token scope leaves on the
	// connection.
	assert.Equal(t, "project", connectionScope("p-1", "d-1"), "a project token also names its domain")
	assert.Equal(t, "project", connectionScope("p-1", ""), "a token requested by project id may not name the domain")
	assert.Equal(t, "domain", connectionScope("", "d-1"))
	assert.Equal(t, "system", connectionScope("", ""))
}
