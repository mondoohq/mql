// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHerokuAccountPlatform(t *testing.T) {
	pf := NewHerokuAccountPlatform("acc-1")
	assert.Equal(t, "heroku-account", pf.Name)
	assert.Equal(t, []string{"heroku"}, pf.Family)
	assert.Equal(t, "api", pf.Kind)
	assert.Equal(t, "heroku", pf.Runtime)
	assert.Equal(t, []string{"saas", "heroku", "account", "acc-1"}, pf.TechnologyUrlSegments)
}
