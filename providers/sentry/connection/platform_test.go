// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPlatform(t *testing.T) {
	assert.Equal(t, "sentry.example.com:9000", ServerHost("https://sentry.example.com:9000"))
	assert.Equal(t, "sentry.example.com/sentry", ServerHost("https://sentry.example.com/sentry"))

	p := NewSentryOrganizationPlatform("de.sentry.io", "acme")
	assert.Equal(t, "sentry-organization", p.Name)
	assert.Equal(t, []string{"sentry"}, p.Family)
	assert.Equal(t, "api", p.Kind)
	assert.Equal(t, []string{"saas", "sentry", "de.sentry.io", "acme"}, p.TechnologyUrlSegments)

	// Synthetic: a self-hosted server under a sub-path keeps its host in one segment.
	sub := NewSentryOrganizationPlatform(ServerHost("https://sentry.example.com/sentry"), "acme")
	assert.Equal(t, []string{"saas", "sentry", "sentry.example.com%2Fsentry", "acme"}, sub.TechnologyUrlSegments)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/sentry/hosts/de.sentry.io/organizations/acme",
		NewSentryOrganizationIdentifier("de.sentry.io", "acme"))
}
