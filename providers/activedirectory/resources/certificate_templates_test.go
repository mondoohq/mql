// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLinksToPrivilegedGroup(t *testing.T) {
	// Measured: Samba 4.22.11 AD DC (Debian trixie), 2026-12-19. An issuance
	// policy linked to the universal group lab-pki-admins, which is a member
	// of Domain Admins; the policy is on a published template Domain Users
	// may enroll in.
	const policy = "1.3.6.1.4.1.311.21.8.4242.1.402"
	oidLinks := map[string]string{policy: "CN=lab-pki-admins,CN=Users,DC=lab,DC=test"}
	privileged := map[string]bool{
		"cn=domain admins,cn=users,dc=lab,dc=test":  true,
		"cn=lab-pki-admins,cn=users,dc=lab,dc=test": true,
	}
	assert.True(t, linksToPrivilegedGroup([]string{policy}, oidLinks, privileged))

	// Synthetic: the same link to a group outside the privileged groups; no
	// target showed this.
	assert.False(t, linksToPrivilegedGroup([]string{policy}, oidLinks, map[string]bool{
		"cn=domain admins,cn=users,dc=lab,dc=test": true,
	}))

	// Synthetic: a template whose policies have no group link, or no
	// policies at all; no target showed this.
	assert.False(t, linksToPrivilegedGroup([]string{"1.3.6.1.4.1.311.21.8.1.1"}, oidLinks, privileged))
	assert.False(t, linksToPrivilegedGroup(nil, oidLinks, privileged))
}
