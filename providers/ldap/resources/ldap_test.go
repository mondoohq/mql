// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
)

func TestParseOpenLDAPVersion(t *testing.T) {
	// Measured: monitoredInfo of slapd 2.6.10 on Ubuntu 24.04, 2026-12-18.
	assert.Equal(t, "2.6.10+dfsg-0ubuntu0.24.04.1",
		parseOpenLDAPVersion("OpenLDAP: slapd 2.6.10+dfsg-0ubuntu0.24.04.1 (Sep 23 2025 16:26:39)"))
	// Synthetic: a value without the slapd marker.
	assert.Equal(t, "", parseOpenLDAPVersion("something else"))
}

// Synthetic: the scope names ldapsearch accepts, and one it does not.
func TestParseScope(t *testing.T) {
	for in, want := range map[string]int{
		"":     ldap.ScopeWholeSubtree,
		"sub":  ldap.ScopeWholeSubtree,
		"SUB":  ldap.ScopeWholeSubtree,
		"one":  ldap.ScopeSingleLevel,
		"base": ldap.ScopeBaseObject,
	} {
		got, err := parseScope(in)
		assert.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	_, err := parseScope("children")
	assert.Error(t, err)
}
