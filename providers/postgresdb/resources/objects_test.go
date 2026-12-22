// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsSecretKey(t *testing.T) {
	for key, want := range map[string]bool{
		// Measured: keywords accepted by CREATE SUBSCRIPTION and options read
		// from pg_hba_file_rules on PostgreSQL 18, 2026-12-21.
		"password":            true,
		"sslpassword":         true,
		"oauth_client_secret": true,
		"scram_client_key":    true,
		"scram_server_key":    true,
		"ldapbindpasswd":      true,
		"user":                false,
		"host":                false,
		"oauth_client_id":     false,
		"oauth_issuer":        false,
		"passfile":            false,
		"ldapserver":          false,
		"map":                 false,
		"password_required":   false,

		// Synthetic: documented options that no target had set.
		"radiussecrets":         true,
		"secret_access_key":     true,
		"api_key":               true,
		"API_KEY":               true,
		"session_token":         true,
		"api_key_id":            false,
		"sslkey":                false,
		"radiusservers":         false,
		"use_scram_passthrough": false,
	} {
		assert.Equal(t, want, isSecretKey(key), key)
	}
}

// Measured: PostgreSQL 14 and 18, 2026-12-21, with the values shortened.
func TestRedactValues(t *testing.T) {
	assert.Equal(t,
		[]any{"ldapserver=ldap.example.com", "ldapbasedn=dc=x", "ldapbindpasswd=REDACTED", "ldapscope=2"},
		redactValues([]string{"ldapserver=ldap.example.com", "ldapbasedn=dc=x", "ldapbindpasswd=not=real", "ldapscope=2"}))
	// Measured: pg_roles.rolconfig on PostgreSQL 18, 2026-12-21.
	assert.Equal(t,
		[]any{"pgrst.jwt_secret=REDACTED", "pgrst.db_schemas=api"},
		redactValues([]string{"pgrst.jwt_secret=not-real", "pgrst.db_schemas=api"}))
}

func TestSanitizeConnURIUnencodedPassword(t *testing.T) {
	for in, want := range map[string]string{
		// Measured: accepted by CREATE SUBSCRIPTION on PostgreSQL 18, 2026-12-21.
		"postgresql://rep:not?real@h.example.com/x": "postgresql://rep:REDACTED@h.example.com/x",

		// Synthetic: passwords that were not encoded.
		"postgresql://rep:not/real@h.example.com/x":         "postgresql://rep:REDACTED",
		"postgresql://rep:123/real@h.example.com/x":         "postgresql://rep:REDACTED",
		"postgresql://rep:not/re?al@h.example.com/x":        "postgresql://rep:REDACTED",
		"postgresql://rep:not@real@h.example.com/x?a=b@c":   "postgresql://rep:REDACTED@h.example.com/x?a=b@c",
		"postgresql://rep:not@re?al@h.example.com/x":        "postgresql://rep:REDACTED@re?REDACTED",
		"postgresql://rep:not?real@h/x?sslpassword=notreal": "postgresql://rep:REDACTED@h/x?sslpassword=REDACTED",

		// Synthetic: an '@' in the query does not start a host, and the secret
		// behind it is still found.
		"postgresql://h:5432/x?user=a@b&password=s":      "postgresql://h:5432/x?user=a@b&password=REDACTED",
		"postgresql://h:5432/x?password=a@b":             "postgresql://h:5432/x?password=REDACTED",
		"postgresql://h:1,i:2/x?user=a@b&password=s":     "postgresql://h:1,i:2/x?user=a@b&password=REDACTED",
		"postgresql://[2001:db8::1]:5432/x?password=a@b": "postgresql://[2001:db8::1]:5432/x?password=REDACTED",
		"postgresql://[2001:db8::1]/x?password=a@b":      "postgresql://[2001:db8::1]/x?password=REDACTED",
		"postgresql://u:not?real@[2001:db8::1]:5432/x":   "postgresql://u:REDACTED@[2001:db8::1]:5432/x",

		// Synthetic: nothing to hide.
		"postgresql://h.example.com/x?user=a@b":  "postgresql://h.example.com/x?user=a@b",
		"postgresql://h.example.com:5432/x":      "postgresql://h.example.com:5432/x",
		"postgresql://h.example.com:5432":        "postgresql://h.example.com:5432",
		"postgresql://rep@h.example.com:5432/x?": "postgresql://rep@h.example.com:5432/x?",
	} {
		assert.Equal(t, want, sanitizeConnInfo(in))
	}
}

// Measured: PostgreSQL 18, 2026-12-21. Two databases can each have a
// subscription of the same name.
func TestSubscriptionResourceIDPerDatabase(t *testing.T) {
	assert.NotEqual(t,
		subscriptionResourceID("7721955032371609643", 5, "sub1"),
		subscriptionResourceID("7721955032371609643", 18592, "sub1"))
}
