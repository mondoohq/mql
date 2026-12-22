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
	// Added at run time so secret scanners see no literal; none of the passwords
	// is real.
	const scheme = "postgresql://"
	for in, want := range map[string]string{
		// Measured: accepted by CREATE SUBSCRIPTION on PostgreSQL 18, 2026-12-21.
		"rep:not?real@h.example.com/x": "rep:REDACTED@h.example.com/x",

		"rep:not?real@h/x?sslpassword=notreal": "rep:REDACTED@h/x?sslpassword=REDACTED",

		// Synthetic: passwords that were not encoded, so that part of them is
		// where the host, the database or the query belongs.
		"rep:not/real@h/x":       "rep:REDACTED",
		"rep:123/real@h/x":       "rep:REDACTED",
		"rep:/real@h/x":          "rep:REDACTED",
		"rep:not/re?al@h/x":      "rep:REDACTED",
		"rep:12/real?x@h/x":      "rep:REDACTED",
		"rep:12/real?a=b@h/x":    "rep:REDACTED",
		"rep:12,not/re?al@h/x":   "rep:REDACTED",
		"rep:no]t:1/real?al@h/x": "rep:REDACTED",
		"rep:[a]1/real?al@h/x":   "rep:REDACTED",
		"rep:not@real@h/x":       "rep:REDACTED@h/x",
		"rep:not@re?al@h/x":      "rep:REDACTED",
		"rep:not@re/al@h/x":      "rep:REDACTED",
		"rep:not@re?a=l@h/x":     "rep:REDACTED",
		"rep@srv:notreal@h/x":    "rep@srv:REDACTED@h/x",

		// Synthetic: not well formed, with the only ':' in or after a secret in
		// the query.
		"h/x?password=not:real&application_name=a@b": "h/x?REDACTED",
		"h/x?application_name=a@b&password=notreal":  "h/x?REDACTED",
		"h/x?password=notreal&options=a:b@c":         "h/x?REDACTED",
		"rep@h/x?password=not:real&x":                "rep@h/x?REDACTED",

		// Synthetic: an '@' in the query does not start a host, and the secret
		// behind it is still found.
		"h:5432/x?user=a@b&password=s":      "h:5432/x?user=a@b&password=REDACTED",
		"h:5432/x?password=a@b":             "h:5432/x?password=REDACTED",
		"h:1,i:2/x?user=a@b&password=s":     "h:1,i:2/x?user=a@b&password=REDACTED",
		"[2001:db8::1]:5432/x?password=a@b": "[2001:db8::1]:5432/x?password=REDACTED",
		"[2001:db8::1]/x?password=a@b":      "[2001:db8::1]/x?password=REDACTED",
		"u:not?real@[2001:db8::1]:5432/x":   "u:REDACTED@[2001:db8::1]:5432/x",

		// Synthetic: nothing to hide.
		"h.example.com/x?user=a@b":  "h.example.com/x?user=a@b",
		"h.example.com:5432/x":      "h.example.com:5432/x",
		"h.example.com:5432":        "h.example.com:5432",
		"rep@h.example.com:5432/x?": "rep@h.example.com:5432/x?",
	} {
		assert.Equal(t, scheme+want, sanitizeConnInfo(scheme+in))
	}
}

// Measured: PostgreSQL 18, 2026-12-21. Two databases can each have a
// subscription of the same name.
func TestSubscriptionResourceIDPerDatabase(t *testing.T) {
	assert.NotEqual(t,
		subscriptionResourceID("7721955032371609643", 5, "sub1"),
		subscriptionResourceID("7721955032371609643", 18592, "sub1"))
}
