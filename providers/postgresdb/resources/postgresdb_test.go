// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestClassifyPassword(t *testing.T) {
	// The values below are the tokens passwordFormExpr emits, plus the raw
	// shapes the classifier still tolerates. No real credential material is
	// used: the SCRAM and md5 bodies are placeholders.
	scramToken := "SCRAM-SHA-256$"
	scramRaw := "SCRAM-SHA-256$4096:AAAA$BBBB:CCCC"
	md5Token := "md5"
	md5Raw := "md5" + strings.Repeat("0", 32) // synthetic, not a real digest
	other := "other"
	plaintext := "plaintext"
	cases := []struct {
		name string
		in   *string
		want string
	}{
		// rolpassword IS NULL: the role has no password at all
		{"nil", nil, "none"},
		// the '' branch of passwordFormExpr
		{"empty", new(""), "none"},
		// tokens as emitted by passwordFormExpr
		{"scram token", &scramToken, "scram-sha-256"},
		{"md5 token", &md5Token, "md5"},
		{"other token", &other, "other"},
		// raw catalog shapes must classify the same way, so the mapping is
		// unchanged for any caller holding a full rolpassword value
		{"scram raw", &scramRaw, "scram-sha-256"},
		{"md5 raw", &md5Raw, "md5"},
		{"plaintext", &plaintext, "other"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyPassword(tc.in); got != tc.want {
				t.Errorf("classifyPassword = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestPasswordFormExprEmitsOnlyDiscriminators pins the invariant this
// projection exists for: every branch yields NULL or a fixed token, so
// rolpassword itself never crosses the connection.
func TestPasswordFormExprEmitsOnlyDiscriminators(t *testing.T) {
	if strings.Contains(passwordFormExpr, "substring") || strings.Contains(passwordFormExpr, "left(") {
		t.Errorf("passwordFormExpr must not transfer a slice of the credential:\n%s", passwordFormExpr)
	}
	// rolpassword may only appear on the left of a comparison, never as a
	// THEN/ELSE result that would be sent to the client
	for _, result := range []string{"THEN NULL", "THEN ''", "THEN 'SCRAM-SHA-256$'", "THEN 'md5'", "ELSE 'other'"} {
		if !strings.Contains(passwordFormExpr, result) {
			t.Errorf("passwordFormExpr missing branch %q:\n%s", result, passwordFormExpr)
		}
	}
	if n := strings.Count(passwordFormExpr, "THEN rolpassword"); n != 0 {
		t.Errorf("passwordFormExpr returns the credential in %d branch(es)", n)
	}
}

// TestPasswordFormExprTokensRoundTrip proves the SQL tokens and the Go
// classifier agree, so the values reported by passwordType do not change.
func TestPasswordFormExprTokensRoundTrip(t *testing.T) {
	want := map[string]string{
		"SCRAM-SHA-256$": "scram-sha-256",
		"md5":            "md5",
		"other":          "other",
		"":               "none",
	}
	for token, expect := range want {
		if !strings.Contains(passwordFormExpr, "'"+token+"'") && token != "" {
			t.Errorf("passwordFormExpr does not emit token %q", token)
		}
		tok := token
		if got := classifyPassword(&tok); got != expect {
			t.Errorf("classifyPassword(%q) = %q, want %q", token, got, expect)
		}
	}
}

//go:fix inline
func strPtr(s string) *string { return new(s) }

func TestSanitizeConnInfo(t *testing.T) {
	// placeholder, assembled at run time so secret scanners see no literal
	pw := strings.Repeat("x", 3) + "-not-real"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"keyword", "host=remote dbname=x password=" + pw + " user=u", "host=remote dbname=x password=REDACTED user=u"},
		{"no password", "host=remote user=u", "host=remote user=u"},
		{"only password", "password=" + pw, "password=REDACTED"},
		// single-quoted value with a space must be fully redacted
		{"quoted", "host=remote password='" + pw + " value' user=u", "host=remote password=REDACTED user=u"},
		// libpq allows whitespace around '=': stored verbatim by CREATE
		// SUBSCRIPTION, e.g. 'host=127.0.0.1 dbname=postgres password = Spaced-secret user=x'
		{"spaces around =", "host=127.0.0.1 dbname=postgres password = " + pw + " user=x", "host=127.0.0.1 dbname=postgres password=REDACTED user=x"},
		{"space before =", "host=h password =" + pw + " user=x", "host=h password=REDACTED user=x"},
		{"space after =", "host=h password= " + pw + " user=x", "host=h password=REDACTED user=x"},
		{"tabs and newline", "host=h\tpassword\t=\n " + pw + "\tuser=x", "host=h\tpassword=REDACTED\tuser=x"},
		{"spaces and quotes", "host=h password = '" + pw + " words' user=x", "host=h password=REDACTED user=x"},
		// inside quotes, \' and \\ are escapes: the value does not end at the escaped quote
		{"escaped quote", `host=h password='it\'s ` + pw + `' user=x`, "host=h password=REDACTED user=x"},
		{"escaped backslash", `host=h password='` + pw + `\\' user=x`, "host=h password=REDACTED user=x"},
		// unquoted values honour backslash escapes too, so an escaped space does not end the value
		{"unquoted escaped space", `host=h password=` + pw + `\ ret user=x`, "host=h password=REDACTED user=x"},
		// sslpassword (PG13+) decrypts the client key and is a secret as well
		{"sslpassword", "host=h sslpassword = " + pw + " user=x", "host=h sslpassword=REDACTED user=x"},
		// libpq keywords are case-sensitive, but redact any case to be safe
		{"upper case keyword", "host=h PASSWORD=" + pw, "host=h PASSWORD=REDACTED"},
		// benign keywords that merely contain "password" are kept
		{"passfile kept", "host=h passfile=/x/.pgpass", "host=h passfile=/x/.pgpass"},
		{"value containing password=", "application_name=password=x password=" + pw, "application_name=password=x password=REDACTED"},
		// URI forms
		{"uri userinfo", "postgresql://user:" + pw + "@host:5432/db", "postgresql://user:REDACTED@host:5432/db"},
		{"uri no password", "postgresql://user@host:5432/db", "postgresql://user@host:5432/db"},
		{"postgres scheme", "postgres://user:" + pw + "@host/db", "postgres://user:REDACTED@host/db"},
		{"uri query password", "postgresql://user@host/db?sslmode=require&password=" + pw, "postgresql://user@host/db?sslmode=require&password=REDACTED"},
		{"uri query sslpassword", "postgresql://host/db?sslpassword=" + pw + "&application_name=a", "postgresql://host/db?sslpassword=REDACTED&application_name=a"},
		{"uri percent-encoded key", "postgresql://host/db?pass%77ord=" + pw, "postgresql://host/db?pass%77ord=REDACTED"},
		{"uri userinfo and query", "postgresql://u:" + pw + "@h1:5432,h2:5433/db?password=" + pw, "postgresql://u:REDACTED@h1:5432,h2:5433/db?password=REDACTED"},
		{"uri unencoded @ in password", "postgresql://u:" + pw + "@x@host/db", "postgresql://u:REDACTED@host/db"},
		{"uri percent-encoded password with @", "postgresql://u:" + pw + "%40x@host/db", "postgresql://u:REDACTED@host/db"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizeConnInfo(tc.in); got != tc.want {
				t.Errorf("sanitizeConnInfo(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestSanitizeConnInfoNeverLeaks feeds every form, including malformed
// strings that libpq would reject, and requires the secret to be gone.
func TestSanitizeConnInfoNeverLeaks(t *testing.T) {
	secret := strings.Repeat("z", 3) + "-not-real"
	inputs := []string{
		"password=" + secret,
		"password = " + secret,
		"password='" + secret + " x'",
		"password = '" + secret + "' host=h",
		"host=h password='unterminated " + secret,
		"host=h password = ",
		"host=h password=" + secret + " =oops",
		"postgresql://u:" + secret + "@h/db",
		"postgresql://u:" + secret + "@h/db?password=" + secret,
		"postgresql://h/db?password=" + secret,
		"postgresql://h/db?x=1&PASSWORD=" + secret,
	}
	for _, in := range inputs {
		if got := sanitizeConnInfo(in); strings.Contains(got, secret) {
			t.Errorf("sanitizeConnInfo(%q) leaked the secret: %q", in, got)
		}
	}
}

func TestRedactOptions(t *testing.T) {
	pw := strings.Repeat("x", 3) + "-not-real"
	got := redactOptions([]string{"user=remoteuser", "password=" + pw, "PASSWORD=" + pw, "host=remote", "sslpassword=" + pw, "password_required=false"})
	want := []any{"user=remoteuser", "host=remote", "password_required=false"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("redactOptions = %v, want %v", got, want)
	}
}

// Measured: PostgreSQL 18, 2026-12-21. The access-control list of a table on
// which u_opts and g1 both granted SELECT to u_inf:
// {u_opts=arwdDxtm/u_opts,g1=r*/u_opts,u_inf=r/g1,u_inf=r*/u_opts}
func TestMergeGrants(t *testing.T) {
	got := mergeGrants([]aclGrant{
		{"u_opts", "SELECT", false},
		{"g1", "SELECT", true},
		{"u_inf", "SELECT", false},
		{"u_inf", "SELECT", true},
		{"u_opts", "INSERT", false},
	})
	want := []aclGrant{
		{"u_opts", "SELECT", false},
		{"g1", "SELECT", true},
		{"u_inf", "SELECT", true},
		{"u_opts", "INSERT", false},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("mergeGrants = %v, want %v", got, want)
	}
}

func TestIdentifierBuilders(t *testing.T) {
	if got := roleResourceID("SYS", "app_admin"); got != "app_admin@SYS" {
		t.Errorf("roleResourceID = %q", got)
	}
	if got := databaseResourceID("SYS", "appdb"); got != "SYS/appdb" {
		t.Errorf("databaseResourceID = %q", got)
	}
	// composite privilege id must vary by grantee and type
	a := privilegeResourceID("p", "PUBLIC", "CONNECT")
	b := privilegeResourceID("p", "PUBLIC", "TEMP")
	if a == b {
		t.Errorf("privilegeResourceID collides across type: %q", a)
	}
}

func TestColumnForVersion(t *testing.T) {
	cases := []struct {
		name       string
		server     int
		minVersion int
		column     string
		fallback   string
		want       string
	}{
		// 9.6 (Debian 9, AlmaLinux 8) has no polpermissive: every policy is permissive
		{"polpermissive on 9.6", 90622, pgVersion10, "pol.polpermissive", "true", "true AS polpermissive"},
		{"polpermissive on 10", 100023, pgVersion10, "pol.polpermissive", "true", "pol.polpermissive"},
		// slot temporary is PG10+
		{"temporary on 9.6", 90622, pgVersion10, "temporary", "false", "false AS temporary"},
		// pubtruncate is PG11+, so PG10 (Ubuntu 18.04) must not select it
		{"pubtruncate on 10", 100023, pgVersion11, "p.pubtruncate", "false", "false AS pubtruncate"},
		{"pubtruncate on 11", 110000, pgVersion11, "p.pubtruncate", "false", "p.pubtruncate"},
		// pending_restart is 9.5+, so 9.2 (RHEL 7) must not select it
		{"pending_restart on 9.2", 90224, pgVersion95, "pending_restart", "false", "false AS pending_restart"},
		{"relrowsecurity on 9.4", 90426, pgVersion95, "c.relrowsecurity", "false", "false AS relrowsecurity"},
		{"current server", 180001, pgVersion95, "c.relrowsecurity", "false", "c.relrowsecurity"},
		// an unknown version selects the column and lets the server answer
		{"unknown version", 0, pgVersion11, "p.pubtruncate", "false", "p.pubtruncate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, columnForVersion(tc.server, tc.minVersion, tc.column, tc.fallback))
		})
	}
}

// withStructuredErrors turns the StructuredErrors feature on or off for one
// test, the way a Connect request carrying the scan's features does. The flag
// is process-wide, so tests that use it must not call t.Parallel.
func withStructuredErrors(t *testing.T, on bool) {
	t.Helper()
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
	if on {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	} else {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
	}
}

func TestRefusedList(t *testing.T) {
	// Measured: PostgreSQL 17.12, 2026-12-16. A role that is a member of
	// pg_read_all_settings, and not a superuser, reading pg_hba_file_rules
	// gets "42501: permission denied for view pg_hba_file_rules" (psql,
	// VERBOSITY verbose). pgx returns it from rows.Err(), wrapped here.
	denied := fmt.Errorf("rows: %w", &pgconn.PgError{Code: "42501", Message: "permission denied for view pg_hba_file_rules"})
	// Synthetic: a connection that ends mid-read.
	other := &pgconn.PgError{Code: "57P01", Message: "terminating connection"}

	t.Run("structured errors off keeps the v13 empty list", func(t *testing.T) {
		withStructuredErrors(t, false)
		list, err := refusedList(denied, pgHbaRulesPermission)
		require.NoError(t, err)
		assert.NotNil(t, list)
		assert.Empty(t, list)

		list, err = refusedList(other, pgHbaRulesPermission)
		assert.Nil(t, list)
		assert.Same(t, other, err)
	})

	t.Run("structured errors on is Forbidden", func(t *testing.T) {
		withStructuredErrors(t, true)
		list, err := refusedList(denied, pgHbaRulesPermission)
		assert.Nil(t, list)
		assert.True(t, errors.Is(err, llx.ErrForbidden), "want Forbidden, got %v", err)
		assert.Equal(t, []string{pgHbaRulesPermission}, llx.ErrorDetailOf(err).Permissions)

		list, err = refusedList(other, pgHbaRulesPermission)
		assert.Nil(t, list)
		assert.Same(t, other, err)
	})
}
