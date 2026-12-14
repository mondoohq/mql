// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package logindefs_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/logindefs"
)

func TestLoginDefsParser(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/debian.toml"))
	require.NoError(t, err)

	f, err := mock.FileSystem().Open("/etc/login.defs")
	require.NoError(t, err)
	defer f.Close()

	entries := logindefs.Parse(f)

	assert.Equal(t, "tty", entries["TTYGROUP"])
	assert.Equal(t, "PATH=/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games", entries["ENV_PATH"])
	// login.defs has no inline comments: shadow reads this value as is and
	// rejects it as a number
	assert.Equal(t, "1   # Updated automatically", entries["PASS_MIN_DAYS"])

	_, ok := entries["SHA_CRYPT_MIN_ROUNDS"]
	assert.False(t, ok)
}

// shadow reads login.defs with getline(3), so the keys after a very long
// line still apply. A parser that stops there drops them, and a check such
// as params["PASS_MAX_DAYS"] != "99999" then passes on a missing key.
func TestLoginDefsParserKeepsKeysAfterLongLine(t *testing.T) {
	content := "PASS_MAX_DAYS 99999\n" +
		"MQL_LONG " + strings.Repeat("x", 70*1024) + "\n" +
		"UMASK 022\n" +
		"PASS_MIN_DAYS 0\n"

	entries := logindefs.Parse(strings.NewReader(content))
	assert.Equal(t, "99999", entries["PASS_MAX_DAYS"])
	assert.Len(t, entries["MQL_LONG"], 70*1024)
	assert.Equal(t, "022", entries["UMASK"])
	assert.Equal(t, "0", entries["PASS_MIN_DAYS"])
}

// Entries keeps every setting line with its number, including a key set twice,
// so a check can point at the line that sets a value.
func TestLoginDefsEntries(t *testing.T) {
	content := "# UMASK 000\nUMASK\t\t022\n\nPASS_MAX_DAYS 90 # policy\n  UMASK 027\nUMASK\n"

	assert.Equal(t, []logindefs.Entry{
		{Line: 2, Key: "UMASK", Value: "022"},
		{Line: 4, Key: "PASS_MAX_DAYS", Value: "90 # policy"},
		{Line: 5, Key: "UMASK", Value: "027"},
	}, logindefs.Entries(strings.NewReader(content)))
	assert.Equal(t, "027", logindefs.Parse(strings.NewReader(content))["UMASK"], "the last line wins")
}

// Values are read as def_load in shadow's getdef.c reads them: the rest of
// the line, without surrounding double quotes, and no inline comments.
func TestLoginDefsValues(t *testing.T) {
	// Measured: Debian 13 (shadow 4.17), 2026-12-04. useradd -P with this file
	// applied PASS_MAX_DAYS 77 and printed "cannot parse PASS_MIN_DAYS value:
	// '3 # c'", "cannot parse PASS_WARN_AGE value: '9 extra'" and "cannot
	// parse UID_MIN value: '2000 # c'".
	content := "PASS_MAX_DAYS \"77\"\nPASS_MIN_DAYS 3 # c\nPASS_WARN_AGE 9 extra\nUID_MIN 2000 # c\n"
	assert.Equal(t, map[string]string{
		"PASS_MAX_DAYS": "77",
		"PASS_MIN_DAYS": "3 # c",
		"PASS_WARN_AGE": "9 extra",
		"UID_MIN":       "2000 # c",
	}, logindefs.Parse(strings.NewReader(content)))

	// Measured: Debian 12 (shadow 4.13), Debian 13 and Ubuntu 26.04 (4.17.4)
	// and Ubuntu 22.04 (4.8.1), 2026-12-04. useradd -P with this file set
	// PASS_MAX_DAYS 66, PASS_MIN_DAYS 5 and PASS_WARN_AGE 4: def_load skips
	// every blank and double quote before the value, then ends it at the next
	// double quote.
	content = "PASS_MAX_DAYS \"\" 66\nPASS_MIN_DAYS \"5\" 9\nPASS_WARN_AGE \"\"4\"\n"
	assert.Equal(t, map[string]string{
		"PASS_MAX_DAYS": "66",
		"PASS_MIN_DAYS": "5",
		"PASS_WARN_AGE": "4",
	}, logindefs.Parse(strings.NewReader(content)))

	// Synthetic: quoting and blank edge cases of def_load; no target showed
	// these.
	content = "ENV_PATH\t\"PATH=/usr/bin:/bin\"  \r\n" + // trailing blanks and CR go
		"MAIL_DIR \"/var/mail\" # x\n" + // the value ends at the closing quote
		"ENCRYPT_METHOD   \t SHA512\n" + // blanks between key and value go
		"FAKE_SHELL \"\"\n" + // an empty quoted value is set
		"UMASK\n" + // a key alone sets nothing
		"  # PASS_MAX_DAYS 1\n" // an indented comment
	assert.Equal(t, map[string]string{
		"ENV_PATH":       "PATH=/usr/bin:/bin",
		"MAIL_DIR":       "/var/mail",
		"ENCRYPT_METHOD": "SHA512",
		"FAKE_SHELL":     "",
	}, logindefs.Parse(strings.NewReader(content)))
}
