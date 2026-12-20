// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package aix

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: /etc/passwd in the AIX layout (`!` marks a password kept in
// /etc/security/passwd), with one user of each password field state; no
// target showed all of these together.
const etcPasswdFixture = `root:!:0:0::/:/usr/bin/ksh
daemon:!:1:1::/etc:
mqluser1:!:203:1::/home/mqluser1:/usr/bin/ksh
legacy:*:204:1::/home/legacy:/usr/bin/ksh
ghost:!:205:1::/home/ghost:/usr/bin/ksh
nofield::206:1::/home/nofield:/usr/bin/ksh
inline:XXXXXXXXXXXXX:207:1::/home/inline:/usr/bin/ksh
# a comment
+nisuser:::::
root:*:0:0::/:/usr/bin/ksh
`

func TestParsePasswdFields(t *testing.T) {
	got, err := ParsePasswdFields(strings.NewReader(etcPasswdFixture))
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		// the first root line wins, as for getpwnam
		"root":     "!",
		"daemon":   "!",
		"mqluser1": "!",
		"legacy":   "*",
		"ghost":    "!",
		"nofield":  "",
		"inline":   "XXXXXXXXXXXXX",
	}, got)
}

func TestPasswdMismatch(t *testing.T) {
	// Measured records: /etc/security/passwd of AIX 7.3 TL4 SP2 (placeholder
	// hashes), paired with the synthetic /etc/passwd above.
	records := parseFile(t, "testdata/passwd_aix73.txt")
	fields, err := ParsePasswdFields(strings.NewReader(etcPasswdFixture))
	require.NoError(t, err)

	missing, orphaned, unshadowed := PasswdMismatch(records, fields)
	assert.Equal(t, []string{"ghost"}, missing)
	assert.Equal(t, []string{"nopass"}, orphaned)
	assert.Equal(t, []string{"inline", "legacy", "nofield"}, unshadowed)
}

func TestPasswdMismatchConsistent(t *testing.T) {
	// Synthetic: files that agree yield empty lists, not nil.
	records, err := ParseStanzas(strings.NewReader("root:\n\tpassword = *\n"))
	require.NoError(t, err)
	missing, orphaned, unshadowed := PasswdMismatch(records, map[string]string{"root": "!"})
	assert.Equal(t, []string{}, missing)
	assert.Equal(t, []string{}, orphaned)
	assert.Equal(t, []string{}, unshadowed)
}

func TestInvalidPasswdAttributes(t *testing.T) {
	now := time.Unix(1800000000, 0)

	// Measured: the records of AIX 7.3 TL4 SP2 are all valid.
	records := parseFile(t, "testdata/passwd_aix73.txt")
	for _, name := range []string{"root", "daemon", "mqluser1", "legacy", "nopass"} {
		assert.Empty(t, InvalidPasswdAttributes(records.Get(name), now), name)
	}

	// Synthetic: the values pwdck rejects.
	bad, err := ParseStanzas(strings.NewReader(`notnumber:
	password = *
	lastupdate = yesterday
future:
	password = *
	lastupdate = 1900000000
badflag:
	password = *
	flags = ADMCHG,FORCE
both:
	password = *
	lastupdate = -5
	flags = NOEXPIRE
`))
	require.NoError(t, err)
	assert.Equal(t, []string{"lastupdate"}, InvalidPasswdAttributes(bad.Get("notnumber"), now))
	assert.Equal(t, []string{"lastupdate"}, InvalidPasswdAttributes(bad.Get("future"), now))
	assert.Equal(t, []string{"flags"}, InvalidPasswdAttributes(bad.Get("badflag"), now))
	assert.Equal(t, []string{"lastupdate", "flags"}, InvalidPasswdAttributes(bad.Get("both"), now))
}
