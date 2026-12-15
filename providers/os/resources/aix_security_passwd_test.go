// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestAixSecurityPasswd(t *testing.T) {
	rt := newAixRuntime(t, aixPlatform, map[string]string{
		"/etc/security/passwd": "aix/testdata/passwd_aix73.txt",
	}, nil)
	r, err := CreateResource(rt, "aix.security.passwd", map[string]*llx.RawData{})
	require.NoError(t, err)
	list := r.(*mqlAixSecurityPasswd).GetList()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 5)

	byName := map[string]*mqlAixSecurityPasswdEntry{}
	for _, x := range list.Data {
		e := x.(*mqlAixSecurityPasswdEntry)
		byName[e.Name.Data] = e
		// no field carries the hash
		for _, v := range []string{e.State.Data, e.HashAlgorithm.Data} {
			assert.False(t, strings.Contains(v, "xxxx") || strings.Contains(v, "XXXX"), e.Name.Data)
		}
	}

	assert.Equal(t, "empty", byName["root"].State.Data)
	assert.True(t, byName["root"].LastUpdate.IsNull())

	u := byName["mqluser1"]
	assert.Equal(t, "hashed", u.State.Data)
	assert.Equal(t, "ssha512", u.HashAlgorithm.Data)
	assert.Equal(t, []any{"ADMCHG"}, u.Flags.Data)
	assert.Equal(t, time.Unix(1791571248, 0).UTC(), *u.LastUpdate.Data)

	assert.Equal(t, []any{"ADMIN", "NOCHECK"}, byName["legacy"].Flags.Data)
	assert.Equal(t, "missing", byName["nopass"].State.Data)
}

// newAixPasswdRuntime returns a mock AIX runtime with the measured
// /etc/security/passwd records and the given /etc/passwd.
func newAixPasswdRuntime(t *testing.T, etcPasswd string) *mqlAixSecurityPasswd {
	t.Helper()
	path := filepath.Join(t.TempDir(), "passwd")
	require.NoError(t, os.WriteFile(path, []byte(etcPasswd), 0o600))
	rt := newAixRuntime(t, aixPlatform, map[string]string{
		"/etc/security/passwd": "aix/testdata/passwd_aix73.txt",
		"/etc/passwd":          path,
	}, nil)
	r, err := CreateResource(rt, "aix.security.passwd", map[string]*llx.RawData{})
	require.NoError(t, err)
	return r.(*mqlAixSecurityPasswd)
}

func userNames(t *testing.T, list []any) []string {
	t.Helper()
	res := []string{}
	for _, x := range list {
		res = append(res, x.(*mqlUser).Name.Data)
	}
	return res
}

func TestAixSecurityPasswdConsistency(t *testing.T) {
	// Measured records (AIX 7.3 TL4 SP2: root, daemon, mqluser1, legacy,
	// nopass). Synthetic: /etc/passwd with a `!` user without a record
	// (ghost), a `*` user (legacy), an empty field (nofield), and no line for
	// nopass.
	p := newAixPasswdRuntime(t, "root:!:0:0::/:/usr/bin/ksh\n"+
		"daemon:!:1:1::/etc:\n"+
		"mqluser1:!:203:1::/home/mqluser1:/usr/bin/ksh\n"+
		"legacy:*:204:1::/home/legacy:/usr/bin/ksh\n"+
		"ghost:!:205:1::/home/ghost:/usr/bin/ksh\n"+
		"nofield::206:1::/home/nofield:/usr/bin/ksh\n")

	missing := p.GetMissing()
	require.NoError(t, missing.Error)
	assert.Equal(t, []string{"ghost"}, userNames(t, missing.Data))

	unshadowed := p.GetUnshadowed()
	require.NoError(t, unshadowed.Error)
	assert.Equal(t, []string{"legacy", "nofield"}, userNames(t, unshadowed.Data))

	orphaned := p.GetOrphaned()
	require.NoError(t, orphaned.Error)
	require.Len(t, orphaned.Data, 1)
	assert.Equal(t, "nopass", orphaned.Data[0].(*mqlAixSecurityPasswdEntry).Name.Data)
}

func TestAixSecurityPasswdMalformedLineIsNotDropped(t *testing.T) {
	// Synthetic: a `!` user without a record whose uid is not a number. The
	// /etc/passwd field parser accepts the line, the users resource rejects
	// it, so missing must fail instead of reporting an empty list.
	p := newAixPasswdRuntime(t, "root:!:0:0::/:/usr/bin/ksh\n"+
		"daemon:!:1:1::/etc:\n"+
		"mqluser1:!:203:1::/home/mqluser1:/usr/bin/ksh\n"+
		"legacy:!:204:1::/home/legacy:/usr/bin/ksh\n"+
		"nopass:!:207:1::/home/nopass:/usr/bin/ksh\n"+
		"ghost:!:notanumber:1::/home/ghost:/usr/bin/ksh\n")

	missing := p.GetMissing()
	require.Error(t, missing.Error)
	assert.Contains(t, missing.Error.Error(), "ghost")
}
