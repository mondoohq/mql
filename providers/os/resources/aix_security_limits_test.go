// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func aixSecurityLimit(t *testing.T, name string) *mqlAixSecurityLimit {
	t.Helper()
	rt := newAixRuntime(t, aixPlatform, map[string]string{
		"/etc/security/limits": "aix/testdata/limits_aix73.txt",
	}, nil)
	r, err := NewResource(rt, "aix.security.limit", map[string]*llx.RawData{"name": llx.StringData(name)})
	require.NoError(t, err)
	return r.(*mqlAixSecurityLimit)
}

func TestAixSecurityLimit(t *testing.T) {
	// esaadmin sets its stack limits, the rest comes from default
	esa := aixSecurityLimit(t, "esaadmin")
	assert.Equal(t, int64(393216), esa.Stack.Data)
	assert.Equal(t, int64(393216), esa.StackHard.Data)
	assert.Equal(t, int64(2097151), esa.Core.Data, "inherited")
	assert.Equal(t, int64(-1), esa.Fsize.Data, "unlimited")

	// neither stanza sets core_hard
	root := aixSecurityLimit(t, "root")
	assert.True(t, root.CoreHard.IsNull())
	assert.Equal(t, int64(2000), root.Nofiles.Data)
}

// Measured: AIX 7.3 TL4 SP2 (7300-04-02), 2026-12-05. A user stanza with
// `nofiles = unlimited`, `rss = UNLIMITED` and `stack = 12345`: lsuser -a
// prints nofiles=2000 rss=65536 stack=12345, and the user's login shell
// reports ulimit -n 2000 and ulimit -m 32768 (65536 blocks). AIX ignores a
// value that is not a number and applies the default stanza's. 7.1 TL5 SP9
// and 7.2 TL5 SP13 did the same for nofiles = unlimited and fsize = lots.
func TestAixSecurityLimitNotANumberFallsBackToDefault(t *testing.T) {
	rt := newAixRuntime(t, aixPlatform, map[string]string{
		"/etc/security/limits": "aix/testdata/limits_unlimited_aix73.txt",
	}, nil)
	r, err := NewResource(rt, "aix.security.limit", map[string]*llx.RawData{"name": llx.StringData("mqluser1")})
	require.NoError(t, err)
	lim := r.(*mqlAixSecurityLimit)
	assert.Equal(t, int64(2000), lim.Nofiles.Data)
	assert.Equal(t, int64(65536), lim.Rss.Data)
	assert.Equal(t, int64(12345), lim.Stack.Data, "a number of its own wins")
	assert.Equal(t, int64(-1), lim.Fsize.Data, "inherited")
	assert.Equal(t, "unlimited", lim.Attributes.Data["nofiles"], "attributes keep the value as written")
}
