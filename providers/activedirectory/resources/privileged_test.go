// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGrantsPrivilege(t *testing.T) {
	// Synthetic: Protected Users is the one group of privilegedGroups whose
	// membership grants no privilege.
	for _, pg := range privilegedGroups {
		want := pg.Label != "Protected Users"
		if got := pg.grantsPrivilege(); got != want {
			t.Errorf("%s grantsPrivilege = %v, want %v", pg.Label, got, want)
		}
	}
}

const (
	testBaseDN         = "DC=child,DC=example,DC=com"
	testForestRootDN   = "DC=example,DC=com"
	testDomainAdminsDN = "CN=Domain Admins,CN=Users," + testBaseDN
	testNestedGroupDN  = "CN=Helpdesk Leads,OU=Groups," + testBaseDN
	testNestedAdminDN  = "CN=nested,OU=People," + testBaseDN
	testPrimaryAdminDN = "CN=primary,OU=People," + testBaseDN
)

// fakeDirectory answers the privileged group lookups of a child domain whose
// Domain Admins hold a nested group with one member, and one account by primary
// group. fail makes chosen searches return an error.
type fakeDirectory struct {
	t        *testing.T
	fail     func(base, filter string) error
	searches int
	cache    map[string]any
}

func (d *fakeDirectory) BaseDN() string        { return testBaseDN }
func (d *fakeDirectory) RootDomainDN() string  { return testForestRootDN }
func (d *fakeDirectory) DomainSID() string     { return testDomainSID }
func (d *fakeDirectory) RootDomainSID() string { return testRootDomainSID }
func (d *fakeDirectory) DomainNamingContexts() []string {
	return []string{testBaseDN, testForestRootDN}
}

func (d *fakeDirectory) CachedFetch(key string, fn func() (any, error)) (any, error) {
	if v, ok := d.cache[key]; ok {
		return v, nil
	}
	v, err := fn()
	if err != nil {
		return nil, err
	}
	if d.cache == nil {
		d.cache = map[string]any{}
	}
	d.cache[key] = v
	return v, nil
}

func (d *fakeDirectory) entry(dn, sid string, primaryGroupID string) *ldap.Entry {
	d.t.Helper()
	raw, err := sidStringToBytes(sid)
	require.NoError(d.t, err)
	return ldap.NewEntry(dn, map[string][]string{
		"objectSid":      {string(raw)},
		"primaryGroupID": {primaryGroupID},
	})
}

func (d *fakeDirectory) Search(req *ldap.SearchRequest) ([]*ldap.Entry, error) {
	d.searches++
	if d.fail != nil {
		if err := d.fail(req.BaseDN, req.Filter); err != nil {
			// the shape connection.PagedSearch returns
			return nil, fmt.Errorf("paged search failed: %w", err)
		}
	}
	if req.BaseDN != testBaseDN {
		return nil, nil
	}
	switch {
	case isGroupLookup(req.Filter):
		return []*ldap.Entry{d.entry(testDomainAdminsDN, testDomainSID+"-512", "")}, nil
	case isNestedGroupSearch(req.Filter):
		return []*ldap.Entry{d.entry(testNestedGroupDN, testDomainSID+"-1200", "")}, nil
	case isMemberSearch(req.Filter):
		return []*ldap.Entry{ldap.NewEntry(testNestedAdminDN, nil)}, nil
	case isPrimaryGroupSearch(req.Filter):
		return []*ldap.Entry{d.entry(testPrimaryAdminDN, testDomainSID+"-1300", "512")}, nil
	}
	return nil, fmt.Errorf("unexpected filter %s", req.Filter)
}

func isGroupLookup(filter string) bool { return strings.Contains(filter, "(objectSid=") }
func isNestedGroupSearch(filter string) bool {
	return strings.HasPrefix(filter, "(&(objectClass=group)(memberOf:")
}

func isMemberSearch(filter string) bool {
	return strings.HasPrefix(filter, "(&(objectCategory=person)(objectClass=user)(memberOf:")
}
func isPrimaryGroupSearch(filter string) bool { return strings.Contains(filter, "(primaryGroupID=") }

// All cases of the tests below are synthetic: they cover LDAP result codes that
// no test directory returned.

func TestBuildPrivilegedMembershipSets(t *testing.T) {
	sets, err := buildPrivilegedMembershipSets(&fakeDirectory{t: t})
	require.NoError(t, err)
	want := map[string]bool{testNestedAdminDN: true, testPrimaryAdminDN: true}
	assert.Equal(t, want, sets.DomainAdmins)
	assert.Equal(t, want, sets.AllPrivileged)
}

func TestBuildPrivilegedMembershipSetsToleratesAbsentContext(t *testing.T) {
	for _, code := range []uint16{ldap.LDAPResultNoSuchObject, ldap.LDAPResultReferral} {
		t.Run(ldap.LDAPResultCodeMap[code], func(t *testing.T) {
			dir := &fakeDirectory{t: t, fail: func(base, _ string) error {
				if base == testForestRootDN {
					return ldap.NewError(code, errors.New("not here"))
				}
				return nil
			}}
			sets, err := buildPrivilegedMembershipSets(dir)
			require.NoError(t, err)
			assert.True(t, sets.DomainAdmins[testNestedAdminDN])
			assert.True(t, sets.DomainAdmins[testPrimaryAdminDN])
		})
	}
}

func TestBuildPrivilegedMembershipSetsFailedSearch(t *testing.T) {
	searches := map[string]func(filter string) bool{
		"group lookup":   isGroupLookup,
		"nested groups":  isNestedGroupSearch,
		"members":        isMemberSearch,
		"primary groups": isPrimaryGroupSearch,
	}
	codes := map[string]uint16{
		"time limit":         ldap.LDAPResultTimeLimitExceeded,
		"size limit":         ldap.LDAPResultSizeLimitExceeded,
		"dropped connection": ldap.ErrorNetwork,
		"refused":            ldap.LDAPResultInsufficientAccessRights,
	}
	for search, matches := range searches {
		for failure, code := range codes {
			t.Run(search+"/"+failure, func(t *testing.T) {
				dir := &fakeDirectory{t: t, fail: func(_, filter string) error {
					if matches(filter) {
						return ldap.NewError(code, errors.New("failed"))
					}
					return nil
				}}
				sets, err := buildPrivilegedMembershipSets(dir)
				require.Error(t, err)
				assert.True(t, ldap.IsErrorWithCode(err, code), "the result code must stay readable")
				assert.Nil(t, sets, "a partial result must not be usable")

				// the failure is kept for the scan, and never replaced by a set
				done := dir.searches
				_, err = buildPrivilegedMembershipSets(dir)
				require.Error(t, err)
				assert.Equal(t, done, dir.searches, "each user would repeat the failed search")
			})
		}
	}
}
