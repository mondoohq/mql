// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cam "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cam/v20190116"

	"go.mondoo.com/mql/llx"
)

func TestPasswordCharClasses(t *testing.T) {
	// Synthetic: codes per the PassWordRule data type
	// (https://www.tencentcloud.com/document/api/598/32230): A uppercase,
	// a lowercase, 1 number, ! symbol. The separator is not documented, so
	// both forms are covered.
	assert.Equal(t, []any{"uppercase", "lowercase", "number", "symbol"}, passwordCharClasses(strPtr("A,a,1,!")))
	assert.Equal(t, []any{"lowercase", "number"}, passwordCharClasses(strPtr("a1")))
	assert.Equal(t, []any{"number"}, passwordCharClasses(strPtr("1,1")), "a repeated code is listed once")
	assert.Equal(t, []any{}, passwordCharClasses(strPtr("")))
	assert.Equal(t, []any{}, passwordCharClasses(nil))
}

func TestExpiredPasswordBlocksLogin(t *testing.T) {
	// Synthetic: the documented PasswordExpirationInvalidation codes and an unknown one; no target showed this.
	one, two, other := int64(1), int64(2), int64(0)
	assert.Equal(t, true, expiredPasswordBlocksLogin(&one).Value)
	assert.Equal(t, false, expiredPasswordBlocksLogin(&two).Value)
	assert.Equal(t, llx.NilData, expiredPasswordBlocksLogin(&other), "an undocumented value is unknown, not false")
	assert.Equal(t, llx.NilData, expiredPasswordBlocksLogin(nil))
}

func TestCamPolicyType(t *testing.T) {
	// Synthetic: the documented policy Type codes and an unknown one; no target showed this.
	one, two, three := uint64(1), uint64(2), uint64(3)
	assert.Equal(t, "custom", camPolicyType(&one))
	assert.Equal(t, "preset", camPolicyType(&two))
	assert.Equal(t, "", camPolicyType(&three))
	assert.Equal(t, "", camPolicyType(nil))
}

func TestParsePolicyDocument(t *testing.T) {
	// Synthetic: CAM policy syntax version 2.0, as in the GetPolicy example
	// (https://www.tencentcloud.com/document/api/598/32222).
	doc, err := parsePolicyDocument(strPtr(`{"version":"2.0","statement":[{"effect":"allow","action":["*"],"resource":["*"]}]}`))
	require.NoError(t, err)
	m := doc.(map[string]any)
	assert.Equal(t, "2.0", m["version"])

	_, err = parsePolicyDocument(strPtr("not json"))
	assert.ErrorIs(t, err, llx.ErrMalformedData, "a malformed document is not an absent one")
	// Synthetic: the same document URL-encoded, with %20 and with + for a
	// space; no target showed this.
	for _, encoded := range []string{
		"%7B%22version%22%3A%222.0%22%2C%22statement%22%3A%5B%7B%22effect%22%3A%20%22allow%22%7D%5D%7D",
		"%7b%22version%22%3A%222.0%22%2C%22statement%22%3A%5B%7B%22effect%22%3A+%22allow%22%7D%5D%7D",
	} {
		doc, err = parsePolicyDocument(&encoded)
		require.NoError(t, err)
		assert.Equal(t, "2.0", doc.(map[string]any)["version"])
		assert.Equal(t, []any{map[string]any{"effect": "allow"}}, doc.(map[string]any)["statement"])
	}
	_, err = parsePolicyDocument(strPtr("%7Bnot json"))
	assert.ErrorIs(t, err, llx.ErrMalformedData)

	for _, absent := range []*string{strPtr(""), strPtr(" \n"), nil} {
		doc, err = parsePolicyDocument(absent)
		require.NoError(t, err)
		assert.Nil(t, doc)
	}

	// The other fields of a role with a malformed document stay readable.
	args := camRoleArgs(&cam.RoleInfo{RoleName: strPtr("ops"), PolicyDocument: strPtr("not json")})
	assert.ErrorIs(t, args["document"].Error, llx.ErrMalformedData)
	assert.Equal(t, "ops", args["name"].Value)
}

func TestCamGroupArgs(t *testing.T) {
	// Synthetic: GroupInfo shape from the ListGroups reference
	// (https://www.tencentcloud.com/document/api/598/32222).
	id := uint64(7)
	args := camGroupArgs(&cam.GroupInfo{GroupId: &id, GroupName: strPtr("ops"), CreateTime: strPtr("2022-01-01 08:00:00")})
	assert.Equal(t, "tencentcloud.cam.group/7", args["__id"].Value)
	assert.Equal(t, int64(7), args["groupId"].Value)
	assert.Equal(t, "ops", args["name"].Value)
	assert.Equal(t, llx.NilData, camGroupArgs(&cam.GroupInfo{GroupId: &id})["createdAt"], "no CreateTime is null, not year 1")
}

func TestChunks(t *testing.T) {
	// Synthetic: split points of the GetSecurityLastUsed batches.
	assert.Nil(t, chunks([]string{}, 10))
	assert.Equal(t, [][]int{{1, 2}, {3}}, chunks([]int{1, 2, 3}, 2))
	assert.Equal(t, [][]int{{1, 2}}, chunks([]int{1, 2}, 2))
}

func TestInvertMembership(t *testing.T) {
	// Synthetic: two groups sharing one member, and an empty group.
	got := invertMembership(map[uint64][]uint64{9: {1, 2}, 3: {1}, 5: {}})
	assert.Equal(t, map[uint64][]uint64{1: {3, 9}, 2: {9}}, got)
}

func TestPendingKeys(t *testing.T) {
	// Synthetic: a pending list with a duplicate and a key already read.
	used := time.Unix(1717200000, 0)
	done := map[string]*time.Time{"read": &used, "never": nil}
	assert.Equal(t, []string{"a", "b"}, pendingKeys([]string{"a", "read", "a", "never"}, done, "b"))
	assert.Equal(t, []string{"a"}, pendingKeys(nil, nil, "a"))
}

func TestSplitPolicyEntities(t *testing.T) {
	// Synthetic: unknown types and unparseable group ids are skipped.
	uin := uint64(5)
	rt := func(v uint64) *uint64 { return &v }
	e := splitPolicyEntities([]*cam.AttachEntityOfPolicy{
		{RelatedType: rt(1), Uin: &uin},
		{RelatedType: rt(1), Id: strPtr("not-a-uin")},
		{RelatedType: rt(2), Id: strPtr("x")},
		{RelatedType: rt(3), Id: strPtr("")},
		{RelatedType: rt(9), Id: strPtr("1")},
	})
	assert.Equal(t, []uint64{5}, e.userUins)
	assert.Empty(t, e.groupIDs)
	assert.Empty(t, e.roleIDs)
}
