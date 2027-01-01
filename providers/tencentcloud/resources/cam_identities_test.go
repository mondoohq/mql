// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cam "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cam/v20190116"
)

func u64p(v uint64) *uint64 { return &v }

func TestMfaMethods(t *testing.T) {
	// Synthetic: LoginActionFlag fields from the data type reference
	// (https://www.tencentcloud.com/document/api/598/32230); a flag is on at 1.
	all := &cam.LoginActionFlag{
		Phone: u64p(1), Token: u64p(1), Stoken: u64p(1), Wechat: u64p(1),
		Mail: u64p(1), U2FToken: u64p(1), Passkey: u64p(1), Custom: u64p(1),
	}
	assert.Equal(t, []any{"phone", "hardToken", "softToken", "wechat", "email", "u2fToken", "passkey", "custom"}, mfaMethods(all))

	softOnly := &cam.LoginActionFlag{Phone: u64p(0), Stoken: u64p(1)}
	assert.Equal(t, []any{"softToken"}, mfaMethods(softOnly))

	assert.Equal(t, []any{}, mfaMethods(&cam.LoginActionFlag{Phone: u64p(0), Token: u64p(0)}), "all flags off is password only")
	assert.Equal(t, []any{}, mfaMethods(nil), "an absent flag object enables nothing")
}

func TestAccessKeyLastUsed(t *testing.T) {
	// Synthetic: SecretIdLastUsed shape from the GetSecurityLastUsed
	// reference (https://www.tencentcloud.com/document/api/598/32222).
	epoch := u64p(1717200000)
	assert.Equal(t, time.Unix(1717200000, 0).UTC(),
		*accessKeyLastUsed(&cam.SecretIdLastUsed{LastSecretUsedDate: epoch, LastUsedDate: strPtr("2020-01-01")}),
		"the precise timestamp wins over the delayed date")
	assert.Equal(t, time.Date(2024, 5, 31, 16, 0, 0, 0, time.UTC),
		*accessKeyLastUsed(&cam.SecretIdLastUsed{LastSecretUsedDate: u64p(0), LastUsedDate: strPtr("2024-06-01")}))
	assert.Nil(t, accessKeyLastUsed(&cam.SecretIdLastUsed{SecretId: strPtr("AKIDnever")}), "never used is null")
	assert.Nil(t, accessKeyLastUsed(nil))
}

func TestParseOwnerUin(t *testing.T) {
	// Synthetic: OwnerUin is a decimal string in the SDK's GetUserAppId
	// model; no target showed this value.
	uin, err := parseOwnerUin("100000000001")
	require.NoError(t, err)
	assert.Equal(t, uint64(100000000001), uin)

	// Synthetic: values no target showed. None may become UIN 0, which
	// ListAccessKeys would read as "the caller's own keys".
	for _, bad := range []string{"", "0", "abc", "-1"} {
		_, err := parseOwnerUin(bad)
		assert.Error(t, err, bad)
	}
}
