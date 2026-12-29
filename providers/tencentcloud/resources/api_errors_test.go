// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	tcerr "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/errors"

	"go.mondoo.com/mql/llx"
)

func TestClassifyError(t *testing.T) {
	// Synthetic: codes from the Error Codes section of the CAM API reference
	// (https://www.tencentcloud.com/document/api/598/32222), plus the SDK's
	// own ClientError codes; no target was available to produce them.
	cases := []struct {
		code string
		want llx.ErrorKind
	}{
		{"AuthFailure.UnauthorizedOperation", llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"UnauthorizedOperation", llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"UnauthorizedOperation.PermissionDenied", llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"AuthFailure.SecretIdNotFound", llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{"AuthFailure.SignatureFailure", llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{"AuthFailure.TokenFailure", llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{"RequestLimitExceeded", llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		{"RequestLimitExceeded.UinLimitExceeded", llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS},
		{"UnsupportedRegion", llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
		{"ResourceUnavailable.ServiceNotOpen", llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
		{"InternalError", llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{"InternalError.SystemError", llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{"ClientError.NetworkError", llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{"ServiceUnavailable", llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
		{"ClientError.ParseJsonError", llx.ErrorKind_ERROR_KIND_MALFORMED_DATA},
		// Request errors are the caller's mistake, not a refusal: unclassified.
		{"InvalidParameter", llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{"ResourceNotFound.UserNotExist", llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, c := range cases {
		t.Run(c.code, func(t *testing.T) {
			err := classifyError(tcerr.NewTencentCloudSDKError(c.code, "msg", "req"), "cam:ListUsers")
			assert.Equal(t, c.want, llx.KindOf(err))
			assert.ErrorContains(t, err, c.code, "the SDK error stays readable")
		})
	}
}

func TestClassifyErrorPermissionAndScope(t *testing.T) {
	// Synthetic: an SDK refusal carrying the named permission; no target showed this.
	forbidden := classifyError(tcerr.NewTencentCloudSDKError("AuthFailure.UnauthorizedOperation", "no", "r"), "cam:ListUsers")
	var e *llx.Error
	assert.True(t, errors.As(forbidden, &e))
	assert.Equal(t, []string{"cam:ListUsers"}, e.Permissions)
	assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_UNSPECIFIED, e.Scope, "one refused call says nothing about the others")

	unauth := classifyError(tcerr.NewTencentCloudSDKError("AuthFailure.SecretIdNotFound", "no", "r"), "cam:ListUsers")
	assert.True(t, errors.As(unauth, &e))
	assert.Equal(t, llx.ErrorScope_ERROR_SCOPE_ASSET, e.Scope, "an invalid credential fails every call on the asset")
}

func TestClassifyErrorPassesThroughNonSDKErrors(t *testing.T) {
	// Synthetic: a transport error that is not an SDK error; no target showed this.
	assert.NoError(t, classifyError(nil, "cam:ListUsers"))

	plain := errors.New("dial tcp: connection refused")
	assert.Same(t, plain, classifyError(plain, "cam:ListUsers"), "an error the SDK did not produce is not guessed at")
}
