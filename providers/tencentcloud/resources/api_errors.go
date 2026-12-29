// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strings"

	tcerr "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/errors"

	"go.mondoo.com/mql/llx"
)

// sdkErrorCode returns the error code of a Tencent Cloud SDK error. Every
// service answer that carries an error, and every transport failure the SDK
// wraps, is a *TencentCloudSDKError. ok is false for anything else.
func sdkErrorCode(err error) (code string, ok bool) {
	var sdkErr *tcerr.TencentCloudSDKError
	if !errors.As(err, &sdkErr) {
		return "", false
	}
	return sdkErr.Code, true
}

// unauthenticatedCodes are the codes Tencent Cloud returns when the request
// signature or credential itself is invalid. They fail every call on the
// connection the same way.
var unauthenticatedCodes = map[string]bool{
	"AuthFailure.SecretIdNotFound":     true,
	"AuthFailure.SignatureFailure":     true,
	"AuthFailure.SignatureExpire":      true,
	"AuthFailure.TokenFailure":         true,
	"AuthFailure.InvalidSecretId":      true,
	"AuthFailure.InvalidAuthorization": true,
	"AuthFailure.MFAFailure":           true,
}

// isForbiddenCode reports whether a code says the credential is valid but not
// permitted to make the call.
func isForbiddenCode(code string) bool {
	return code == "AuthFailure.UnauthorizedOperation" ||
		code == "UnauthorizedOperation" ||
		strings.HasPrefix(code, "UnauthorizedOperation.") ||
		code == "AuthFailure.UnauthorizedOperation.NoPermission"
}

// isNotApplicableCode reports whether a code says the API or service is not
// offered here: the region does not support it, or the account never
// activated the service.
func isNotApplicableCode(code string) bool {
	return code == "UnsupportedRegion" ||
		code == "InvalidParameterValue.UnsupportedRegion" ||
		strings.HasSuffix(code, ".ServiceNotOpen") ||
		strings.HasSuffix(code, ".ServiceNotActivated") ||
		code == "ResourceUnavailable.ServiceNotOpen"
}

// classifyError maps a refused Tencent Cloud API call to its ADR 046 kind,
// naming the permission the call needs (for example cam:ListUsers). An error
// the classifier cannot place is returned unchanged.
func classifyError(err error, permission string) error {
	if err == nil {
		return nil
	}
	code, ok := sdkErrorCode(err)
	if !ok {
		return err
	}
	switch {
	case unauthenticatedCodes[code]:
		// An invalid credential fails every later call on the asset too.
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case isForbiddenCode(code):
		if permission == "" {
			return llx.Forbidden(err)
		}
		return llx.Forbidden(err, llx.WithPermissions(permission))
	case strings.HasPrefix(code, "RequestLimitExceeded"):
		return llx.TooManyRequests(err)
	case isNotApplicableCode(code):
		return llx.NotApplicable(err)
	case code == "ClientError.ParseJsonError":
		return llx.MalformedData(err)
	case code == "ServiceUnavailable":
		// InternalError and ClientError.NetworkError (which also covers a
		// timeout, without its cause) stay unclassified, like a 500 and a 504.
		return llx.Unavailable(err)
	}
	return err
}
