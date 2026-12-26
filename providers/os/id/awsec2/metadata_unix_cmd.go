// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package awsec2

import (
	"fmt"
	"strings"

	"go.mondoo.com/mql/providers/os/connection/shared"
)

const (
	baseUnix     = `-H %s -v %s`
	tokenURLUnix = `-H "X-aws-ec2-metadata-token-ttl-seconds: 21600" -X PUT "http://169.254.169.254/latest/api/token"`
)

func unixCurlParams(token, path string) string {
	return fmt.Sprintf(baseUnix, shared.ShellDoubleQuote("X-aws-ec2-metadata-token: "+token),
		shared.ShellEscape("http://169.254.169.254/latest/"+path))
}

func unixTokenCmdString() string {
	return "curl " + tokenURLUnix
}

func unixMetadataCmdString(token, metadataPath string) string {
	return fmt.Sprintf("curl %s", unixCurlParams(token, strings.TrimPrefix(metadataPath, "/")))
}
