// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package awsec2

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestUnixCurlParamsQuoting(t *testing.T) {
	assert.Equal(t, `-H "X-aws-ec2-metadata-token: abc_-==" -v http://169.254.169.254/latest/meta-data/local-ipv4`,
		unixCurlParams("abc_-==", "meta-data/local-ipv4"))
	// Synthetic: a shell expands $ and splits at the space.
	assert.Equal(t, `-H 'X-aws-ec2-metadata-token: a$b' -v 'http://169.254.169.254/latest/meta-data/tags/instance/a b'`,
		unixCurlParams("a$b", "meta-data/tags/instance/a b"))
}
