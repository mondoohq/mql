// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ibmcompute

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestUnixCurlParamsQuoting(t *testing.T) {
	assert.Equal(t, `-H "Authorization: Bearer abc.DEF_-" -v http://169.254.169.254/metadata/v1/instance`,
		unixCurlParams("abc.DEF_-", "metadata/v1/instance"))
	// Synthetic: a shell expands $ inside double quotes.
	assert.Equal(t, `-H 'Authorization: Bearer a$b' -v http://169.254.169.254/metadata/v1/instance`,
		unixCurlParams("a$b", "metadata/v1/instance"))
}
