// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package stringx

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIndent(t *testing.T) {
	assert.Equal(t, "", Indent(2, ""))
	assert.Equal(t, "  a\n  \n  b\n", Indent(2, "a\r\n\nb"))

	long := strings.Repeat("x", 100_000)
	assert.Equal(t, "  "+long+"\n  end\n", Indent(2, long+"\nend"))
}
