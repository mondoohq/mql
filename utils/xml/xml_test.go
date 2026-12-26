// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package xml

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseJoinsText(t *testing.T) {
	res, err := Parse([]byte(`<a>one<b>x</b>two<!-- c -->three</a>`))
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"a": map[string]any{"b": "x", "__text": "one\ntwo\nthree"}}, res)
}

func TestParseNestingLimit(t *testing.T) {
	nested := func(n int) []byte {
		return []byte(strings.Repeat("<a>", n) + strings.Repeat("</a>", n))
	}
	_, err := Parse(nested(maxDepth))
	assert.NoError(t, err)
	_, err = Parse(nested(maxDepth + 1))
	assert.ErrorContains(t, err, "nested deeper")
}
