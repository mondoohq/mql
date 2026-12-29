// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package llx

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/types"
)

func TestDereferenceWithErrors(t *testing.T) {
	refused := errors.New("refused")
	gaps := []*Error{Forbidden(nil, WithScope(ErrorScope_ERROR_SCOPE_PARTITION, "eu-west-1"))}
	bundle := &CodeBundle{Labels: &Labels{Labels: map[string]string{"f": "field"}}, CodeV2: &CodeV2{}}

	for name, test := range map[string]struct {
		typ         types.Type
		value, want any
	}{
		"block": {types.Block, map[string]any{"f": &RawData{Type: types.String, Value: "x"}}, map[string]any{"field": "x"}},
		"array": {types.Array(types.String), []any{"x"}, []any{"x"}},
		"map":   {types.Map(types.String, types.String), map[string]any{"k": "x"}, map[string]any{"k": "x"}},
		// A shared value, which must not be changed.
		"dict": {types.Dict, true, true},
		"null": {types.Block, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			raw := &RawData{Type: test.typ, Value: test.value, Error: refused, CoverageGaps: gaps}
			res, err := raw.DereferenceWithErrors("c", bundle)
			require.NoError(t, err)
			assert.Equal(t, test.want, res.Value)
			assert.Equal(t, refused, res.Error)
			assert.Equal(t, gaps, res.CoverageGaps)
		})
	}
	assert.NoError(t, BoolTrue.Error)
}
