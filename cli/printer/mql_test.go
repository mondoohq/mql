// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package printer

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// Synthetic: null and set values of the types whose printing converted the
// value without a nil check; no query that yields a null of these types is
// known.
func TestPrinter_Data(t *testing.T) {
	bundle := &llx.CodeBundle{CodeV2: &llx.CodeV2{}}
	tests := []struct {
		name string
		typ  types.Type
		data any
		want string
	}{
		{"null score", types.Score, nil, "null"},
		{"empty score", types.Score, []byte{}, "null"},
		{"score", types.Score, []byte{0, 80}, "80"},
		{"null version", types.Version, nil, "null"},
		{"version", types.Version, "1.2.3", "1.2.3"},
		{"null ref", types.Ref, nil, "null"},
		{"ref to a block", types.Ref, uint64(1<<32 | 2), "ref<1,2>"},
		{"ref to a chunk", types.Ref, int32(5), "ref5"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got string
			assert.NotPanics(t, func() {
				got = PlainNoColorPrinter.Data(tt.typ, tt.data, "", bundle, "")
			})
			assert.Equal(t, tt.want, got)
		})
	}
}
