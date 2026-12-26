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
// Synthetic: values that hold placeholders; no target showed this.
func TestAssessmentTemplate(t *testing.T) {
	p := PlainNoColorPrinter
	assert.Equal(t, "a $1 $1 b, is $1 $1", p.assessmentTemplate("a $0 b, is $0", []string{"$1 $1", "x"}))
	assert.Equal(t, "$1/$0", p.assessmentTemplate("$0/$1", []string{"$1", "$0"}))

	data := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"}
	assert.Equal(t, "b k a0 $", p.assessmentTemplate("$1 $10 $00 $", data))
}

// Synthetic: a dict nested deeper than any real document.
func TestPrinter_Data_deepDict(t *testing.T) {
	bundle := &llx.CodeBundle{CodeV2: &llx.CodeV2{}}
	nest := func(levels int) any {
		var v any = "leaf"
		for i := range levels {
			if i%2 == 0 {
				v = []any{v}
			} else {
				v = map[string]any{"k": v}
			}
		}
		return v
	}

	got := PlainNoColorPrinter.Data(types.Dict, nest(maxDictDepth), "", bundle, "")
	assert.Contains(t, got, `0: "leaf"`)

	got = PlainNoColorPrinter.Data(types.Dict, nest(9000), "", bundle, "")
	assert.NotContains(t, got, "leaf")
	assert.Contains(t, got, "0: {...}\n")
	assert.Less(t, len(got), 100_000)

	// the depth is counted per value, not over all values
	list := make([]any, 2*maxDictDepth)
	for i := range list {
		list[i] = []any{"leaf"}
	}
	got = PlainNoColorPrinter.Data(types.Dict, list, "", bundle, "")
	assert.NotContains(t, got, "...")
}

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
