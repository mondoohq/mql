// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package printer

import (
	"errors"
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

// Synthetic: control characters in every kind of text a value can hold; no
// target showed this.
func TestPrinter_Data_controlCharacters(t *testing.T) {
	bundle := &llx.CodeBundle{CodeV2: &llx.CodeV2{}}
	dict := map[string]any{"a\x1b[1A\nb": "c\x1b[1A"}
	tests := []struct {
		name string
		typ  types.Type
		data any
		want string
	}{
		{"string", types.String, "a\x1b[1Ab", `"a\x1b[1Ab"`},
		{"dict", types.Dict, dict, "{\n    a\\x1b[1A\\nb: \"c\\x1b[1A\"\n  }"},
		{"map", types.Map(types.String, types.String), dict, "{\n    a\\x1b[1A\\nb: \"c\\x1b[1A\"\n  }"},
		{"resource", types.Resource("file"), &llx.MockResource{Name: "file", ID: "/tmp/a\x1b[1A\nb"}, `/tmp/a\x1b[1A\nb`},
		{"version", types.Version, "1.0\x1b[1A\n2", `1.0\x1b[1A\n2`},
		{"regex", types.Regex, "a\x1b[1A\nb", `/a\x1b[1A\nb/`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, PlainNoColorPrinter.Data(tt.typ, tt.data, "", bundle, "  "))
		})
	}
}

// Synthetic: a value that spans several lines, at the top level and in a list.
func TestPrinter_Data_multiLineStrings(t *testing.T) {
	bundle := &llx.CodeBundle{CodeV2: &llx.CodeV2{}}
	value := "a\n[ok] true\n"
	assert.Equal(t, "\"a\n  [ok] true\n  \"",
		PlainNoColorPrinter.Data(types.String, value, "", bundle, ""))
	assert.Equal(t, "[\n  0: \"a\n    [ok] true\n    \"\n]",
		PlainNoColorPrinter.Data(types.Array(types.String), []any{value}, "", bundle, ""))
	assert.Equal(t, "[\n  0: \"a\n    [ok] true\n    \"\n]",
		PlainNoColorPrinter.Data(types.Dict, []any{value}, "", bundle, ""))
}

// Synthetic: a multi-line default field of a resource, and the source context of
// a resource; no target showed the control characters.
func TestPrinter_Data_controlCharactersInBlocks(t *testing.T) {
	bundle := &llx.CodeBundle{
		CodeV2: &llx.CodeV2{
			Blocks:    []*llx.Block{{Entrypoints: []uint64{1<<32 | 1}, Chunks: []*llx.Chunk{{Primitive: &llx.Primitive{Type: string(types.Resource("file"))}}}}},
			Checksums: map[uint64]string{1<<32 | 1: "field"},
		},
		AutoExpand: map[string]uint64{"list": 1 << 32},
		Labels: &llx.Labels{Labels: map[string]string{
			"field": "content", "path": "path", "content": "content",
		}},
	}
	got := PlainNoColorPrinter.Data(types.Resource("file"),
		map[string]any{"field": llx.StringData("a\x1b[1A\r\nb")}, "list", bundle, "")
	assert.Equal(t, "\n  a\\x1b[1A\n  b", got)

	bundle.Labels.Labels["field"] = "context"
	got = PlainNoColorPrinter.Data(types.Resource("file"),
		map[string]any{"field": &llx.RawData{Type: types.Block, Value: map[string]any{
			"path":    llx.StringData("/tmp/a\x1b[1A\nb"),
			"content": llx.StringData("c\x1b[1A\nd"),
		}}}, "list", bundle, "")
	assert.Equal(t, "\nin /tmp/a\\x1b[1A\\nb\nc\\x1b[1A\nd", got)
}

// Synthetic: an error text with control characters and several lines.
func TestPrinter_DataWithLabel_error(t *testing.T) {
	bundle := &llx.CodeBundle{CodeV2: &llx.CodeV2{}, Labels: &llx.Labels{}}
	r := &llx.RawData{Type: types.String, Error: errors.New("a\x1b[1A\n[ok] true")}
	assert.Equal(t, "a\\x1b[1A\n  [ok] true\nnull", PlainNoColorPrinter.DataWithLabel(r, "", bundle, ""))
}
