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

// detachedCode is one block of calls on a first step, which stands for
// whatever value a test binds them to.
func detachedCode(calls ...*Chunk) *CodeV2 {
	chunks := []*Chunk{{Call: Chunk_PRIMITIVE, Primitive: NilPrimitive}}
	return &CodeV2{Blocks: []*Block{{Chunks: append(chunks, calls...)}}}
}

func call(id string, typ types.Type, args ...*Primitive) *Chunk {
	return &Chunk{Call: Chunk_FUNCTION, Id: id, Function: &Function{Type: string(typ), Binding: 1<<32 | 1, Args: args}}
}

func TestDetached(t *testing.T) {
	const first, second, third = 1<<32 | 1, 1<<32 | 2, 1<<32 | 3
	d := NewDetached()

	t.Run("a literal argument", func(t *testing.T) {
		code := detachedCode(call("=="+string(types.String), types.Bool, StringPrimitive("root")))
		f, err := DetachBuiltin(code, second, types.String)
		require.NoError(t, err)
		assert.Empty(t, f.Args)
		assert.Equal(t, types.Bool, f.Type)

		res, err := d.Call(f, StringData("root"), nil)
		require.NoError(t, err)
		assert.Equal(t, true, res.Value)
		res, err = d.Call(f, StringData("toor"), nil)
		require.NoError(t, err)
		assert.Equal(t, false, res.Value)
		// The builtin's own rule for a null.
		res, err = d.Call(f, &RawData{Type: types.String}, nil)
		require.NoError(t, err)
		assert.Equal(t, false, res.Value)
	})

	t.Run("an argument from another step", func(t *testing.T) {
		code := detachedCode(
			call("downcase", types.String),
			call("=="+string(types.String), types.Bool, RefPrimitiveV2(second)),
		)
		f, err := DetachBuiltin(code, third, types.String)
		require.NoError(t, err)
		assert.Equal(t, []uint64{second}, f.Args, "the caller is told which step's value to hand over")

		res, err := d.Call(f, StringData("a"), []*RawData{StringData("a")})
		require.NoError(t, err)
		assert.Equal(t, true, res.Value)
		res, err = d.Call(f, StringData("a"), []*RawData{StringData("b")})
		require.NoError(t, err)
		assert.Equal(t, false, res.Value)

		// An argument that failed is the builtin's to judge. This one asks
		// for its argument, so it fails with it.
		failed := errors.New("could not be read")
		_, err = d.Call(f, StringData("a"), []*RawData{{Type: types.String, Error: failed}})
		assert.ErrorIs(t, err, failed)
	})

	t.Run("a value of a dict", func(t *testing.T) {
		code := detachedCode(
			call("[]", types.Dict, StringPrimitive("key")),
			call("=="+string(types.Int), types.Bool, IntPrimitive(1)),
		)
		index, err := DetachBuiltin(code, second, types.Dict)
		require.NoError(t, err)
		equals, err := DetachBuiltin(code, third, types.Dict)
		require.NoError(t, err)

		res, err := d.Call(index, &RawData{Type: types.Dict, Value: map[string]any{"key": "1"}}, nil)
		require.NoError(t, err)
		assert.Equal(t, "1", res.Value)
		// A number in a string equals the number: the dict's rule, which
		// nobody has to write a second time.
		res, err = d.Call(equals, res, nil)
		require.NoError(t, err)
		assert.Equal(t, true, res.Value)

		res, err = d.Call(index, &RawData{Type: types.Dict, Value: map[string]any{}}, nil)
		require.NoError(t, err)
		assert.Nil(t, res.Value)
		_, err = d.Call(index, &RawData{Type: types.Dict, Value: int64(1)}, nil)
		assert.Error(t, err, "a number has no keys")
	})

	t.Run("the builtin is chosen by the type the value arrives with", func(t *testing.T) {
		code := detachedCode(
			call("=="+string(types.String), types.Bool, StringPrimitive("x")),
			call("downcase", types.String),
		)
		equals, err := DetachBuiltin(code, second, types.String)
		require.NoError(t, err)
		downcase, err := DetachBuiltin(code, third, types.String)
		require.NoError(t, err)

		// A null of no type knows == and nothing else.
		res, err := d.Call(equals, NilData, nil)
		require.NoError(t, err)
		assert.Equal(t, false, res.Value)
		_, err = d.Call(downcase, NilData, nil)
		assert.ErrorContains(t, err, "cannot find function 'downcase' for type 'null'")
	})

	t.Run("a resource against null", func(t *testing.T) {
		code := detachedCode(call("!="+string(types.Nil), types.Bool, NilPrimitive))
		f, err := DetachBuiltin(code, second, types.Resource("user"))
		require.NoError(t, err)
		res, err := d.Call(f, &RawData{Type: types.Resource("user")}, nil)
		require.NoError(t, err)
		assert.Equal(t, false, res.Value)
	})

	t.Run("a conversion", func(t *testing.T) {
		code := detachedCode(&Chunk{Call: Chunk_FUNCTION, Id: "int", Function: &Function{Type: string(types.Int), Args: []*Primitive{RefPrimitiveV2(first)}}})
		f, err := DetachBuiltin(code, second, types.Unset)
		require.NoError(t, err)
		assert.Equal(t, []uint64{first}, f.Args)
		res, err := d.Call(f, nil, []*RawData{StringData("42")})
		require.NoError(t, err)
		assert.Equal(t, int64(42), res.Value)

		code = detachedCode(&Chunk{Call: Chunk_FUNCTION, Id: "if", Function: &Function{Type: string(types.Int)}})
		_, err = DetachBuiltin(code, second, types.Unset)
		assert.ErrorIs(t, err, ErrNotDetachable)
	})

	t.Run("what needs the executor is refused", func(t *testing.T) {
		code := detachedCode(
			call("where", types.Array(types.Int), RefPrimitiveV2(first), FunctionPrimitive(2<<32)),
			call("length", types.Int),
			&Chunk{Call: Chunk_FUNCTION, Id: "$any", Function: &Function{Type: string(types.Bool), Binding: first, Nullability: Function_NULLABILITY_REQUIRED}},
		)
		_, err := DetachBuiltin(code, second, types.Array(types.Int))
		assert.ErrorIs(t, err, ErrNotDetachable, "a builtin that runs a block")
		_, err = DetachBuiltin(code, second, types.Resource("users"))
		assert.ErrorIs(t, err, ErrNotDetachable, "a builtin of a resource that runs a block")
		_, err = DetachBuiltin(code, 1<<32|4, types.Array(types.Int))
		assert.ErrorIs(t, err, ErrNotDetachable, "strict null handling")
		_, err = DetachBuiltin(code, third, types.Bool)
		assert.Error(t, err, "a builtin that does not exist")
		assert.NotErrorIs(t, err, ErrNotDetachable)
	})
}
