// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mqlc

import (
	"bytes"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/types"
)

func TestRepeatedLiterals(t *testing.T) {
	ints := func(v ...int64) *llx.Primitive {
		items := make([]*llx.Primitive, len(v))
		for i := range v {
			items[i] = llx.IntPrimitive(v[i])
		}
		return llx.ArrayPrimitive(items, types.Int)
	}

	// Synthetic: the example from the PR review.
	assert.Equal(t, []string{"3"}, repeatedLiterals(ints(3, 3)))
	// Synthetic: a value repeated three times is reported once.
	assert.Equal(t, []string{"80"}, repeatedLiterals(ints(80, 80, 443, 80)))
	assert.Equal(t, []string{"80", "443"}, repeatedLiterals(ints(80, 443, 80, 443)))
	assert.Nil(t, repeatedLiterals(ints(80, 443)))

	strs := llx.ArrayPrimitive([]*llx.Primitive{
		llx.StringPrimitive("Update"), llx.StringPrimitive("Move"), llx.StringPrimitive("Update"),
	}, types.String)
	assert.Equal(t, []string{"Update"}, repeatedLiterals(strs))

	// Synthetic: the same bytes with another type are different values.
	mixed := llx.ArrayPrimitive([]*llx.Primitive{llx.IntPrimitive(1), llx.BoolPrimitive(true)}, types.Any)
	assert.Nil(t, repeatedLiterals(mixed))

	// Synthetic: references to other chunks repeat at runtime, not in the MQL.
	refs := llx.ArrayPrimitive([]*llx.Primitive{llx.RefPrimitiveV2(5), llx.RefPrimitiveV2(5)}, types.Int)
	assert.Nil(t, repeatedLiterals(refs))

	assert.Nil(t, repeatedLiterals(nil))
	assert.Nil(t, repeatedLiterals(llx.IntPrimitive(3)))
}

func TestContainsAllWarnsOnRepeatedLiteral(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = prev })

	conf := NewConfig(&versioned{ResourcesSchema: &resources.Schema{Resources: map[string]*resources.ResourceInfo{}}}, mql.DefaultFeatures)
	compile := func(q string) {
		_, err := Compile(q, nil, conf)
		require.NoError(t, err)
	}

	compile("[1,2,3,3,4,5].containsAll([3,3])")
	assert.Contains(t, buf.String(), "containsAll was called with a list that repeats 3")

	buf.Reset()
	compile("[1,2,3].containsAll([2,3])")
	assert.NotContains(t, buf.String(), "containsAll")

	buf.Reset()
	compile(`{"a": [1, 2]}["a"].containsAll([2,2])`)
	assert.Contains(t, buf.String(), "containsAll was called with a list that repeats 2")
}
