// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package llx_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/exec"
	"go.mondoo.com/mql/exec/vm"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
)

// elementDoc has values a string function works on, and in each collection one
// that it does not work on.
const elementDoc = `parse.json(content: '{` +
	`"list": [{"a": "X"}, {"a": ["x"]}, {"a": "Y"}], ` +
	`"pairs": {"one": "X", "two": ["x"]}, ` +
	`"tree": {"b": ["X", {"c": 1}]}, ` +
	`"ports": [22, "ssh"]}').params`

// The first entrypoint of a query, run on the classic executor and on the vm.
func runFirst(t *testing.T, rt llx.Runtime, query string, features ...mql.Feature) (classic, onVM *llx.RawData) {
	t.Helper()
	run := func(useVM bool) *llx.RawData {
		active := append(mql.Features{}, testutils.Features...)
		for _, f := range features {
			active = append(active, byte(f))
		}
		if useVM {
			active = append(active, byte(mql.VMExecutor))
		}
		bundle, err := mqlc.Compile(query, nil, mqlc.NewConfigFrom(rt, active))
		require.NoError(t, err)
		before := vm.ReportCounts().Ran
		results, err := exec.ExecuteCode(rt, bundle, nil, active)
		require.NoError(t, err)
		if useVM {
			require.Equal(t, before+1, vm.ReportCounts().Ran, "the vm has to take the query")
		}
		res := results[bundle.CodeV2.Checksums[bundle.CodeV2.Entrypoints()[0]]]
		require.NotNil(t, res)
		return res.Data
	}
	return run(false), run(true)
}

func TestElementErrors(t *testing.T) {
	// failed stands for a result that has an error and no value.
	failed := errors.New("failed")
	type M = map[string]any

	for _, test := range []struct {
		name, query string
		// off is the result without the feature, on the result with it.
		off, on any
	}{
		{"none, no match", `.list.none(_["a"].downcase == "z")`, true, failed},
		{"none, a match", `.list.none(_["a"].downcase == "x")`, false, false},
		{"any, no match", `.list.any(_["a"].downcase == "z")`, false, failed},
		{"any, a match", `.list.any(_["a"].downcase == "x")`, true, true},
		{"contains, no match", `.list.contains(_["a"].downcase == "z")`, false, failed},
		{"one, no match", `.list.one(_["a"].downcase == "z")`, false, failed},
		{"one, a match", `.list.one(_["a"].downcase == "x")`, true, failed},
		{"one, two matches", `.list.one(_["a"].downcase != "z")`, false, false},
		// The element that cannot be judged fails it in any case.
		{"all", `.list.all(_["a"].downcase != "z")`, false, false},
		{"length of a filter", `.list.where(_["a"].downcase == "z").length`, int64(0), failed},
		{"a filter is empty", `.list.where(_["a"].downcase == "z") == empty`, true, failed},
		// What the first filter kept says nothing about the second.
		{"a filter on a filter", `.list.where(_["a"].downcase == "x").none(_["a"] == "X")`, false, failed},
		{"every element can be judged", `.list.none(_["a"] == "z")`, true, true},
		{"length of a map", `.list.map(_["a"].downcase).length`, int64(2), failed},
		{"map of a dict, no match", `.pairs.none(value.downcase == "z")`, true, failed},
		{"map of a dict, a match", `.pairs.none(value.downcase == "x")`, false, false},
		{"recurse", `.tree.recurse(_.downcase == "x").length`, int64(1), failed},
		{"recurse, then a quantifier", `.tree.recurse(_.downcase == "x").none(_ == "Y")`, true, failed},
		{"the result is used", `.list.none(_["a"].downcase == "z") == false`, false, failed},

		{"notIn, one element is in the argument", `.ports.notIn(["ssh"])`, true, false},
		{"notIn compares like ==", `.ports.notIn(["22"])`, true, false},
		{"notIn, no element is", `.ports.notIn(["80"])`, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			rt := testutils.LinuxMock()
			check := func(want any, features ...mql.Feature) {
				t.Helper()
				classic, onVM := runFirst(t, rt, elementDoc+test.query, features...)
				for name, got := range map[string]*llx.RawData{"classic": classic, "vm": onVM} {
					if want == failed {
						assert.Error(t, got.Error, name)
						assert.Nil(t, got.Value, name)
						continue
					}
					assert.NoError(t, got.Error, name)
					assert.Equal(t, want, got.Value, name)
				}
				if classic.Error != nil && onVM.Error != nil {
					assert.Equal(t, classic.Error.Error(), onVM.Error.Error())
				}
			}
			check(test.off)
			check(test.on, mql.ElementErrors)
		})
	}

	t.Run("a list of strings", func(t *testing.T) {
		rt := testutils.LinuxMock()
		for query, want := range map[string][2]bool{
			`["3des", "aes"].notIn(["3des"])`: {true, false},
			`["aes"].notIn(["3des"])`:         {true, true},
			`["3des"].notIn(["3des"])`:        {false, false},
			`[].notIn(["3des"])`:              {false, true},
			// in is the same either way.
			`["3des", "aes"].in(["3des"])`: {false, false},
		} {
			for i, features := range [][]mql.Feature{nil, {mql.ElementErrors}} {
				classic, onVM := runFirst(t, rt, query, features...)
				assert.Equal(t, want[i], classic.Value, query)
				assert.Equal(t, want[i], onVM.Value, query)
			}
		}
	})

	t.Run("what was read stays next to the error", func(t *testing.T) {
		rt := testutils.LinuxMock()
		for query, want := range map[string]any{
			`.list.where(_["a"].downcase == "x")`: []any{M{"a": "X"}},
			`.pairs.where(value.downcase == "x")`: M{"one": "X"},
			`.list.map(_["a"].downcase)`:          []any{"x", "y"},
		} {
			classic, onVM := runFirst(t, rt, elementDoc+query)
			for _, got := range []*llx.RawData{classic, onVM} {
				assert.NoError(t, got.Error, query)
				assert.Equal(t, want, got.Value, query)
			}
			classic, onVM = runFirst(t, rt, elementDoc+query, mql.ElementErrors)
			for _, got := range []*llx.RawData{classic, onVM} {
				assert.Error(t, got.Error, query)
				assert.Equal(t, want, got.Value, query)
			}
		}
	})
}

// The recorded kubelet system has 124 processes. The executable of four of them
// cannot be read.
func TestElementErrorsInAListResource(t *testing.T) {
	rt := testutils.KubeletMock()
	failed := errors.New("failed")
	for _, test := range []struct {
		query   string
		off, on any
	}{
		{`processes.none(executable == "nope")`, true, failed},
		{`processes.none(executable == "/sbin/init")`, false, false},
		{`processes.any(executable == "/sbin/init")`, true, true},
		{`processes.any(executable == "nope")`, false, failed},
		{`processes.one(executable == "/sbin/init")`, true, failed},
		{`processes.one(executable != "/sbin/init")`, false, false},
		{`processes.all(executable != "nope")`, false, false},
		{`processes.list.none(executable == "nope")`, true, failed},
		{`processes.where(executable == "nope").length`, int64(0), failed},
		{`processes.where(executable != "nope").list.length`, int64(120), failed},
		{`processes.map(executable).length`, int64(124), failed},
		{`processes.none(pid == 0)`, true, true},
	} {
		t.Run(test.query, func(t *testing.T) {
			for i, want := range []any{test.off, test.on} {
				var features []mql.Feature
				if i == 1 {
					features = append(features, mql.ElementErrors)
				}
				classic, onVM := runFirst(t, rt, test.query, features...)
				for name, got := range map[string]*llx.RawData{"classic": classic, "vm": onVM} {
					if want == failed {
						assert.Error(t, got.Error, name)
						continue
					}
					assert.NoError(t, got.Error, name)
					assert.Equal(t, want, got.Value, name)
				}
			}
		})
	}

	t.Run("a block runs on what was kept and has the error", func(t *testing.T) {
		classic, onVM := runFirst(t, rt, `processes.where(executable == "/sbin/init") { pid }`, mql.ElementErrors)
		for name, got := range map[string]*llx.RawData{"classic": classic, "vm": onVM} {
			assert.Error(t, got.Error, name)
			assert.Len(t, got.Value, 1, name)
		}
	})
}

func TestJoinElementErrors(t *testing.T) {
	a, b := errors.New("a"), errors.New("b")
	assert.NoError(t, llx.JoinElementErrors(nil))
	assert.NoError(t, llx.JoinElementErrors([]error{nil, nil}))

	// One message is one error, which keeps its kind.
	refused := llx.Forbidden(errors.New("no"))
	joined := llx.JoinElementErrors([]error{nil, refused, llx.Forbidden(errors.New("no"))})
	assert.ErrorIs(t, joined, llx.ErrForbidden)

	// Several do not depend on the order of the elements.
	assert.Equal(t, "2 errors occurred:\n\t* a\n\t* b\n", llx.JoinElementErrors([]error{b, a, b}).Error())
}

func TestQuantifierOfKept(t *testing.T) {
	for _, test := range []struct {
		id              string
		kept            int
		answer, decided bool
	}{
		{"$none", 0, false, false},
		{"$none", 1, false, true},
		{"$any", 0, true, false},
		{"$any", 1, true, true},
		{"$one", 0, false, false},
		{"$one", 1, false, false},
		{"$one", 2, false, true},
		{"$all", 1, false, false},
	} {
		answer, decided := llx.QuantifierOfKept(test.id, test.kept)
		assert.Equal(t, test.decided, decided, "%s of %d", test.id, test.kept)
		if decided {
			assert.Equal(t, test.answer, answer, "%s of %d", test.id, test.kept)
		}
	}
}
