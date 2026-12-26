// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package vm_test

import (
	"context"
	"errors"
	. "go.mondoo.com/mql/exec/vm"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/exec"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
	"go.mondoo.com/mql/types"
)

func init() { zerolog.SetGlobalLevel(zerolog.ErrorLevel) }

func compileBundle(t testing.TB, rt llx.Runtime, query string) *llx.CodeBundle {
	t.Helper()
	bundle, err := mqlc.Compile(query, nil, mqlc.NewConfigFrom(rt, mql.DefaultFeatures))
	require.NoError(t, err, query)
	return bundle
}

// classic runs a query the way MQL runs it today and returns its one result.
func classic(t testing.TB, rt llx.Runtime, bundle *llx.CodeBundle) *llx.RawData {
	t.Helper()
	raw, err := exec.ExecuteCode(rt, bundle, nil, mql.DefaultFeatures)
	require.NoError(t, err)
	results := llx.ReturnValuesV2(bundle, func(checksum string) (*llx.RawResult, bool) {
		res, ok := raw[checksum]
		return res, ok
	})
	require.Len(t, results, 1)
	res, err := results[0].Data.Dereference(results[0].CodeID, bundle)
	require.NoError(t, err)
	return res
}

// The queries the VM takes. Each is run by both executors on the same
// recorded Linux system, and the results have to be the same value.
var supported = []string{
	// fields and resource creation
	`user(uid: 0).name`,
	`user(uid: 0).uid`,
	`user(uid: 0).enabled`,
	`users.length`,
	`users.list.length`,
	// equality, with and without a match
	`user(uid: 0).name == "root"`,
	`user(uid: 0).name == "toor"`,
	`user(uid: 0).name != "root"`,
	`user(uid: 0).name != "toor"`,
	`user(uid: 0).uid == 0`,
	`user(uid: 0).uid != 0`,
	`user(uid: 0).enabled == false`,
	`user(uid: 0).enabled != false`,
	// regular expressions
	`user(uid: 0).name == /ro+t/`,
	`user(uid: 0).name == /^oo/`,
	`user(uid: 0).name != /^oo/`,
	// null
	`user(uid: 0).name == null`,
	`user(uid: 0).name != null`,
	`user(uid: 0).shell`,
	`user(uid: 0).shell.length`,
	`sshd.config.params["AlsoMissing"]`,
	`user(uid: 0).shell == null`,
	`user(uid: 0).shell == "/bin/bash"`,
	`user(uid: 0).shell != "/bin/bash"`,
	// ordering
	`user(uid: 0).uid < 1`,
	`user(uid: 0).uid <= 0`,
	`user(uid: 0).uid > 0`,
	`user(uid: 0).uid >= 1`,
	// strings
	`user(uid: 0).name.contains("oo")`,
	`user(uid: 0).name.contains("xx")`,
	`user(uid: 0).name.length`,
	`user(uid: 0).name.length > 2`,
	// logic, each side deciding and not deciding
	`user(uid: 0).name == "root" && user(uid: 0).uid == 0`,
	`user(uid: 0).name == "root" && user(uid: 0).uid == 1`,
	`user(uid: 0).name == "toor" && user(uid: 0).uid == 0`,
	`user(uid: 0).name == "root" || user(uid: 0).uid == 1`,
	`user(uid: 0).name == "toor" || user(uid: 0).uid == 0`,
	`user(uid: 0).name == "toor" || user(uid: 0).uid == 1`,
	`user(uid: 0).name == "root" && user(uid: 0).uid == 0 && user(uid: 0).enabled == false`,
	// loops and quantifiers
	`users.where(uid == 0).length`,
	`users.where(uid == 0).length > 0`,
	`users.where(uid < 0).length`,
	`users.where(uid >= 0 && name != "root").length`,
	`users.all(uid >= 0)`,
	`users.all(uid == 0)`,
	`users.any(uid == 0)`,
	`users.any(name == "nobody-has-this-name")`,
	`users.none(name == "nobody-has-this-name")`,
	`users.none(uid == 0)`,
	`users.one(uid == 0)`,
	`users.one(uid >= 0)`,
	`users.any(uid == 0 || name == "root")`,
	`users.where(uid < 100).none(name == /x/)`,
	`users.where(uid < 100).where(name == /^r/).length`,
	`users.map(name)`,
	`users.map(uid)`,
	`users.where(uid == 0).map(name)`,
	`users.map(name).contains("root")`,
	`users.map(name).contains("nobody-has-this-name")`,
	`["sh", "bash"].contains(user(uid: 0).shell)`,
	`["root", "admin"].contains(user(uid: 0).name)`,
	// maps
	`sshd.config.params["UsePAM"]`,
	`sshd.config.params["UsePAM"] == "yes"`,
	`sshd.config.params["NoSuchParameter"]`,
	`sshd.config.params["NoSuchParameter"] == null`,
	`sshd.config.params["NoSuchParameter"] == "yes" || user(uid: 0).name == "root"`,

	// From here on: operations without an instruction of their own, which
	// run as the classic executor's builtin.
	// strings and numbers
	`user(uid: 0).uid + 1`,
	`user(uid: 0).name == 0`,
	`user(uid: 0).name.downcase`,
	`user(uid: 0).name.upcase == "ROOT"`,
	`user(uid: 0).name + "!"`,
	`user(uid: 0).name.in(["root", "admin"])`,
	`user(uid: 0).name.in(["admin"])`,
	`user(uid: 0).name != empty`,
	`user(uid: 0).shell == empty`,
	`"a,b,c".split(",").length`,
	`user(uid: 0).uid * 2 + 1 == 1`,
	// arrays
	`[1, 2, 3].first`,
	`[1, 2, 3].last`,
	`[1, 2, 3] != empty`,
	`[] == empty`,
	`users.map(name) != empty`,
	`users.map(name).first`,
	`users.map(uid).contains(0)`,
	`[1, 2, 3] == [1, 2, 3]`,
	`["a", "b"].join(",")`,
	// maps
	`sshd.config.params.keys.length > 0`,
	`sshd.config.params.length > 0`,
	`sshd.config.params != empty`,

	// resources against null and empty
	`user(uid: 0) != null`,
	`user(uid: 0) == null`,
	`sshd.config.file != empty`,
	`parse.date("2023-12-23T00:00:00Z") < parse.date("2024-01-01T00:00:00Z")`,
	// conversions
	`int("42") + 1`,
	`string(user(uid: 0).uid) == "0"`,
	`semver("1.2.3") < semver("1.10.0")`,
	`typeof(user(uid: 0).uid)`,
	// arrays with values of other steps in them
	`[user(uid: 0).name, "x"].contains("root")`,
	`[user(uid: 0).uid, 5] == [0, 5]`,
	`[user(uid: 0).uid, 5].length`,
	// variables
	"v = user(uid: 0).uid\nv == 0",
	"v = user(uid: 0).uid\nv + v",
	"small = users.where(uid < 2)\nsmall.where(name == \"root\").length",
	// values that depend on a condition
	`return [1, 2]`,
	`if (user(uid: 0).uid == 0) { return "a" } return "b"`,
	`if (user(uid: 0).uid == 1) { return "a" } return "b"`,
	`if (user(uid: 0).uid == 1) { return "a" }`,
	`if (user(uid: 0).uid == 1) { return 1 } else if (user(uid: 0).name == "root") { return 2 } else { return 3 }`,
	`if (user(uid: 0).uid == 1) { return 1 } else if (user(uid: 0).name == "toor") { return 2 } else { return 3 }`,
	`switch(user(uid: 0).uid) { case _ > 5: return "big"; case _ == 0: return "zero"; default: return "other" }`,
	`switch(user(uid: 0).uid) { case _ > 5: return "big"; case _ == 3: return "three"; default: return "other" }`,
	`switch(user(uid: 0).uid) { case _ > 5: return "big" }`,
	`switch { case user(uid: 0).uid == 1: return 1; default: return 2 }`,
	`switch { default: return 2; case user(uid: 0).uid == 0: return 1 }`,

	// the builtins that run a block
	doc + `["l"].map(_ + 1)`,
	doc + `["objs"].map(_["name"])`,
	doc + `["objs"].map(_["missing"])`,
	doc + `["missing"].map(_["name"])`,
	doc + `.recurse(_ == "x").length`,
	doc + `.recurse(_["on"] == true).length`,
	`sshd.config.params.where(key == "UsePAM").length`,
	`sshd.config.params.where(value == "yes").length > 0`,
	`sshd.config.params.none(key == "NoSuchParameter")`,
	`users.list.duplicates(uid).none()`,
	`users.list.duplicates(uid).length`,
	`users.list.duplicates(shell).map(name)`,
	`users.list.duplicates(uid).none(uid != 0)`,
	`groups.list.duplicates(name).length`,
	// conditions that are not a bool, and other conversions
	`if (user(uid: 0).uid) { return 1 } return 2`,
	`if (user(uid: 0).name) { return 1 } return 2`,
	`if (users.where(uid == 99999).map(name)) { return 1 } return 2`,
	`ip("10.0.0.1").version`,
	`ip(user(uid: 0).name) == null`,

	// Shapes that, one after another, broke the classic executor's handling
	// of references between steps (see REFERENCES.md). Here a reference is a
	// slot decided when the program is compiled, and these are just queries.
	`users.all(name.split(",").map(_.trim).length > 0)`,                     // a value "not computed" inside all()
	"diff = users.length - 1\ndiff > 0",                                     // an error or value lost through a variable
	"x = users.length\nx > 0",                                               // a variable reported as a result of its own
	`[[1, 2], [3]].flat.map(_ + 1)`,                                         // a type lost through map and flat
	`users.where(name == "nobody-has-this-name").map(name)`,                 // map over an empty filter
	`users.where(name == "nobody-has-this-name").map(name).where(_ == "a")`, // and a filter over that
	`users.where(uid < 2).map(group).map(name)`,                             // a resource type kept through map
	`[user(uid: 0).name, user(uid: 0).shell]`,                               // references inside an array
	`{"name": user(uid: 0).name, "n": 1}`,                                   // and inside a map
	`{"name": user(uid: 0).name}["name"]`,
	`if (user(uid: 0).uid == 0) { return user(uid: 0).name } return user(uid: 0).shell`, // the result of an if

	// dicts: values whose type is only known when they are there
	doc + `["n"] == 1`,
	doc + `["n"] != 1`,
	doc + `["n"] >= 1`,
	doc + `["n"] < 1`,
	doc + `["n"] == "1"`,
	doc + `["s"] == "Text"`,
	doc + `["s"] != "Text"`,
	doc + `["s"] == /^Te/`,
	doc + `["s"] != /^Te/`,
	doc + `["s"].length`,
	doc + `["s"].downcase == "text"`,
	doc + `["s"] != empty`,
	doc + `["s"] == empty`,
	doc + `["t"] == true`,
	doc + `["t"] != true`,
	doc + `["f"] == false`,
	doc + `["zero"] == null`,
	doc + `["zero"] != null`,
	doc + `["zero"] == empty`,
	doc + `["missing"] == null`,
	doc + `["missing"] == empty`,
	doc + `["missing"] != empty`,
	doc + `["missing"]["deeper"] == null`,
	doc + `["missing"]["deeper"] == "x"`,
	doc + `["missing"].length`,
	doc + `["m"]["k"] == "v"`,
	doc + `["m"]["nope"] == "v"`,
	doc + `["m"] != empty`,
	doc + `["m"].length`,
	doc + `["m"].keys.length`,
	doc + `["l"].length`,
	doc + `["l"] != empty`,
	doc + `["l"][0] == 1`,
	doc + `["l"].first == 1`,
	doc + `["l"].contains(_ == 2)`,
	doc + `["l"].contains(_ == 9)`,
	doc + `["l"].all(_ > 0)`,
	doc + `["l"].all(_ > 1)`,
	doc + `["l"].any(_ == 3)`,
	doc + `["l"].any(_ == 9)`,
	doc + `["l"].none(_ == 9)`,
	doc + `["l"].none(_ == 1)`,
	doc + `["l"].one(_ == 1)`,
	doc + `["l"].where(_ > 1).length`,
	doc + `["l"].where(_ > 9).length`,
	doc + `["objs"].all(_["on"] == true)`,
	doc + `["objs"].any(_["on"] == true)`,
	doc + `["objs"].where(_["on"] == true).length`,
	doc + `["objs"].none(_["name"] == "c")`,
	doc + `["objs"].all(_["name"] != empty && _["name"] != "zzz")`,
	doc + `["objs"].all(_["tags"].any(_ == "x"))`,
	doc + `["objs"].any(_["tags"].all(_ == "x"))`,
	// a filter over a map keeps entries, over a string treats it as a list
	doc + `["m"].where(_ == "v").length`,
	doc + `["s"].any(_ == "Text")`,
	doc + `["s"].none(_ == "other")`,
	// but if all the filter does is compare, it looks into the string
	doc + `["s"].where(_ == "Te")`,
	doc + `["s"].where(_ == "nope")`,
	doc + `["s"].contains(_ == "ex")`,
	doc + `["s"].contains(_ == "nope")`,
	`users.where(uid == 0) != empty`,
	// keys with dots in them are found by walking the path
	doc + `.com.example.app.enabled == true`,
	doc + `.com.example.app.missing == null`,
	doc + `.com.example.nothing.here == null`,
}

// doc is a JSON document read into a dict.
const doc = `parse.json(content: '{"n": 1, "s": "Text", "t": true, "f": false, "zero": null, ` +
	`"m": {"k": "v"}, "l": [1, 2, 3], ` +
	`"objs": [{"name": "a", "on": true, "tags": ["x", "y"]}, {"name": "b", "on": false, "tags": ["x"]}], ` +
	`"com.example.app": {"enabled": true}}').params`

func TestSameResultsAsTheClassicExecutor(t *testing.T) {
	rt := testutils.LinuxMock()
	machine := &Machine{}
	answers := map[string]int{}

	for _, query := range supported {
		t.Run(query, func(t *testing.T) {
			bundle := compileBundle(t, rt, query)
			want := classic(t, rt, bundle)

			program, err := Compile(bundle.CodeV2, rt.Schema())
			require.NoError(t, err)
			got, err := machine.Run(program, FromRuntime(rt))
			require.NoError(t, err)
			require.NoError(t, want.Error, "the classic executor failed, so there is nothing to compare with")

			require.Len(t, got, 1)
			require.NoError(t, got[0].Err)
			assert.Equal(t, want.Value, got[0].Value, "program:\n%s", program)
			// The classic executor types a list it mapped by what the first
			// element turned out to be, so an empty one is a list of nothing
			// in particular. The program announces what the code says.
			untyped := want.Type == types.Array(types.Unset)
			if want.Value != nil && !untyped && !strings.Contains(query, "parse.json") && !strings.HasPrefix(query, "ip(") {
				// The program knows the type that was announced. A null may
				// be of another (the length of a dict that is not there is a
				// null dict), a dict is whatever is in it, and a builtin may
				// give another than it announced.
				assert.Equal(t, want.Type, program.Types[0])
			}

			switch v := got[0].Value.(type) {
			case bool:
				answers[map[bool]string{true: "true", false: "false"}[v]]++
			case nil:
				answers["null"]++
			default:
				answers["value"]++
			}
		})
	}

	// A corpus on which everything is true, or everything is a list, would
	// agree for the wrong reasons.
	for _, kind := range []string{"true", "false", "null", "value"} {
		assert.Greater(t, answers[kind], 2, "too few queries answer %s", kind)
	}
}

func TestUnsupportedCodeIsRefusedAtCompileTime(t *testing.T) {
	rt := testutils.LinuxMock()
	refused := func(t *testing.T, code *llx.CodeV2) {
		_, err := Compile(code, rt.Schema())
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrUnsupported), "got %v", err)
	}

	t.Run("strict null handling", func(t *testing.T) {
		// The classic executor decides what a null means before a builtin
		// is reached; code compiled for that stays with it.
		code := compileBundle(t, rt, `user(uid: 0).name.length`).CodeV2
		chunks := code.Blocks[0].Chunks
		chunks[len(chunks)-1].Function.Nullability = llx.Function_NULLABILITY_REQUIRED
		refused(t, code)
	})
	t.Run("no code", func(t *testing.T) {
		refused(t, &llx.CodeV2{})
		refused(t, &llx.CodeV2{Blocks: []*llx.Block{{}}})
	})
	t.Run("a reference to nothing", func(t *testing.T) {
		code := compileBundle(t, rt, `user(uid: 0).name`).CodeV2
		code.Blocks[0].Entrypoints = []uint64{1<<32 | 99}
		refused(t, code)
	})
}

// runBoth runs a query with both executors and returns their results, one
// per statement. A result that failed is an error in both lists.
func runBoth(t *testing.T, rt llx.Runtime, query string) (want, got []any) {
	t.Helper()
	bundle := compileBundle(t, rt, query)
	raw, err := exec.ExecuteCode(rt, bundle, nil, mql.DefaultFeatures)
	require.NoError(t, err)
	for _, res := range llx.ReturnValuesV2(bundle, func(checksum string) (*llx.RawResult, bool) {
		res, ok := raw[checksum]
		return res, ok
	}) {
		data, err := res.Data.Dereference(res.CodeID, bundle)
		require.NoError(t, err)
		if data.Error != nil {
			want = append(want, data.Error)
		} else {
			want = append(want, data.Value)
		}
	}

	program, err := Compile(bundle.CodeV2, rt.Schema())
	require.NoError(t, err)
	results, err := (&Machine{}).Run(program, FromRuntime(rt))
	require.NoError(t, err)
	for _, res := range results {
		if res.Err != nil {
			got = append(got, res.Err)
		} else {
			got = append(got, res.Value)
		}
	}
	return want, got
}

// A value that cannot be had is an error in place of the value. What happens
// to it from there is the classic executor's business, and has to be the same
// here: these are the cases, each with what both executors have to say.
func TestSameErrorsAsTheClassicExecutor(t *testing.T) {
	rt := testutils.LinuxMock()
	// This cannot be read on the recorded system, which is not Windows.
	const broken = `windows.deviceGuard.credentialGuardConfig`
	failed := errors.New("failed")

	for _, test := range []struct {
		name, query string
		expect      []any
	}{
		{"what is computed from an error is an error", broken + ` == 1`, []any{failed}},
		{"a call the type of a value does not have", `users.length.length > 2`, []any{failed}},
		{"through several steps", broken + ` + 1 > 0`, []any{failed}},
		{"the other statements stand", "user(uid: 0).name == \"root\"\n" + broken + " == 1\nuser(uid: 0).uid", []any{true, failed, int64(0)}},
		{"an error on the right of a decided || is never met", `user(uid: 0).name == "root" || ` + broken + ` == 1`, []any{true}},
		{"nor on the right of a decided &&", `user(uid: 0).name == "toor" && ` + broken + ` == 1`, []any{false}},
		{"on the right of an undecided one it is the answer", `user(uid: 0).name == "root" && ` + broken + ` == 1`, []any{failed}},
		{"on the left it is the answer", broken + ` == 1 || user(uid: 0).name == "root"`, []any{failed}},
		{"an element a filter cannot judge does not match", `[1, 2].contains(` + broken + `)`, []any{false}},
		{"so none() of them match", `[1, 2].none(_ == ` + broken + `)`, []any{true}},
		{"and not all() of them do", `[1, 2].all(_ == ` + broken + `)`, []any{false}},
		{"a list that cannot be had cannot be filtered", `users.where(name == "root").length + ` + broken, []any{failed}},
		{"an argument that cannot be had", `user(uid: 0).uid + ` + broken, []any{failed}},
		{"a resource made from one", `user(uid: ` + broken + `).name`, []any{failed}},
		{"a condition that cannot be had", `if (` + broken + ` == 1) { return 1 } return 2`, []any{failed}},
		{"a branch that is not taken is not looked at", `if (user(uid: 0).uid == 0) { return 1 } return ` + broken, []any{int64(1)}},
		{"the branch that is taken is", `if (user(uid: 0).uid == 1) { return 1 } return ` + broken, []any{failed}},
		{"the value a switch is about", `switch(` + broken + `) { case _ == 1: return "a"; default: return "b" }`, []any{failed}},
		{"an element of an array", `[1, ` + broken + `].length`, []any{failed}},
		// A field of a resource that is not there is null; a field of that
		// null is an error.
		{"a field of a missing resource", `users.where(name == "nobody-has-this-name").first.name == null`, nil},
		{"a field of a field of a missing resource", `postgresql.hba.file.permissions.group_writeable == false`, []any{failed}},
	} {
		t.Run(test.name, func(t *testing.T) {
			want, got := runBoth(t, rt, test.query)
			require.Len(t, got, len(want))
			for i := range want {
				wantErr, wantFailed := want[i].(error)
				gotErr, gotFailed := got[i].(error)
				if wantFailed || gotFailed {
					assert.Equal(t, wantFailed, gotFailed, "result %d: classic %v, vm %v", i, wantErr, gotErr)
				} else {
					assert.Equal(t, want[i], got[i], "result %d", i)
				}
				if test.expect != nil {
					_, expectFailed := test.expect[i].(error)
					assert.Equal(t, expectFailed, gotFailed, "result %d: %v", i, got[i])
					if !expectFailed {
						assert.Equal(t, test.expect[i], got[i], "result %d", i)
					}
				}
			}
		})
	}
}

// The value of a block is a Record: what its statements gave, in their order.
func TestBlocksAreRecords(t *testing.T) {
	rt := testutils.LinuxMock()
	run := func(query string) (*llx.CodeBundle, []Result) {
		bundle := compileBundle(t, rt, query)
		program, err := Compile(bundle.CodeV2, rt.Schema())
		require.NoError(t, err)
		results, err := (&Machine{}).Run(program, FromRuntime(rt))
		require.NoError(t, err)
		return bundle, append([]Result{}, results...)
	}
	label := func(bundle *llx.CodeBundle, point Point) string {
		return bundle.Labels.Labels[point.Checksum]
	}

	t.Run("on a list, one for every element", func(t *testing.T) {
		bundle, results := run(`users.where(uid == 0) { name uid }`)
		require.NoError(t, results[0].Err)
		list := results[0].Value.([]any)
		require.Len(t, list, 1)
		rec := list[0].(*Record)
		assert.Equal(t, []Result{{Value: "root"}, {Value: int64(0)}}, rec.Results)
		assert.Equal(t, "name", label(bundle, rec.Block.Points[0]))
		assert.Equal(t, "uid", label(bundle, rec.Block.Points[1]))
		assert.Equal(t, 2, rec.Block.Entrypoints)
		assert.Nil(t, rec.On)
	})

	t.Run("on a resource, one, which knows the resource", func(t *testing.T) {
		_, results := run(`user(uid: 0) { name == "root" }`)
		rec := results[0].Value.(*Record)
		assert.Equal(t, []Result{{Value: true}}, rec.Results)
		assert.Equal(t, "user", rec.On.MqlName())
	})

	t.Run("in a block", func(t *testing.T) {
		_, results := run(`users.where(uid == 0) { name group { gid } }`)
		rec := results[0].Value.([]any)[0].(*Record)
		assert.Equal(t, "root", rec.Results[0].Value)
		assert.Equal(t, []Result{{Value: int64(0)}}, rec.Results[1].Value.(*Record).Results)
	})

	t.Run("the braces of an if", func(t *testing.T) {
		_, results := run(`if (user(uid: 0).uid == 0) { user(uid: 0).name == "root"; users.length }`)
		rec := results[0].Value.(*Record)
		assert.Equal(t, true, rec.Results[0].Value)
		assert.IsType(t, int64(0), rec.Results[1].Value)

		_, results = run(`if (user(uid: 0).uid == 1) { users.length }`)
		assert.Equal(t, Result{}, results[0], "an if that does not hold has no value")
	})

	t.Run("on nothing and on an empty list", func(t *testing.T) {
		_, results := run(`users.where(name == "nobody-has-this-name") { name }`)
		assert.Equal(t, Result{Value: []any{}}, results[0])
		_, results = run(`sshd.config.params["NoSuchParameter"] { _ }`)
		assert.Equal(t, Result{}, results[0])
	})

	t.Run("a statement that fails leaves the others", func(t *testing.T) {
		_, results := run(`user(uid: 0) { name windows.deviceGuard.credentialGuardConfig }`)
		rec := results[0].Value.(*Record)
		assert.Equal(t, Result{Value: "root"}, rec.Results[0])
		assert.Error(t, rec.Results[1].Err)
		assert.Equal(t, rec.Results[1].Err, rec.Err())
		assert.Equal(t, rec.Err(), results[0].Err, "and the block has failed with it")
	})

	t.Run("in a filter, a block counts as its statements do", func(t *testing.T) {
		_, results := run(`users.where(uid < 2).all(group { name != empty })`)
		assert.Equal(t, Result{Value: true}, results[0])
		_, results = run(`users.where(uid < 2).all(group { name == "root" })`)
		assert.Equal(t, Result{Value: false}, results[0])
	})
}

// A program compiled with datapoints reports what the classic executor
// reports, and Classic puts it in the classic executor's form: by checksum,
// blocks as maps with their "__t", "__s" and "_". This is what a caller
// written against the classic executor is given.
func TestSameReportAsTheClassicExecutor(t *testing.T) {
	rt := testutils.LinuxMock()
	const broken = `windows.deviceGuard.credentialGuardConfig`
	for _, query := range []string{
		// data
		`users { name uid }`,
		`users.where(uid == 0)`,
		`user(uid: 0)`,
		`users.where(uid == 0) { name uid }`,
		`users.where(name == "nobody-has-this-name") { name }`,
		`users { name group { name gid } }`,
		`sshd.config.file { path permissions { user_readable } }`,
		`[1, 2, 3] { _ + 1 }`,
		doc + `["objs"] { _["name"] }`,
		doc + `["m"] { _["k"] }`,
		doc + `["missing"] { _["k"] }`,
		doc + `["objs"].map(_ { _["name"] })`,
		// assertions
		`user(uid: 0) { name == "root" uid }`,
		`user(uid: 0) { name == "toor" }`,
		`users { uid >= 0 name != empty }`,
		`sshd.config.params { _["UsePAM"] == "yes" }`,
		`users.where(uid < 2).all(group { name != empty })`,
		`users.where(uid < 2) { group { name == "root" } }`,
		// shapes that broke references between steps and blocks
		`users.where(uid == 0) { shell == null || shell.length > 0 }`,   // a guarded operand read anyway, as a datapoint
		`users.where(uid < 2) { n = name; n == "root" || n != "root" }`, // a variable inside a block
		`[user(uid: 0)] { name }`,                                       // a block bound to the wrong step
		`if (user(uid: 0).uid == 0) { user(uid: 0).name } else { user(uid: 0).shell }`,
		`user(uid: 0).name == "toor" && user(uid: 0).shell.length > 0`, // the right side must not run
		// conditions
		`if (user(uid: 0).uid == 0) { user(uid: 0).name == "root"; users.length > 2 }`,
		`if (user(uid: 0).uid == 1) { users.length > 2 }`,
		`if (user(uid: 0).uid == 1) { users.length > 2 } else { users.length < 2 }`,
		`switch(user(uid: 0).uid) { case _ == 0: user(uid: 0).name == "root"; users.length > 0; default: false }`,
		`switch(user(uid: 0).uid) { case _ == 1: true; default: users.length > 0 }`,
		// an if that gives a block, inside blocks: what it holds decides
		// whether the blocks around it hold
		doc + `["objs"] { _["name"]; if (_["tags"] != empty) { _["tags"] { if (_ == "x") { _ == "x" } else { true } } } else { true } }`,
		doc + `["objs"] { if (_["on"] == true) { _["name"] == "a" } else { _["name"] == "zzz" } }`,
		`users.where(uid < 2) { if (uid == 0) { name == "root" } }`,
		// what an assertion compared, reported beside its result
		`user(uid: 0).name == "root" && user(uid: 0).uid == 0`,
		`user(uid: 0).name == "toor" && user(uid: 0).uid == 0`,
		`users.where(uid == 0).length == 1`,
		`users.all(uid >= 0)`,
		`sshd.config.params["UsePAM"] == "yes"`,
		// a block on a null is not a block that holds
		`[file("/does/not/exist")] { permissions { user_readable == true } }`,
		`[file("/does/not/exist")].where(permissions { user_readable == true })`,
		`[file("/does/not/exist")].all(permissions { user_readable == true })`,
		`[file("/does/not/exist")] { path permissions { mode } }`,
		`file("/does/not/exist").permissions { mode }`,
		// things that fail
		`user(uid: 0) { name ` + broken + ` }`,
		`users.where(uid < 2) { name == "root" ` + broken + ` == 1 }`,
		`user(uid: 0).name == "root" || ` + broken + ` == 1`,
		// An if whose condition cannot be had, because a field could not be
		// read or because a resource could not be created, is an error.
		`if (` + broken + ` == 1) { users.length > 0 }`,
		`if (kubelet.configFile != empty) { users.length > 0 }`,
		`if (kubelet.configFile != empty) { users.length > 0 } else { users.length == 0 }`,
		// So is a switch.
		`switch { case kubelet.configFile != empty: return 1; default: return 2 }`,
		// A search in a string out of a dict for what is not there.
		`parse.json(content: "{\"s\": \"abc\"}").params["s"].contains(file("/does/not/exist").content)`,
		`parse.json(content: "{\"s\": \"abc\"}").params["s"].contains("b")`,
		`parse.json(content: "{\"s\": \"abc\"}").params["s"].contains("x")`,
		`if (parse.json(content: "{\"s\": \"abc\"}").params["s"].contains(file("/does/not/exist").content)) { true } else { false }`,
	} {
		t.Run(query, func(t *testing.T) {
			bundle := compileBundle(t, rt, query)
			want, err := exec.ExecuteCode(rt, bundle, nil, mql.DefaultFeatures)
			require.NoError(t, err)

			program, err := CompileWith(bundle.CodeV2, rt.Schema(), Options{Datapoints: true})
			require.NoError(t, err)
			results, err := (&Machine{}).Run(program, FromRuntime(rt))
			require.NoError(t, err)
			got := program.Classic(results)

			require.Len(t, got, len(want), "program:\n%s", program)
			for checksum, w := range want {
				g := got[checksum]
				require.NotNil(t, g, "nothing reported for %s", bundle.Labels.Labels[checksum])
				assert.Equal(t, w.Data.Error != nil, g.Data.Error != nil, "%s: classic %v, vm %v", bundle.Labels.Labels[checksum], w.Data.Error, g.Data.Error)
				if w.Data.Error == nil {
					assert.Equal(t, surveyValue(w.Data.Value), surveyValue(g.Data.Value), "%s", bundle.Labels.Labels[checksum])
					assert.Equal(t, w.Data.Value == nil, g.Data.Value == nil)
					// What a scan makes of a result: does it hold, and can
					// that be said at all.
					wantHolds, wantJudged := w.Data.IsSuccess()
					gotHolds, gotJudged := g.Data.IsSuccess()
					assert.Equal(t, []bool{wantHolds, wantJudged}, []bool{gotHolds, gotJudged}, "%s: holds, judged", bundle.Labels.Labels[checksum])
				}
			}
		})
	}
}

// Report is the classic executor's callback interface on the vm.
func TestReport(t *testing.T) {
	rt := testutils.LinuxMock()
	bundle := compileBundle(t, rt, `users.where(uid == 0) { name == "root" uid }`)
	want, err := exec.ExecuteCode(rt, bundle, nil, mql.DefaultFeatures)
	require.NoError(t, err)

	got := map[string]*llx.RawResult{}
	require.True(t, Report(bundle.CodeV2, rt, nil, func(res *llx.RawResult) { got[res.CodeID] = res }))
	require.Len(t, got, len(want))
	for checksum, w := range want {
		assert.Equal(t, surveyValue(w.Data.Value), surveyValue(got[checksum].Data.Value))
	}

	// Code the vm refuses is left to the caller, with nothing sent.
	refused := compileBundle(t, rt, `user(uid: 0).name.length == 4242`).CodeV2
	chunks := refused.Blocks[0].Chunks
	chunks[len(chunks)-1].Function.Nullability = llx.Function_NULLABILITY_REQUIRED
	assert.False(t, Report(refused, rt, nil, func(*llx.RawResult) { t.Error("sent a result for refused code") }))
}

// Synthetic: two bundles with the same id and different code are two programs.
func TestReportDoesNotGoByTheID(t *testing.T) {
	rt := testutils.LinuxMock()
	run := func(code *llx.CodeV2) any {
		var values []any
		require.True(t, Report(code, rt, nil, func(res *llx.RawResult) { values = append(values, res.Data.Value) }))
		require.Len(t, values, 1)
		return values[0]
	}
	first := compileBundle(t, rt, `users.where(uid == 0).length`).CodeV2
	second := compileBundle(t, rt, `users.where(uid >= 0).length`).CodeV2
	second.Id = first.Id

	assert.Equal(t, int64(1), run(first))
	assert.Equal(t, int64(4), run(second))
}

// cancellingRuntime ends the context of a run while it answers a field, and
// counts the fields it is asked for.
type cancellingRuntime struct {
	llx.Runtime
	cancel context.CancelFunc
	reads  int
}

func (r *cancellingRuntime) WatchAndUpdate(res llx.Resource, field, watcher string, callback func(any, error)) error {
	if field == "uid" {
		r.reads++
		r.cancel()
	}
	return r.Runtime.WatchAndUpdate(res, field, watcher, callback)
}

// Synthetic: a run ends with its context. It sends nothing, and does not ask for
// the classic executor either.
func TestReportStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt := &cancellingRuntime{Runtime: testutils.LinuxMock(), cancel: cancel}
	// A loop over a long list, and in it another one over the same list.
	bundle, err := mqlc.Compile("users.where(uid == 0).length; props.n.where(_ >= 0 && props.n.where(_ == -1).length == 0).length",
		mqlc.SimpleProps{"n": llx.ArrayPrimitive([]*llx.Primitive{llx.IntPrimitive(0)}, types.Int)},
		mqlc.NewConfigFrom(rt, mql.DefaultFeatures))
	require.NoError(t, err)
	list := make([]*llx.Primitive, 2_000)
	for i := range list {
		list[i] = llx.IntPrimitive(int64(i))
	}
	props := map[string]*llx.Primitive{"n": llx.ArrayPrimitive(list, types.Int)}

	assert.True(t, ReportWithContext(ctx, bundle.CodeV2, rt, props, func(res *llx.RawResult) {
		t.Errorf("sent %v after the context ended", res.Data.Value)
	}))
	assert.Positive(t, rt.reads, "the run did not get to the field that cancels it")
}

// Properties are given to a run, as they are to the classic executor.
func TestProperties(t *testing.T) {
	rt := testutils.LinuxMock()
	conf := mqlc.NewConfigFrom(rt, mql.DefaultFeatures)
	announced := mqlc.SimpleProps{
		"uid":   &llx.Primitive{Type: string(types.Int)},
		"names": &llx.Primitive{Type: string(types.Array(types.String))},
	}
	values := map[string]*llx.Primitive{
		"uid":   llx.IntPrimitive(0),
		"names": llx.ArrayPrimitiveT([]string{"root", "admin"}, llx.StringPrimitive, types.String),
	}

	for _, query := range []string{
		`props.uid == user(uid: 0).uid`,
		`user(uid: props.uid).name`,
		`props.names.contains(user(uid: 0).name)`,
		`users.where(uid == props.uid).length`,
		`props.names`,
	} {
		t.Run(query, func(t *testing.T) {
			bundle, err := mqlc.Compile(query, announced, conf)
			require.NoError(t, err)
			raw, err := exec.ExecuteCode(rt, bundle, values, mql.DefaultFeatures)
			require.NoError(t, err)
			want := llx.ReturnValuesV2(bundle, func(checksum string) (*llx.RawResult, bool) {
				res, ok := raw[checksum]
				return res, ok
			})
			require.Len(t, want, 1)
			require.NoError(t, want[0].Data.Error)

			program, err := Compile(bundle.CodeV2, rt.Schema())
			require.NoError(t, err)
			machine := &Machine{Props: values}
			got, err := machine.Run(program, FromRuntime(rt))
			require.NoError(t, err)
			require.NoError(t, got[0].Err)
			assert.Equal(t, want[0].Data.Value, got[0].Value, "program:\n%s", program)

			// A property that is at hand as a value is read as it is.
			asValues := map[string]any{}
			for name, prop := range values {
				asValues[name] = prop.RawData().Value
			}
			machine = &Machine{Values: asValues}
			got, err = machine.Run(program, FromRuntime(rt))
			require.NoError(t, err)
			require.NoError(t, got[0].Err)
			assert.Equal(t, want[0].Data.Value, got[0].Value)

			// Without its properties a query fails where the classic
			// executor does: not at all, if only a filter needed them.
			raw, err = exec.ExecuteCode(rt, bundle, nil, mql.DefaultFeatures)
			require.NoError(t, err)
			want = llx.ReturnValuesV2(bundle, func(checksum string) (*llx.RawResult, bool) {
				res, ok := raw[checksum]
				return res, ok
			})
			machine.Props, machine.Values = nil, nil
			got, err = machine.Run(program, FromRuntime(rt))
			require.NoError(t, err)
			assert.Equal(t, want[0].Data.Error != nil, got[0].Err != nil, "classic: %v, vm: %v", want[0].Data.Error, got[0].Err)
			if got[0].Err == nil {
				assert.Equal(t, want[0].Data.Value, got[0].Value)
			}
		})
	}
}

// thing is a resource of a data source that is not a runtime.
type thing struct{ name, id string }

func (t thing) MqlID() string   { return t.id }
func (t thing) MqlName() string { return t.name }

// things answers every field with true and remembers how resources were
// reached.
type things struct{ reached []string }

func (d *things) Create(resource string, _ map[string]*llx.Primitive) (llx.Resource, error) {
	return thing{name: resource, id: resource}, nil
}

func (d *things) CreateFrom(from llx.Resource, resource string, _ map[string]*llx.Primitive) (llx.Resource, error) {
	d.reached = append(d.reached, from.MqlName()+" -> "+resource)
	return thing{name: resource, id: resource}, nil
}

func (d *things) Field(llx.Resource, string) (any, error) { return true, nil }

// A resource reached through another is created through it, so that a data
// source in which resources belong to different systems can keep it where
// the first one is.
func TestResourceReachedThroughAnother(t *testing.T) {
	schema := surveySchema(t, nil)
	bundle, err := mqlc.Compile(`gcp.dns.managedzone.dnssecEnabled == true`, nil, mqlc.NewConfig(schema, mql.DefaultFeatures))
	require.NoError(t, err)
	program, err := Compile(bundle.CodeV2, schema)
	require.NoError(t, err)

	data := &things{}
	got, err := (&Machine{}).Run(program, data)
	require.NoError(t, err)
	assert.Equal(t, []Result{{Value: true}}, got)
	assert.Equal(t, []string{"gcp.dns -> gcp.project.dnsService.managedzone"}, data.reached, "program:\n%s", program)
}

func TestTheSameReadIsDoneOnce(t *testing.T) {
	rt := testutils.LinuxMock()
	count := func(query string, op Op) int {
		program, err := Compile(compileBundle(t, rt, query).CodeV2, rt.Schema())
		require.NoError(t, err)
		n := 0
		for _, in := range program.Code {
			if in.Op == op {
				n++
			}
		}
		return n
	}

	// Three steps name the same user; it is created once and name read once.
	q := `user(uid: 0).name == "root" && user(uid: 0).uid == 0 || user(uid: 0).name == "x"`
	assert.Equal(t, 1, count(q, OpCreate))
	assert.Equal(t, 2, count(q, OpField), "name and uid, each once")

	// Different arguments are different resources.
	assert.Equal(t, 2, count(`user(uid: 0).name == user(uid: 1).name`, OpCreate))

	// A read inside a loop body happens per element and is not reused by
	// code after the loop.
	assert.Equal(t, 2, count(`users.where(uid == 0).length > 0 && users.where(uid == 0).length < 9`, OpWhere),
		"each where has its own body")
	assert.Equal(t, 1, count(`users.where(uid == 0).length > 0 && users.where(uid == 0).length < 9`, OpCreate),
		"but users itself is created once")
}

// The benchmarks run compiled code only: compiling is done once, outside the
// loop, for both executors.
var benchQueries = map[string]string{
	"field==regex":    `user(uid: 0).name == /ro+t/`,
	"and-of-three":    `user(uid: 0).name == "root" && user(uid: 0).uid == 0 && user(uid: 0).enabled == false`,
	"where-length":    `users.where(uid >= 0 && name != "root").length`,
	"any-with-or":     `users.any(uid == 0 || name == "root")`,
	"map-contains":    `users.map(name).contains("root")`,
	"map-param-equal": `sshd.config.params["UsePAM"] == "yes"`,
	// Operations that run as the classic executor's builtin.
	"dict-equal":     doc + `["m"]["k"] == "v"`,
	"dict-any":       doc + `["objs"].any(_["on"] == true)`,
	"dict-all-of-3":  doc + `["objs"].all(_["name"] != empty && _["tags"] != empty && _["name"] != "zzz")`,
	"block-data":     `users { name uid }`,
	"block-asserts":  `users { uid >= 0 name != empty }`,
	"string-methods": `user(uid: 0).name.downcase == "root" && user(uid: 0).name + "!" == "root!"`,
}

func BenchmarkClassic(b *testing.B) {
	rt := testutils.LinuxMock()
	for name, query := range benchQueries {
		bundle := compileBundle(b, rt, query)
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := exec.ExecuteCode(rt, bundle, nil, mql.DefaultFeatures); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVM(b *testing.B) {
	rt := testutils.LinuxMock()
	data := FromRuntime(rt)
	for name, query := range benchQueries {
		program, err := Compile(compileBundle(b, rt, query).CodeV2, rt.Schema())
		require.NoError(b, err)
		b.Run(name, func(b *testing.B) {
			machine := &Machine{}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := machine.Run(program, data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// The recorded kubelet system has processes whose details cannot be read.
// Mapping the list of a resource gives a null for such an element and the
// list stands, as in the classic executor; a filter leaves the element out.
func TestElementsThatCannotBeReadInAListOfResources(t *testing.T) {
	rt := testutils.KubeletMock()
	for _, query := range []string{
		`processes.map(state)`,
		`processes.map(executable)`,
		`processes.map(state).length`,
		`processes.where(pid > 0).map(state).last`,
		`processes.where(state == "x").length`,
		`processes.all(state != "x")`,
	} {
		t.Run(query, func(t *testing.T) {
			bundle := compileBundle(t, rt, query)
			want := classic(t, rt, bundle)
			program, err := Compile(bundle.CodeV2, rt.Schema())
			require.NoError(t, err)
			got, err := (&Machine{}).Run(program, FromRuntime(rt))
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, want.Error != nil, got[0].Err != nil, "whether it fails: %v / %v", want.Error, got[0].Err)
			assert.Equal(t, want.Value, got[0].Value)
		})
	}
}
