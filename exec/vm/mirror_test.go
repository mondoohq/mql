// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build debugtest

package vm_test

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"go.mondoo.com/mql"
	"go.mondoo.com/mql/exec"
	. "go.mondoo.com/mql/exec/vm"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
	"go.mondoo.com/mql/types"
)

// The two executors call the same builtins, so running one against the other
// cannot see a builtin that is wrong: both are wrong the same way. A
// comparison that answered backwards went unseen like that.
//
// TestSurveyMirror looks at the builtins themselves, with the values real
// policies give them. It runs every query of MQL_SURVEY on the recorded
// systems, takes each comparison, && and || as it is called, and asks the
// same question the other way round:
//
//	a == b  as  b == a          a < b   as  b > a
//	a != b  as  b != a          a <= b  as  b >= a
//	a && b  as  b && a          a || b  as  b || a
//
// and `a != b` against `a == b`. Where the other way round has a builtin, it
// has to give the same answer.

type mirrorCall struct {
	op          string
	left, right llx.RawData
	answer      string
}

func mirrorAnswer(res *llx.RawData, err error) string {
	switch {
	case err != nil:
		return "error"
	case res == nil:
		return "nothing"
	case res.Error != nil:
		return "error"
	}
	return fmt.Sprint(res.Value)
}

// mirrorRun calls `left op right` the way the compiler would have it called.
func mirrorRun(d *llx.Detached, op string, left, right *llx.RawData) (answer string, defined bool) {
	id := op + string(right.Type)
	h, err := llx.BuiltinFunctionV2(left.Type, id)
	if err != nil {
		id = op
		h, err = llx.BuiltinFunctionV2(left.Type, id)
	}
	if err != nil {
		id = op + string(right.Type.Underlying())
		h, err = llx.BuiltinFunctionV2(left.Type, id)
	}
	if err != nil {
		return "", false
	}
	if h.Compiler != nil {
		if id, err = h.Compiler(left.Type, right.Type); err != nil {
			return "", false
		}
	}
	const leftRef, rightRef, callRef = 1<<32 | 1, 1<<32 | 2, 1<<32 | 3
	code := &llx.CodeV2{Blocks: []*llx.Block{{Chunks: []*llx.Chunk{
		{Call: llx.Chunk_PRIMITIVE, Primitive: llx.NilPrimitive},
		{Call: llx.Chunk_PRIMITIVE, Primitive: llx.NilPrimitive},
		{Call: llx.Chunk_FUNCTION, Id: id, Function: &llx.Function{Type: string(types.Bool), Binding: leftRef, Args: []*llx.Primitive{llx.RefPrimitiveV2(rightRef)}}},
	}}}}
	f, err := llx.DetachBuiltin(code, callRef, left.Type)
	if err != nil {
		return "", false
	}
	defer func() {
		if r := recover(); r != nil {
			answer, defined = "PANIC", true
		}
	}()
	return mirrorAnswer(d.Call(f, &llx.RawData{Type: left.Type, Value: left.Value}, []*llx.RawData{{Type: right.Type, Value: right.Value}})), true
}

func TestSurveyMirror(t *testing.T) {
	where := os.Getenv("MQL_SURVEY")
	if where == "" {
		t.Fatal("set MQL_SURVEY to a directory of *.mql.yaml bundles")
	}
	seen := map[string]bool{}
	var queries []surveyQuery
	for _, q := range surveyCollect(t, filepath.SplitList(where)) {
		if q.kind != "prop" && !seen[q.mql] {
			seen[q.mql] = true
			queries = append(queries, q)
		}
	}

	mirrors := map[string]string{"==": "==", "!=": "!=", "<": ">", "<=": ">=", ">": "<", ">=": "<=", "&&": "&&", "||": "||"}
	collected := map[string]mirrorCall{}
	calls := 0
	ObserveCalls(func(spec *CallSpec, bind *llx.RawData, args []*llx.RawData, res *llx.RawData) {
		op, _, _ := strings.Cut(spec.Label, " ")
		if mirrors[op] == "" || len(args) != 1 || spec.Global {
			return
		}
		calls++
		key := fmt.Sprintf("%s\x00%s\x00%s\x00%v\x00%v", op, bind.Type, args[0].Type, bind.Value, args[0].Value)
		if len(key) > 4096 {
			return
		}
		if _, ok := collected[key]; !ok {
			collected[key] = mirrorCall{op: op, left: *bind, right: *args[0], answer: mirrorAnswer(res, nil)}
		}
	})
	defer ObserveCalls(nil)

	for _, rec := range []func() llx.Runtime{
		testutils.LinuxMock, testutils.WindowsMock, testutils.KubeletMock, testutils.KubeletAKSMock, testutils.KubeletEKSMock,
	} {
		rt := rec()
		conf := mqlc.NewConfigFrom(rt, mql.DefaultFeatures)
		data := FromRuntime(rt)
		machine := &Machine{}
		for _, q := range queries {
			declared, props := mqlc.SimpleProps{}, map[string]*llx.Primitive{}
			usable := true
			for name, code := range q.props {
				if !strings.Contains(q.mql, "props."+name) {
					continue
				}
				bundle, err := mqlc.Compile(code, nil, conf)
				if err != nil {
					usable = false
					break
				}
				raw, err := exec.ExecuteCode(rt, bundle, nil, mql.DefaultFeatures)
				results := llx.ReturnValuesV2(bundle, func(checksum string) (*llx.RawResult, bool) {
					res, ok := raw[checksum]
					return res, ok
				})
				if err != nil || len(results) != 1 || results[0].Data.Error != nil {
					usable = false
					break
				}
				value := results[0].Data.Result().Data
				declared[name], props[name] = &llx.Primitive{Type: value.Type}, value
			}
			if !usable {
				continue
			}
			bundle, err := mqlc.Compile(q.mql, declared, conf)
			if err != nil {
				continue
			}
			program, err := Compile(bundle.CodeV2, rt.Schema())
			if err != nil {
				continue
			}
			machine.Props = props
			_, _ = machine.Run(program, data)
		}
	}
	ObserveCalls(nil)

	d := llx.NewDetached()
	tally := map[string]int{}
	examples := map[string][]string{}
	show := func(v *llx.RawData) string {
		s := fmt.Sprintf("%s(%v)", v.Type.Label(), v.Value)
		if len(s) > 60 {
			s = s[:60] + "…"
		}
		return s
	}
	note := func(rule string, c mirrorCall, text string) {
		rule += ": " + c.left.Type.Label() + " " + c.op + " " + c.right.Type.Label()
		tally[rule]++
		if len(examples[rule]) < 2 {
			examples[rule] = append(examples[rule], text)
		}
	}
	checked := 0
	for _, c := range collected {
		if c.answer != "true" && c.answer != "false" {
			continue
		}
		back, defined := mirrorRun(d, mirrors[c.op], &c.right, &c.left)
		switch {
		case !defined:
			tally["no builtin the other way round"]++
		case back != c.answer:
			note("DIFFERENT the other way round", c, fmt.Sprintf("%s %s %s is %s; %s %s %s is %s", show(&c.left), c.op, show(&c.right), c.answer, show(&c.right), mirrors[c.op], show(&c.left), back))
		default:
			checked++
		}
		if c.op == "==" {
			ne, defined := mirrorRun(d, "!=", &c.left, &c.right)
			if defined && (ne == "true" || ne == "false") && ne == c.answer {
				note("!= IS NOT THE OPPOSITE of ==", c, fmt.Sprintf("%s == %s is %s and != is %s", show(&c.left), show(&c.right), c.answer, ne))
			}
		}
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "\n%d calls of a comparison, && or ||; %d different ones; %d the same the other way round\n", calls, len(collected), checked)
	rules := make([]string, 0, len(tally))
	for r := range tally {
		rules = append(rules, r)
	}
	sort.Strings(rules)
	for _, r := range rules {
		fmt.Fprintf(&sb, "%7d  %s\n", tally[r], r)
		for _, ex := range examples[r] {
			fmt.Fprintf(&sb, "           %s\n", ex)
		}
	}
	t.Log(sb.String())
	for r := range tally {
		if strings.HasPrefix(r, "DIFFERENT") || strings.HasPrefix(r, "!= IS NOT") {
			t.Errorf("%s", r)
		}
	}
}
