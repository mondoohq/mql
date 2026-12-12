// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package vm

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// This file is the way back to the classic executor's shapes, for callers
// that were written against them. None of it is used to run a program,
// except where a builtin of the classic executor is handed a block.
//
// The classic executor reports results by checksum, and gives a block as a
// map: each statement's and datapoint's RawData under its checksum, whether
// the block is truthy under "__t", whether its assertions hold under "__s",
// and the resource it was called on under "_".

// Classic gives the results of a run in the form the classic executor
// reports them: by checksum, as RawResults. For datapoints to be among them
// the program has to be compiled with them.
func (p *Program) Classic(results []Result) map[string]*llx.RawResult {
	out := make(map[string]*llx.RawResult, len(results))
	for i := range results {
		data := &llx.RawData{
			Type:         classicType(results[i].Value, p.Types[i], p.NullTypes[i]),
			Value:        ClassicValue(results[i].Value),
			Error:        results[i].Err,
			CoverageGaps: results[i].Gaps,
		}
		out[p.Checksums[i]] = &llx.RawResult{CodeID: p.Checksums[i], Data: data}
	}
	return out
}

// ClassicValue gives a value in the classic executor's form. Only blocks
// differ: a Record becomes the map described above. Everything else is
// returned as it is.
func ClassicValue(v any) any {
	switch x := v.(type) {
	case *Record:
		return x.classic()
	case []any:
		for i := range x {
			if !hasRecord(x[i]) {
				continue
			}
			out := make([]any, len(x))
			copy(out, x[:i])
			for ; i < len(x); i++ {
				out[i] = ClassicValue(x[i])
			}
			return out
		}
	}
	return v
}

// classicType is the type the classic executor reports a value with. It is
// the announced type, except where the value says otherwise: a block is a
// block whatever the step that gave it announced (an if announces the type
// of its branches), and a null has the type the classic executor nulls it to.
func classicType(v any, announced types.Type, null types.Type) types.Type {
	switch x := v.(type) {
	case nil:
		return null
	case *Record:
		return types.Block
	case []any:
		if len(x) != 0 {
			if _, ok := x[0].(*Record); ok {
				return types.Array(types.Block)
			}
		}
	}
	return announced
}

func hasRecord(v any) bool {
	switch x := v.(type) {
	case *Record:
		return true
	case []any:
		for i := range x {
			if hasRecord(x[i]) {
				return true
			}
		}
	}
	return false
}

func (r *Record) classic() map[string]any {
	out := make(map[string]any, len(r.Results)+3)
	// What follows is how the classic executor judges a block: it is truthy
	// unless a statement is falsy, and holds unless an assertion fails; if
	// it has no assertion, whether it holds is not known.
	truthy, holds, judged := true, true, false
	for i, point := range r.Block.Points {
		data := &llx.RawData{
			Type:         classicType(r.Results[i].Value, point.Type, point.NullType),
			Value:        ClassicValue(r.Results[i].Value),
			Error:        r.Results[i].Err,
			CoverageGaps: r.Results[i].Gaps,
		}
		out[point.Checksum] = data
		if i >= r.Block.Entrypoints {
			continue
		}
		statement := llx.RawData{Type: types.Any, Value: data}
		if yes, valid := statement.IsTruthy(); valid && !yes {
			truthy = false
		}
		if yes, valid := statement.IsSuccess(); valid {
			judged = true
			holds = holds && yes
		}
	}
	out["__t"] = llx.BoolData(truthy)
	if judged {
		out["__s"] = llx.BoolData(holds)
	} else {
		out["__s"] = &llx.RawData{Type: types.Nil}
	}
	if r.On != nil {
		out["_"] = &llx.RawData{Type: r.Block.OnType, Value: r.On}
	}
	return out
}

// hasBlock says whether values of a type have blocks in them.
func hasBlock(t types.Type) bool {
	if t == types.Block {
		return true
	}
	if t.IsArray() || t.IsMap() {
		return hasBlock(t.Child())
	}
	return false
}
