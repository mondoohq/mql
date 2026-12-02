// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package vm is a second way to execute compiled MQL.
//
// The classic executor in package llx runs a code bundle as a reactive graph:
// every step is looked up by name and type when it runs, results live in
// per-executor caches keyed by a global reference, and a block run over an
// array gets a fresh executor per element. That model suits a scan that waits
// on providers. It is heavy for code that is evaluated very often over data
// that is already there.
//
// This package lowers the same code bundle once into a flat Program, in which
// everything that can be decided ahead of time has been decided: every value
// has a slot, every call is a specific opcode, loops are ranges of the same
// instruction array, constants and regular expressions are prepared. A
// Machine then runs a Program synchronously against a Data source.
//
// It is an execution mode, not a replacement:
//
//   - The input is the bundle mqlc already produces, so the language, the
//     type checker and the schemas are the ones MQL has.
//   - Compile reports ErrUnsupported for code outside the subset it knows.
//     The caller keeps the bundle and runs it with the classic executor.
//   - Data is a small interface. FromRuntime adapts any llx.Runtime, so
//     providers work unchanged; an embedder with its data in memory
//     implements Data directly and needs no runtime at all.
//
// What a Program produces are the bundle's entrypoints. Datapoints, which the
// classic executor also reports, are not produced.
//
// # Same answers
//
// Agreeing with the classic executor comes before speed. Where the types are
// known and the rule is simple, an operation has an instruction of its own.
// Everything else is OpCall: the builtin function the classic executor runs
// for that step, called directly (see llx.Detached). A value that cannot be
// had is not the end of a run either: as in the classic executor it is an
// error in place of the value, which everything computed from it inherits and
// a filter counts as an element that does not match.
package vm

import (
	"fmt"
	"regexp"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// Op is an instruction's operation. Operations are specific to the types the
// compiler proved, so the machine never dispatches on a value's type.
type Op uint8

const (
	// The zero Op is no operation, so an instruction left empty is not one.
	_ Op = iota

	// OpCreate: Dst = the resource Creates[C] describes.
	OpCreate
	// OpField: Dst = field Names[C] of the resource in A; null if A is null.
	OpField
	// OpMapGet: Dst = A[Names[C]] for a map in A; null if absent.
	OpMapGet
	// OpMove: Dst = A.
	OpMove

	// Equality. A null left side equals only a null right side; a null right
	// side equals nothing else. The negated forms answer the opposite.
	OpEqInt
	OpNeInt
	OpEqString
	OpNeString
	OpEqBool
	OpNeBool
	// OpMatch / OpNoMatch: string in A against the compiled regex in B.
	OpMatch
	OpNoMatch
	// OpIsNull / OpNotNull: A against the null literal.
	OpIsNull
	OpNotNull

	// Ordering of integers. False when either side is null.
	OpLtInt
	OpLeInt
	OpGtInt
	OpGeInt

	// OpContainsString: string in A contains string in B. False on null.
	OpContainsString

	// OpTruthy: Dst = A is true. Null is false.
	OpTruthy
	// OpJumpIfTrue / OpJumpIfFalse: continue at C if A is (not) true. Null
	// counts as false. These are how && and || skip their right side. Dst is
	// the slot of the operator's result: if A failed, so has the operator.
	OpJumpIfTrue
	OpJumpIfFalse
	// OpSetBool: Dst = (C != 0).
	OpSetBool

	// OpLen: Dst = number of elements of the array, or characters of the
	// string, in A.
	OpLen
	// Quantifiers over an already filtered array in A.
	OpIsEmpty
	OpNotEmpty
	OpHasOne

	// OpWhere: Dst = the elements of the array in A for which the loop body
	// leaves true in its result slot (false, for Loops[C].Negate). The body
	// follows the instruction and ends before D.
	OpWhere
	// OpMap: Dst = the body's result for every element of the array in A.
	OpMap
	// OpWhereDict is OpWhere over a value that is only known when it is
	// there: a list, whose elements are filtered; a map, whose entries are;
	// or a string, which counts as a list of one. The body gets the index or
	// key next to the element.
	OpWhereDict

	// OpRecurse: Dst = every value anywhere inside the dict in A, however
	// deep, for which the body leaves true in its result slot.
	OpRecurse
	// OpFieldDuplicates: Dst = the elements of the array in A for which the
	// body gives a value that it also gives for another element.
	OpFieldDuplicates
	// OpTruthyOf: Dst = whether A counts as true, for a value of the type
	// Kinds[C]. This is for a condition that is not a bool.
	OpTruthyOf

	// OpCall: Dst = the builtin Calls[C] of the classic executor, called on
	// A. This is how everything without an instruction of its own runs: with
	// the code the classic executor runs, so with its answers.
	OpCall

	// OpFail: Dst fails with the error Names[C], unless A failed already.
	// It is a call of something the value's type does not have, which the
	// classic executor finds out when it gets there.
	OpFail
	// OpProp: Dst = the property Names[C], which whoever runs the program
	// supplies.
	OpProp
	// OpList: Dst = an array, or a map, of the values Lists[C] names.
	OpList

	// OpIfNot: continue at C unless A is true. If A failed, the run continues
	// at D, behind the whole if or switch. Dst has then failed too if B is
	// set, as it is for a switch, or if a field could not be read; if not,
	// it has no value.
	OpIfNot
	// OpJump: continue at C.
	OpJump
	// OpNeed: if A failed, so has Dst, and the run continues at D.
	OpNeed
	// OpNoValue: Dst = what an if gives when no condition holds and there is
	// no else: a null of no type.
	OpNoValue

	// The value of a block is a Record of what its statements give. The
	// statements follow the instruction and end before D; Blocks[C] says
	// where they leave their values.
	//
	// OpBlock: Dst = the Record of the block called on the value in A; null
	// if A is null.
	OpBlock
	// OpBlockEach: Dst = a Record for every element of the array in A.
	OpBlockEach
	// OpBlockAny is for a dict, which is only known when it is there: a
	// list gets a Record for every element, anything else one Record.
	OpBlockAny
	// OpBlockAlone: Dst = the Record of a block that is not called on a
	// value, like the braces of an if.
	OpBlockAlone
)

var opNames = map[Op]string{
	OpCreate: "create", OpField: "field", OpMapGet: "mapget", OpMove: "move",
	OpEqInt: "eq.int", OpNeInt: "ne.int", OpEqString: "eq.str", OpNeString: "ne.str",
	OpEqBool: "eq.bool", OpNeBool: "ne.bool", OpMatch: "match", OpNoMatch: "nomatch",
	OpIsNull: "isnull", OpNotNull: "notnull",
	OpLtInt: "lt.int", OpLeInt: "le.int", OpGtInt: "gt.int", OpGeInt: "ge.int",
	OpContainsString: "contains.str",
	OpTruthy:         "truthy", OpJumpIfTrue: "jtrue", OpJumpIfFalse: "jfalse", OpSetBool: "setbool",
	OpLen: "len", OpIsEmpty: "isempty", OpNotEmpty: "notempty", OpHasOne: "hasone",
	OpWhere: "where", OpMap: "map", OpWhereDict: "where.dict",
	OpRecurse: "recurse", OpFieldDuplicates: "fieldDuplicates", OpTruthyOf: "truthy.of",
	OpCall: "call", OpFail: "fail", OpProp: "prop", OpList: "list",
	OpIfNot: "ifnot", OpJump: "jump", OpNeed: "need", OpNoValue: "novalue",
	OpBlock: "block", OpBlockEach: "block.each", OpBlockAny: "block.any", OpBlockAlone: "block.alone",
}

func (o Op) String() string {
	if n, ok := opNames[o]; ok {
		return n
	}
	return fmt.Sprintf("op(%d)", uint8(o))
}

// Instr is one instruction. Dst, A and B are slots. C and D are whatever the
// operation says: an index into one of the program's tables, or a position
// in Code.
type Instr struct {
	Op   Op
	Dst  int32
	A, B int32
	C, D int32
}

// CreateSpec says how to create a resource: its name and its arguments, each
// either a constant or the value of a slot.
type CreateSpec struct {
	Resource string
	Args     []CreateArg
	// From is the slot of the resource this one is reached through, or -1.
	// It matters where that resource belongs to another system than the one
	// the query is asked of: the new one belongs there too.
	From int32
}

// ListSpec is an array put together from slots, or, with Keys, a map: the
// value of Keys[i] is the element i.
type ListSpec struct {
	Elems []ListElem
	Keys  []string
}

// ListElem is one element of a ListSpec: the slot its value is in.
type ListElem struct {
	Slot int32
}

// CreateArg is one argument of a resource. Const is set for a literal;
// otherwise the value comes from Slot and has type Type.
type CreateArg struct {
	Name  string
	Const *llx.Primitive
	Slot  int32
	Type  types.Type
}

// CallSpec is a call of a builtin of the classic executor.
type CallSpec struct {
	Func *llx.DetachedFunc
	// Label is the call as a person would write it, for the disassembly.
	Label string
	// Literals are the arguments that are literals, written out. They are
	// part of the builtin and are not handed to it; this is what tells two
	// calls of the same builtin apart.
	Literals string
	// Global is set for a function that is not called on a value.
	Global bool
	// Blocks is set if a value it is given may hold a block. The builtin
	// gets those in the classic executor's form.
	Blocks bool
	// BindType is the type of the value it is called on, and Args and
	// ArgTypes the slots and types of the values it takes.
	BindType types.Type
	Args     []int32
	ArgTypes []types.Type
}

// LoopSpec describes the body of a where or map.
type LoopSpec struct {
	// Elem is the slot the current element is put in, and Key the slot of
	// its index or key where the body is given one (-1 otherwise).
	Elem int32
	Key  int32
	// Result is the slot the body leaves its value in, and ResultType the
	// type of that value.
	Result     int32
	ResultType types.Type
	// Negate keeps the elements the body is false for.
	Negate bool
	// Dict is set for a map over a dict: what is not a list is an error,
	// and elements the body gives nothing for are left out.
	Dict bool
	// ListType and BindType are the types of the list and of what the
	// operation was called on, where the operation needs them.
	ListType, BindType types.Type
	// Search is for a filter on a dict that turns out to be a string. If the
	// body is nothing but `_ == x`, the classic executor looks for x in the
	// string and the filter's value is what the body says; otherwise the
	// string is a list of one.
	Search bool
	// Needs are slots of values from outside that the body uses. They are
	// computed before the loop, and the loop fails if one of them did.
	Needs []int32
}

// Program is compiled code. It is immutable and can be shared; all state of
// a run lives in a Machine.
type Program struct {
	Code []Instr
	// Init is the initial content of the slots: constants sit in theirs,
	// everything else is nil.
	Init    []any
	Names   []string
	Creates []CreateSpec
	Loops   []LoopSpec
	Calls   []CallSpec
	Lists   []ListSpec
	Blocks  []BlockSpec
	Kinds   []types.Type
	// Results are the slots of what a run reports: the bundle's entrypoints
	// in their order, then, if the program was compiled with them, its
	// datapoints. Entrypoints says how many of the Results are entrypoints.
	//
	// Types are the MQL types the code announces for the results (a dict is
	// announced as a dict whatever is in it), and Checksums what the bundle
	// calls them.
	Results     []int32
	Types       []types.Type
	Checksums   []string
	Entrypoints int
	// NullTypes are the types the classic executor gives a null in place of
	// a result; see Point.
	NullTypes []types.Type

	// deps is which slots each slot is computed from; see dependencies.
	depsOnce sync.Once
	deps     [][]int32
}

// Options change what Compile produces.
type Options struct {
	// Datapoints makes a program compute what the classic executor reports
	// beside the results: the values an assertion compared, so that a
	// report can show them. They are reported after the results, and every
	// block's Records hold the block's own. It costs their computation, and
	// an operand of && or || that is a datapoint is read whether or not it
	// is needed, as it is in the classic executor.
	//
	// With datapoints a block fails when one of them does, as in the
	// classic executor. Without, only when a statement does.
	Datapoints bool
}

// String disassembles the program.
func (p *Program) String() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d instructions, %d slots\n", len(p.Code), len(p.Init))
	for i, v := range p.Init {
		if v != nil {
			fmt.Fprintf(&sb, "  s%-3d = %s\n", i, constString(v))
		}
	}
	depth := []int32{}
	for pc, in := range p.Code {
		for len(depth) > 0 && int32(pc) >= depth[len(depth)-1] {
			depth = depth[:len(depth)-1]
		}
		fmt.Fprintf(&sb, "%4d  %s%s\n", pc, strings.Repeat("  ", len(depth)), p.instrString(in))
		if in.Op == OpWhere || in.Op == OpMap || in.Op == OpWhereDict || in.Op == OpRecurse || in.Op == OpFieldDuplicates ||
			in.Op == OpBlock || in.Op == OpBlockEach || in.Op == OpBlockAny || in.Op == OpBlockAlone {
			depth = append(depth, in.D)
		}
	}
	res := make([]string, len(p.Results))
	for i, s := range p.Results {
		res[i] = fmt.Sprintf("s%d (%s)", s, p.Types[i].Label())
	}
	fmt.Fprintf(&sb, "result: %s\n", strings.Join(res, ", "))
	return sb.String()
}

func constString(v any) string {
	switch x := v.(type) {
	case string:
		return fmt.Sprintf("%q", x)
	case *regexp.Regexp:
		return "/" + x.String() + "/"
	}
	return fmt.Sprint(v)
}

func (p *Program) instrString(in Instr) string {
	switch in.Op {
	case OpCreate:
		c := p.Creates[in.C]
		args := make([]string, len(c.Args))
		for i, a := range c.Args {
			if a.Const != nil {
				args[i] = fmt.Sprintf("%s: %v", a.Name, a.Const.RawData().Value)
			} else {
				args[i] = fmt.Sprintf("%s: s%d", a.Name, a.Slot)
			}
		}
		from := ""
		if c.From >= 0 {
			from = fmt.Sprintf(" from s%d", c.From)
		}
		return fmt.Sprintf("s%d = create %s(%s)%s", in.Dst, c.Resource, strings.Join(args, ", "), from)
	case OpField:
		return fmt.Sprintf("s%d = s%d.%s", in.Dst, in.A, p.Names[in.C])
	case OpMapGet:
		return fmt.Sprintf("s%d = s%d[%q]", in.Dst, in.A, p.Names[in.C])
	case OpMove, OpTruthy, OpLen, OpIsEmpty, OpNotEmpty, OpHasOne, OpIsNull, OpNotNull:
		return fmt.Sprintf("s%d = %s s%d", in.Dst, in.Op, in.A)
	case OpJumpIfTrue, OpJumpIfFalse, OpIfNot:
		return fmt.Sprintf("%s s%d -> %d", in.Op, in.A, in.C)
	case OpJump:
		return fmt.Sprintf("jump -> %d", in.C)
	case OpBlock, OpBlockEach, OpBlockAny, OpBlockAlone:
		b := p.Blocks[in.C]
		points := make([]string, len(b.Points))
		for i, point := range b.Points {
			points[i] = fmt.Sprintf("s%d", point.Slot)
			if i == b.Entrypoints {
				points[i] = "| " + points[i]
			}
		}
		on := ""
		if in.Op != OpBlockAlone {
			on = fmt.Sprintf(" s%d as s%d", in.A, b.Elem)
		}
		return fmt.Sprintf("s%d = %s%s {%s}, body to %d", in.Dst, in.Op, on, strings.Join(points, " "), in.D)
	case OpNeed:
		return fmt.Sprintf("need s%d for s%d", in.A, in.Dst)
	case OpNoValue:
		return fmt.Sprintf("s%d = no value", in.Dst)
	case OpProp:
		return fmt.Sprintf("s%d = props.%s", in.Dst, p.Names[in.C])
	case OpList:
		elems := make([]string, len(p.Lists[in.C].Elems))
		for i, el := range p.Lists[in.C].Elems {
			elems[i] = fmt.Sprintf("s%d", el.Slot)
		}
		return fmt.Sprintf("s%d = [%s]", in.Dst, strings.Join(elems, ", "))
	case OpSetBool:
		return fmt.Sprintf("s%d = %v", in.Dst, in.C != 0)
	case OpCall:
		c := p.Calls[in.C]
		args := make([]string, len(c.Args))
		for i, a := range c.Args {
			args[i] = fmt.Sprintf("s%d", a)
		}
		return fmt.Sprintf("s%d = call s%d %s (%s)", in.Dst, in.A, c.Label, strings.Join(args, ", "))
	case OpTruthyOf:
		return fmt.Sprintf("s%d = truthy s%d as %s", in.Dst, in.A, p.Kinds[in.C].Label())
	case OpWhere, OpMap, OpWhereDict, OpRecurse, OpFieldDuplicates:
		l := p.Loops[in.C]
		not := ""
		if l.Negate {
			not = " not"
		}
		return fmt.Sprintf("s%d = %s s%d as s%d keep%s s%d, body to %d", in.Dst, in.Op, in.A, l.Elem, not, l.Result, in.D)
	}
	return fmt.Sprintf("s%d = %s s%d, s%d", in.Dst, in.Op, in.A, in.B)
}
