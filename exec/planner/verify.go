// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package planner

import (
	"fmt"
	"strings"

	"go.mondoo.com/mql/exec/vm"
	"go.mondoo.com/mql/types"
)

// This file reads a program for things its author probably did not mean.
//
// The compiler accepts all of them, and so do both executors: each is a
// query that runs and gives an answer. A program has what it takes to notice
// them without running: every value is a slot, so the same value on both
// sides of a comparison is the same slot on both sides; a constant sits in
// its slot before the run; a call says which types it was compiled for; and
// what runs whatever the data is is what no jump can skip.

// Finding is one thing a program does that is probably not meant.
type Finding struct {
	// Rule names what was found; the constants below are the rules.
	Rule string
	// Detail says where: the operation and its types, or the resource.
	Detail string
}

const (
	// A comparison with the same value on both sides: `x == x`.
	RuleSameOnBothSides = "compares a value with itself"
	// A comparison of two literals: `1 == 1`.
	RuleTwoConstants = "compares two constants"
	// && or || on a value that is not a bool. What counts as true is then a
	// rule per type: an empty string, 0, an empty list and null are false.
	RuleTruthiness = "uses a value that is not a bool as a condition"
	// > or >= with a dict on the right of an int or a dict. These used to
	// answer backwards, so a query that has one gave the opposite answer on
	// versions from before that was fixed.
	RuleOrderAgainstDict = "orders a value against a dict on the right"
	// A statement whose value a scan cannot judge: not a bool, a score, a
	// block or a list. As a check it neither passes nor fails; as a query
	// that collects data it is what it should be.
	RuleNothingToJudge = "gives a value a scan cannot judge"
)

// Verify reports what the program does that is probably not meant. It does
// not run the program and needs nothing but the program.
func Verify(p *vm.Program) []Finding {
	var out []Finding
	add := func(rule, format string, args ...any) {
		out = append(out, Finding{Rule: rule, Detail: fmt.Sprintf(format, args...)})
	}
	constant := func(slot int32) bool { return slot >= 0 && int(slot) < len(p.Init) && p.Init[slot] != nil }

	// What a slot holds, written out: two slots with the same text hold the
	// same value. A slot that nothing here can describe is only like itself.
	text := map[int32]string{}
	of := func(slot int32) string {
		if t, ok := text[slot]; ok {
			return t
		}
		if constant(slot) {
			return fmt.Sprintf("%T %v", p.Init[slot], p.Init[slot])
		}
		return fmt.Sprintf("slot %d", slot)
	}

	for i := range p.Code {
		in := &p.Code[i]
		left, right, label := int32(-1), int32(-1), ""
		switch in.Op {
		case vm.OpCreate:
			if spec := &p.Creates[in.C]; spec.From < 0 && rootOf(spec) != spec.Resource || len(spec.Args) == 0 {
				text[in.Dst] = rootOf(spec)
			}
		case vm.OpField:
			text[in.Dst] = of(in.A) + " ." + p.Names[in.C]
		case vm.OpMapGet:
			text[in.Dst] = of(in.A) + " [" + p.Names[in.C] + "]"
		case vm.OpMove:
			text[in.Dst] = of(in.A)
		case vm.OpEqInt, vm.OpNeInt, vm.OpEqString, vm.OpNeString, vm.OpEqBool, vm.OpNeBool,
			vm.OpLtInt, vm.OpLeInt, vm.OpGtInt, vm.OpGeInt, vm.OpContainsString:
			left, right, label = in.A, in.B, in.Op.String()
			text[in.Dst] = fmt.Sprintf("(%s %s %s)", of(in.A), label, of(in.B))
		case vm.OpCall:
			spec := &p.Calls[in.C]
			described := "(" + of(in.A) + " " + spec.Label + spec.Literals
			for _, arg := range spec.Args {
				described += " " + of(arg)
			}
			text[in.Dst] = described + ")"
			op, _, _ := strings.Cut(spec.Label, " ")
			if spec.Global || len(spec.Args) != 1 {
				continue
			}
			lt, rt := spec.BindType, spec.ArgTypes[0]
			switch op {
			case "==", "!=", "<", "<=", ">", ">=":
				left, right = in.A, spec.Args[0]
				label = fmt.Sprintf("%s %s %s", typeClass(lt), op, typeClass(rt))
				if (op == ">" || op == ">=") && rt == types.Dict && (lt == types.Int || lt == types.Dict) {
					add(RuleOrderAgainstDict, "%s", label)
				}
			case "&&", "||":
				if lt != types.Bool || rt != types.Bool {
					add(RuleTruthiness, "%s %s %s", typeClass(lt), op, typeClass(rt))
				}
			}
		}
		if left < 0 {
			continue
		}
		switch {
		case constant(left) && constant(right):
			add(RuleTwoConstants, "%s: %v and %v", label, p.Init[left], p.Init[right])
		case left == right || of(left) == of(right):
			add(RuleSameOnBothSides, "%s", label)
		}
	}

	for i := 0; i < p.Entrypoints && i < len(p.Types); i++ {
		switch t := p.Types[i]; {
		case t == types.Bool, t == types.Block, t == types.Score, t == types.Any, t.IsArray(), t.NotSet():
		default:
			add(RuleNothingToJudge, "%s", typeClass(t))
		}
	}
	return out
}

// Unconditional lists the resources the program creates whatever the data
// is: those no && or ||, no if and no loop stands in front of. An asset
// filter that names a resource here reads it on every asset the filter is
// asked about, before anything has looked at what the asset is.
func Unconditional(p *vm.Program) []string {
	seen := map[string]bool{}
	var out []string
	until := int32(0)
	for pc := int32(0); pc < int32(len(p.Code)); pc++ {
		in := &p.Code[pc]
		switch in.Op {
		case vm.OpJumpIfTrue, vm.OpJumpIfFalse, vm.OpJump:
			until = max(until, in.C)
		case vm.OpIfNot:
			until = max(until, in.C, in.D)
		case vm.OpWhere, vm.OpMap, vm.OpWhereDict, vm.OpRecurse, vm.OpFieldDuplicates,
			vm.OpBlock, vm.OpBlockEach, vm.OpBlockAny, vm.OpBlockAlone:
			until = max(until, in.D)
		case vm.OpCreate:
			if name := p.Creates[in.C].Resource; pc >= until && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}

// typeClass names a type by what kind of thing it is, so that a finding
// about arrays reads the same for every kind of element.
func typeClass(t types.Type) string {
	switch {
	case t.IsResource():
		return "a resource"
	case t.IsArray():
		return "an array"
	case t.IsMap():
		return "a map"
	}
	return t.Label()
}
