// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package vm

import (
	"go.mondoo.com/mql/llx"
)

// This file is about values a provider could only read in part.
//
// A list put together from several regions can be there for some of them
// and refused for others. The provider hands over what it read and says
// which parts it could not read: the value's coverage gaps. A result
// computed from such a value is incomplete in the same way, and has to say
// so: `eips.length` is the length of what was read.
//
// The classic executor does not write gaps onto the values it computes. When
// it hands a result over, it collects the gaps of everything the result was
// computed from, along the code. So does the machine: a field that came back
// in part leaves its gaps with its slot, and a result's gaps are those of
// every slot it was computed from, which the program knows ahead of a run.
//
// One thing is coarser here. A slot inside a loop or a block is written once
// per element, and its gaps add up over the elements: the record of a later
// element may name a gap that only an earlier one met.

// dependencies says, for every slot, which slots its value is computed from.
// It is worked out once, the first time a run of the program meets a gap.
func (p *Program) dependencies() [][]int32 {
	p.depsOnce.Do(func() {
		deps := make([][]int32, len(p.Init))
		from := func(dst int32, slots ...int32) {
			if dst < 0 || int(dst) >= len(deps) {
				return
			}
			for _, s := range slots {
				if s >= 0 && int(s) < len(deps) && s != dst {
					deps[dst] = append(deps[dst], s)
				}
			}
		}
		for i := range p.Code {
			in := &p.Code[i]
			flags := opFlags[in.Op]
			if flags&writes != 0 || flags&(jumps|branches) != 0 {
				if flags&readsA != 0 {
					from(in.Dst, in.A)
				}
				if flags&readsB != 0 {
					from(in.Dst, in.B)
				}
			}
			switch in.Op {
			case OpCreate:
				spec := &p.Creates[in.C]
				from(in.Dst, spec.From)
				for a := range spec.Args {
					if spec.Args[a].Const == nil {
						from(in.Dst, spec.Args[a].Slot)
					}
				}
			case OpCall:
				from(in.Dst, p.Calls[in.C].Args...)
			case OpList:
				for _, el := range p.Lists[in.C].Elems {
					from(in.Dst, el.Slot)
				}
			case OpWhere, OpMap, OpWhereDict, OpRecurse, OpFieldDuplicates:
				loop := &p.Loops[in.C]
				from(in.Dst, loop.Result)
				from(in.Dst, loop.Needs...)
				from(loop.Elem, in.A)
				from(loop.Key, in.A)
			case OpBlock, OpBlockEach, OpBlockAny, OpBlockAlone:
				spec := &p.Blocks[in.C]
				for b := range spec.Points {
					from(in.Dst, spec.Points[b].Slot)
				}
				from(in.Dst, spec.Needs...)
				if in.Op != OpBlockAlone {
					from(spec.Elem, in.A)
				}
			}
		}
		p.deps = deps
	})
	return p.deps
}

// noteGaps keeps the gaps a field came back with for the slot it was read
// into.
func (m *Machine) noteGaps(slot int32, gaps []*llx.Error) {
	if len(m.gaps) < len(m.slots) {
		m.gaps = make([][]*llx.Error, len(m.slots))
	}
	m.gapped = true
	m.gaps[slot] = llx.UnionCoverageGaps(m.gaps[slot], gaps)
}

// gapsOf collects the gaps of everything a slot's value was computed from.
func (m *Machine) gapsOf(slot int32) []*llx.Error {
	if !m.gapped {
		return nil
	}
	deps := m.prog.dependencies()
	if cap(m.visited) < len(deps) {
		m.visited = make([]bool, len(deps))
	}
	visited := m.visited[:len(deps)]
	clear(visited)

	var out []*llx.Error
	stack := append(m.stack[:0], slot)
	for len(stack) != 0 {
		s := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if s < 0 || int(s) >= len(deps) || visited[s] {
			continue
		}
		visited[s] = true
		if int(s) < len(m.gaps) && len(m.gaps[s]) != 0 {
			out = llx.UnionCoverageGaps(out, m.gaps[s])
		}
		stack = append(stack, deps[s]...)
	}
	m.stack = stack[:0]
	return out
}
