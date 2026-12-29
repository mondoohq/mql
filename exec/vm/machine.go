// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package vm

import (
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"unicode/utf8"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// Data is where a Machine gets resources from. It is asked synchronously: a
// call returns when the value is there.
//
// Values use the representation the rest of MQL uses: int64, float64,
// string, bool, []any, map[string]any, llx.Resource, and nil for null.
type Data interface {
	// Create returns the resource a query names, such as users or
	// user(uid: 0). Arguments are passed as the query wrote them.
	Create(resource string, args map[string]*llx.Primitive) (llx.Resource, error)
	// Field reads one field of a resource. A value of which not every part
	// could be read is returned with what is missing as its error, made
	// with llx.Partial: the value is used, and the results computed from
	// it name the gaps.
	Field(resource llx.Resource, field string) (any, error)
}

// FromCreator is an optional interface of a Data source in which a resource can
// belong to another system than the one the query is asked of. A resource
// reached through such a resource is created where that one is.
type FromCreator interface {
	CreateFrom(from llx.Resource, resource string, args map[string]*llx.Primitive) (llx.Resource, error)
}

// Machine runs Programs. It keeps its memory between runs, so running the
// same or another Program again allocates little. A Machine must not be used
// from several goroutines at once; a Program may.
type Machine struct {
	// Props are the values of the properties a program reads, as the classic
	// executor is given them. They may be set before any Run.
	Props map[string]*llx.Primitive
	// Values are properties that are at hand as values. A property is looked
	// for here first, and what is found is what the program reads: it is
	// not copied, so it is not decoded once for every run that reads it,
	// which is what happens to a property in Props. For a caller that runs
	// many programs over one large property, like an event.
	Values map[string]any
	// ElementErrors runs programs with the ElementErrors feature, under which
	// a filter that could not judge an element has an error. It has the same
	// meaning as llx.MQLExecutorV2.ReportElementErrors.
	ElementErrors bool

	slots []any
	prog  *Program
	data  Data

	// A slot whose value could not be had holds nil and its error is in errs.
	// A slot whose value has to travel as the classic executor's RawData,
	// because there is more to it than the value, has that in raw. Both are
	// rare, so they are only looked at once one of them has happened in a
	// run: that is what careful says.
	errs    []error
	raw     []*llx.RawData
	careful bool
	// open has the slots of filters that could not judge every element, and
	// how many elements each of them kept.
	open map[int32]int

	// gaps are what a provider could not read of the value in a slot, and
	// gapped says that a run met any; see gaps.go.
	gaps    [][]*llx.Error
	gapped  bool
	visited []bool
	stack   []int32

	results []Result
	// letPanic leaves a panic to a caller that catches panics itself and
	// wants to see where they came from.
	letPanic bool
	detached *llx.Detached
	bind     llx.RawData
	args     []llx.RawData
	argPtrs  []*llx.RawData
}

// Run executes a program and returns its results, in the order of
// Program.Results. A result that could not be computed has an Err; the
// others stand. A panic in the data source is caught, as the classic
// executor's caller catches it, and is then the error of every result. The
// error Run itself returns is for a program that cannot be run at all.
//
// The returned slice is reused by the next Run.
func (m *Machine) Run(p *Program, data Data) (results []Result, err error) {
	if cap(m.results) < len(p.Results) {
		m.results = make([]Result, len(p.Results))
	}
	m.results = m.results[:len(p.Results)]
	if !m.letPanic {
		defer func() {
			if r := recover(); r != nil {
				results, err = m.results, nil
				for i := range results {
					results[i] = Result{Err: fmt.Errorf("panic during query execution: %v", r)}
				}
			}
		}()
	}

	if cap(m.slots) < len(p.Init) {
		m.slots = make([]any, len(p.Init))
	}
	m.slots = m.slots[:len(p.Init)]
	copy(m.slots, p.Init)
	m.prog, m.data = p, data
	if m.careful {
		clear(m.errs)
		clear(m.raw)
		clear(m.open)
		m.careful = false
	}
	if m.gapped {
		clear(m.gaps)
		m.gapped = false
	}

	if err := m.run(0, int32(len(p.Code))); err != nil {
		return nil, err
	}
	for i, s := range p.Results {
		m.results[i] = Result{Value: m.slots[s]}
		if m.careful {
			m.results[i].Err = m.errs[s]
		}
		if m.gapped {
			m.results[i].Gaps = m.gapsOf(s)
		}
	}
	return m.results, nil
}

func (m *Machine) beCareful() {
	if len(m.errs) < len(m.slots) {
		m.errs = make([]error, len(m.slots))
		m.raw = make([]*llx.RawData, len(m.slots))
	}
	m.careful = true
}

// fail puts an error in place of a slot's value.
func (m *Machine) fail(dst int32, err error) {
	m.beCareful()
	m.slots[dst], m.errs[dst], m.raw[dst] = nil, err, nil
}

// What an instruction does with its operands, for inherit.
const (
	readsA = 1 << iota
	readsB
	writes
	jumps
	loops
	// branches marks an instruction that, if A failed, fails Dst and goes on
	// at D.
	branches
	// typed marks an operation the classic executor has no builtin for on a
	// null of no type, which is everything but == and !=.
	typed
	// leftFirst marks an operation that is false with a null in A whatever
	// B is, a B that failed included: the classic executor's orderings look
	// at the left side before they ask for the right one.
	leftFirst
)

var opFlags = [...]uint16{
	OpCreate: writes,
	OpField:  readsA | writes, OpMapGet: readsA | writes | typed, OpMove: readsA | writes,
	OpEqInt: readsA | readsB | writes, OpNeInt: readsA | readsB | writes,
	OpEqString: readsA | readsB | writes, OpNeString: readsA | readsB | writes,
	OpEqBool: readsA | readsB | writes, OpNeBool: readsA | readsB | writes,
	OpMatch: readsA | writes, OpNoMatch: readsA | writes,
	OpIsNull: readsA | writes, OpNotNull: readsA | writes,
	OpLtInt: readsA | readsB | writes | typed | leftFirst, OpLeInt: readsA | readsB | writes | typed | leftFirst,
	OpGtInt: readsA | readsB | writes | typed | leftFirst, OpGeInt: readsA | readsB | writes | typed | leftFirst,
	OpContainsString: readsA | readsB | writes | typed | leftFirst,
	OpTruthy:         readsA | writes,
	OpJumpIfTrue:     readsA | jumps | typed, OpJumpIfFalse: readsA | jumps | typed,
	OpSetBool: writes,
	OpLen:     readsA | writes | typed, OpIsEmpty: readsA | writes | typed,
	OpNotEmpty: readsA | writes | typed, OpHasOne: readsA | writes | typed,
	OpRecurse: readsA | writes | loops | typed, OpFieldDuplicates: readsA | writes | loops | typed,
	OpTruthyOf: readsA | writes,
	OpWhere:    readsA | writes | loops | typed, OpMap: readsA | writes | loops | typed,
	OpWhereDict: readsA | writes | loops | typed,
	// The builtin decides what an error in an argument means.
	OpCall: readsA | writes,
	OpFail: readsA | writes,
	OpProp: writes, OpList: writes, OpNoValue: writes,
	OpIfNot: readsA | branches, OpNeed: readsA | branches, OpJump: 0,
	OpBlock: readsA | writes | loops | typed, OpBlockEach: readsA | writes | loops | typed,
	OpBlockAny: readsA | writes | loops | typed, OpBlockAlone: writes,
}

// inherit is the classic executor's rule for errors: what is computed from a
// value that could not be had cannot be had either, for the same reason. It
// reports whether the instruction is done with, and where to go on if not at
// the next one.
func (m *Machine) inherit(in *Instr) (done bool, next int32) {
	flags := opFlags[in.Op]
	var err error
	if flags&readsA != 0 {
		err = m.errs[in.A]
		if kept, ok := m.open[in.A]; ok {
			if in.Op == OpBlockEach && kept > 0 {
				// The block runs on what was kept, and takes over the error.
				err = nil
			}
			if answer, ok := llx.QuantifierOfKept(m.quantifier(in), kept); ok {
				m.slots[in.Dst], m.errs[in.Dst], m.raw[in.Dst] = answer, nil, nil
				return true, -1
			}
		}
		if raw := m.raw[in.A]; err == nil && flags&typed != 0 && raw != nil && raw.Value == nil && raw.Type == types.Nil {
			err = errors.New("cannot find function '" + in.Op.String() + "' for type 'null'")
		}
	}
	if err == nil && flags&readsB != 0 && (flags&leftFirst == 0 || m.slots[in.A] != nil) {
		err = m.errs[in.B]
	}
	if flags&writes != 0 {
		m.errs[in.Dst], m.raw[in.Dst] = nil, nil
		delete(m.open, in.Dst)
	}
	if err == nil {
		return false, 0
	}
	m.slots[in.Dst], m.errs[in.Dst], m.raw[in.Dst] = nil, err, nil
	switch {
	case flags&jumps != 0:
		return true, in.C
	case flags&(loops|branches) != 0:
		return true, in.D
	}
	return true, -1
}

// quantifier is the name of the quantifier an instruction computes, or "".
// OpIsEmpty is $all too, but the filter of an $all is never open.
func (m *Machine) quantifier(in *Instr) string {
	switch in.Op {
	case OpIsEmpty:
		return "$none"
	case OpNotEmpty:
		return "$any"
	case OpHasOne:
		return "$one"
	case OpCall:
		return m.prog.Calls[in.C].Label
	}
	return ""
}

// keeps is keep for the filter as a whole. With ElementErrors, an element whose
// answer could not be had is not kept, and its error is added to unread.
func (m *Machine) keeps(loop *LoopSpec, unread *[]error) bool {
	if m.ElementErrors && m.careful && !loop.Negate {
		if err := m.errs[loop.Result]; err != nil {
			*unread = append(*unread, err)
			return false
		}
	}
	return m.keep(loop) != loop.Negate
}

// filtered puts the result of a filter in its slot, with the errors of the
// elements it could not judge.
func (m *Machine) filtered(dst int32, value any, kept int, unread []error) {
	m.slots[dst] = value
	if err := llx.JoinElementErrors(unread); err != nil {
		m.beCareful()
		m.errs[dst] = err
		if m.open == nil {
			m.open = map[int32]int{}
		}
		m.open[dst] = kept
	}
}

// keep says whether a filter's body said yes to the element, by the classic
// executor's rule: an answer that is not there, or could not be had, is a no.
func (m *Machine) keep(loop *LoopSpec) bool {
	v := m.slots[loop.Result]
	if b, ok := v.(bool); ok {
		return b
	}
	// A block is judged in the form the classic executor has it in.
	rd := llx.RawData{Type: loop.ResultType, Value: ClassicValue(v)}
	yes, valid := rd.IsTruthy()
	return yes || !valid
}

// record runs a block's statements on a value and returns what they gave,
// with the first error among them.
func (m *Machine) record(spec *BlockSpec, on any, body, end int32) (*Record, error, error) {
	if spec.Elem >= 0 {
		m.slots[spec.Elem] = on
	}
	if err := m.run(body, end); err != nil {
		return nil, nil, err
	}
	rec := &Record{Block: spec, Results: make([]Result, len(spec.Points))}
	var failed error
	for i := range spec.Points {
		slot := spec.Points[i].Slot
		rec.Results[i].Value = m.slots[slot]
		if m.gapped {
			rec.Results[i].Gaps = m.gapsOf(slot)
		}
		if m.careful {
			if err := m.errs[slot]; err != nil {
				rec.Results[i].Err = err
				if failed == nil {
					failed = err
				}
			}
		}
	}
	if spec.OnType != "" {
		rec.On, _ = on.(llx.Resource)
	}
	return rec, failed, nil
}

// blockNeedsFailed is needsFailed for a block.
func (m *Machine) blockNeedsFailed(spec *BlockSpec) error {
	if m.careful {
		for _, slot := range spec.Needs {
			if err := m.errs[slot]; err != nil {
				return err
			}
		}
	}
	return nil
}

// needsFailed returns the error of a value from outside that a loop's body
// uses, if one of them could not be had.
func (m *Machine) needsFailed(loop *LoopSpec) error {
	if m.careful {
		for _, slot := range loop.Needs {
			if err := m.errs[slot]; err != nil {
				return err
			}
		}
	}
	return nil
}

func truthy(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

func (m *Machine) run(pc, end int32) error {
	p, s := m.prog, m.slots
	for pc < end {
		in := &p.Code[pc]
		pc++
		if m.careful {
			if done, next := m.inherit(in); done {
				if next >= 0 {
					pc = next
				}
				continue
			}
		}
		switch in.Op {
		case OpCreate:
			res, err := m.create(&p.Creates[in.C])
			if err != nil {
				m.fail(in.Dst, err)
				continue
			}
			s[in.Dst] = res

		case OpField:
			res, ok := s[in.A].(llx.Resource)
			if !ok {
				// A field of a resource that is not there is null, and a null
				// of no type: a field of that, in turn, is an error. This is
				// what the classic executor does.
				if raw := m.raw; m.careful && raw[in.A] != nil && raw[in.A].Type == types.Nil {
					m.fail(in.Dst, errors.New("cannot find function '"+p.Names[in.C]+"' for type 'null'"))
					continue
				}
				m.beCareful()
				s[in.Dst], m.raw[in.Dst] = nil, llx.NilData
				continue
			}
			v, err := m.data.Field(res, p.Names[in.C])
			if gaps, partial := llx.CoverageGapsOf(err); partial {
				// The value stands; what was not read of it is kept with
				// the slot.
				m.noteGaps(in.Dst, gaps)
				err = nil
			}
			if err != nil {
				m.fail(in.Dst, err)
				continue
			}
			s[in.Dst] = v

		case OpCall:
			m.call(in, &p.Calls[in.C])

		case OpFail:
			m.fail(in.Dst, errors.New(p.Names[in.C]))

		case OpProp:
			if value, ok := m.Values[p.Names[in.C]]; ok {
				s[in.Dst] = value
				continue
			}
			prop, ok := m.Props[p.Names[in.C]]
			if !ok {
				m.fail(in.Dst, errors.New("cannot find property '"+p.Names[in.C]+"'"))
				continue
			}
			value := prop.RawData()
			if value.Error != nil {
				m.fail(in.Dst, value.Error)
				continue
			}
			s[in.Dst] = value.Value

		case OpList:
			elems := p.Lists[in.C].Elems
			list := make([]any, len(elems))
			var failed error
			for i, el := range elems {
				list[i] = s[el.Slot]
				if m.careful && failed == nil {
					failed = m.errs[el.Slot]
				}
			}
			if failed != nil {
				m.fail(in.Dst, failed)
				continue
			}
			if keys := p.Lists[in.C].Keys; keys != nil {
				dict := make(map[string]any, len(keys))
				for i, key := range keys {
					dict[key] = list[i]
				}
				s[in.Dst] = dict
				continue
			}
			s[in.Dst] = list

		case OpBlock, OpBlockEach, OpBlockAny, OpBlockAlone:
			spec := &p.Blocks[in.C]
			body, end := pc, in.D
			pc = end

			var on any
			var list []any
			each := false
			if in.Op != OpBlockAlone {
				on = s[in.A]
				if on == nil {
					s[in.Dst] = nil
					continue
				}
				list, each = on.([]any)
				switch {
				case in.Op == OpBlock:
					each = false
				case in.Op == OpBlockEach && !each:
					m.fail(in.Dst, errors.New("failed to typecast the value a block is called on into an array"))
					continue
				}
			}
			if each && len(list) == 0 {
				s[in.Dst] = []any{}
				continue
			}
			if err := m.blockNeedsFailed(spec); err != nil {
				m.fail(in.Dst, err)
				continue
			}

			// A block in which something failed is still there, with what
			// did not fail, and is itself failed.
			var failed error
			if !each {
				rec, recFailed, err := m.record(spec, on, body, end)
				if err != nil {
					return err
				}
				s[in.Dst], failed = rec, recFailed
			} else {
				out := make([]any, len(list))
				for i, el := range list {
					rec, recFailed, err := m.record(spec, el, body, end)
					if err != nil {
						return err
					}
					out[i] = rec
					if failed == nil {
						failed = recFailed
					}
				}
				s[in.Dst] = out
			}
			if failed == nil && in.Op == OpBlockEach && m.careful {
				failed = m.errs[in.A]
			}
			if failed != nil {
				m.beCareful()
				m.errs[in.Dst] = failed
			}

		case OpIfNot:
			if !truthy(s[in.A]) {
				pc = in.C
			}
		case OpJump:
			pc = in.C
		case OpNeed:
			// Only there for what it does when A failed.
		case OpNoValue:
			m.beCareful()
			s[in.Dst], m.raw[in.Dst] = nil, llx.NilData

		case OpMapGet:
			s[in.Dst] = nil
			switch mp := s[in.A].(type) {
			case map[string]any:
				if v, ok := mp[p.Names[in.C]]; ok {
					s[in.Dst] = v
				}
			case map[string]string:
				if v, ok := mp[p.Names[in.C]]; ok {
					s[in.Dst] = v
				}
			}

		case OpMove:
			s[in.Dst] = s[in.A]
			if m.careful {
				m.raw[in.Dst] = m.raw[in.A]
			}

		case OpEqInt, OpNeInt:
			l, lOK := s[in.A].(int64)
			r, rOK := s[in.B].(int64)
			s[in.Dst] = equality(lOK, rOK, lOK && rOK && l == r, in.Op == OpNeInt)
		case OpEqString, OpNeString:
			l, lOK := s[in.A].(string)
			r, rOK := s[in.B].(string)
			s[in.Dst] = equality(lOK, rOK, lOK && rOK && l == r, in.Op == OpNeString)
		case OpEqBool, OpNeBool:
			l, lOK := s[in.A].(bool)
			r, rOK := s[in.B].(bool)
			s[in.Dst] = equality(lOK, rOK, lOK && rOK && l == r, in.Op == OpNeBool)
		case OpMatch, OpNoMatch:
			l, lOK := s[in.A].(string)
			re := s[in.B].(*regexp.Regexp)
			s[in.Dst] = equality(lOK, true, lOK && re.MatchString(l), in.Op == OpNoMatch)
		case OpIsNull:
			s[in.Dst] = s[in.A] == nil
		case OpNotNull:
			s[in.Dst] = s[in.A] != nil

		case OpLtInt, OpLeInt, OpGtInt, OpGeInt:
			l, lOK := s[in.A].(int64)
			r, rOK := s[in.B].(int64)
			res := false
			if lOK && rOK {
				switch in.Op {
				case OpLtInt:
					res = l < r
				case OpLeInt:
					res = l <= r
				case OpGtInt:
					res = l > r
				default:
					res = l >= r
				}
			}
			s[in.Dst] = res

		case OpContainsString:
			l, lOK := s[in.A].(string)
			r, rOK := s[in.B].(string)
			s[in.Dst] = lOK && rOK && strings.Contains(l, r)

		case OpTruthy:
			s[in.Dst] = truthy(s[in.A])
		case OpJumpIfTrue:
			if truthy(s[in.A]) {
				pc = in.C
			}
		case OpJumpIfFalse:
			if !truthy(s[in.A]) {
				pc = in.C
			}
		case OpSetBool:
			s[in.Dst] = in.C != 0

		case OpLen:
			switch v := s[in.A].(type) {
			case []any:
				s[in.Dst] = int64(len(v))
			case string:
				s[in.Dst] = int64(utf8.RuneCountInString(v))
			default:
				s[in.Dst] = nil
			}
		case OpIsEmpty, OpNotEmpty, OpHasOne:
			// A null list gives a null answer, as in the classic executor,
			// so a check on something that could not be read does not pass.
			list, ok := s[in.A].([]any)
			if !ok {
				s[in.Dst] = nil
				continue
			}
			switch in.Op {
			case OpIsEmpty:
				s[in.Dst] = len(list) == 0
			case OpNotEmpty:
				s[in.Dst] = len(list) != 0
			default:
				s[in.Dst] = len(list) == 1
			}

		case OpTruthyOf:
			rd := llx.RawData{Type: p.Kinds[in.C], Value: ClassicValue(s[in.A])}
			s[in.Dst], _ = rd.IsTruthy()

		case OpRecurse:
			loop := &p.Loops[in.C]
			body, end := pc, in.D
			pc = end
			if s[in.A] == nil {
				s[in.Dst] = nil
				continue
			}
			// Lists and maps are gone through level by level; what the body
			// says yes to is kept, and what is itself a list or a map is
			// gone through in turn.
			remaining, out := []any{s[in.A]}, []any{}
			var failed error
			var unread []error
			for len(remaining) != 0 && failed == nil {
				var list []any
				switch x := remaining[0].(type) {
				case []any:
					list = x
				case map[string]any:
					list = make([]any, 0, len(x))
					for _, v := range x {
						list = append(list, v)
					}
				}
				remaining = remaining[1:]
				if len(list) == 0 {
					continue
				}
				if failed = m.needsFailed(loop); failed != nil {
					break
				}
				for i, el := range list {
					s[loop.Key], s[loop.Elem] = i, el
					if err := m.run(body, end); err != nil {
						return err
					}
					if m.keeps(loop, &unread) {
						out = append(out, el)
					}
					switch el.(type) {
					case []any, map[string]any:
						remaining = append(remaining, el)
					}
				}
			}
			if failed != nil {
				m.fail(in.Dst, failed)
				continue
			}
			m.filtered(in.Dst, out, len(out), unread)

		case OpFieldDuplicates:
			loop := &p.Loops[in.C]
			body, end := pc, in.D
			pc = end
			list, ok := s[in.A].([]any)
			if !ok || len(list) == 0 {
				s[in.Dst] = s[in.A]
				continue
			}
			if err := m.needsFailed(loop); err != nil {
				m.fail(in.Dst, err)
				continue
			}
			fields := make([]*llx.RawData, len(list))
			for i, el := range list {
				s[loop.Elem] = el
				if err := m.run(body, end); err != nil {
					return err
				}
				fields[i] = &llx.RawData{Type: loop.ResultType, Value: s[loop.Result]}
				if m.careful {
					fields[i].Error = m.errs[loop.Result]
					if raw := m.raw[loop.Result]; raw != nil {
						fields[i].Type = raw.Type
					}
				}
			}
			// Which of them are duplicates is the classic executor's to say.
			res := llx.FieldDuplicates(list, fields, loop.ListType, loop.BindType)
			if res.Error != nil {
				m.fail(in.Dst, res.Error)
				continue
			}
			var unread []error
			if m.ElementErrors {
				for i := range fields {
					unread = append(unread, fields[i].Error)
				}
			}
			found, _ := res.Value.([]any)
			m.filtered(in.Dst, res.Value, len(found), unread)

		case OpWhere, OpMap:
			list, ok := s[in.A].([]any)
			if !ok {
				s[in.Dst] = nil
				pc = in.D
				if loop := &p.Loops[in.C]; loop.Dict && s[in.A] != nil {
					m.fail(in.Dst, errors.New("failed to call dict.map on a non-list value"))
				}
				continue
			}
			loop := &p.Loops[in.C]
			if loop.Dict {
				// Over a dict, a map leaves out what the body gives nothing
				// for, and an element it fails on is one of those.
				out := []any{}
				if len(list) != 0 {
					if err := m.needsFailed(loop); err != nil {
						m.fail(in.Dst, err)
						pc = in.D
						continue
					}
				}
				var unread []error
				for _, el := range list {
					s[loop.Elem] = el
					if err := m.run(pc, in.D); err != nil {
						return err
					}
					if v := s[loop.Result]; v != nil {
						out = append(out, v)
					}
					if m.ElementErrors && m.careful {
						unread = append(unread, m.errs[loop.Result])
					}
				}
				s[in.Dst] = out
				if err := llx.JoinElementErrors(unread); err != nil {
					m.errs[in.Dst] = err
				}
				pc = in.D
				continue
			}
			out := make([]any, 0, len(list))
			if len(list) != 0 {
				if err := m.needsFailed(loop); err != nil {
					m.fail(in.Dst, err)
					pc = in.D
					continue
				}
			}
			var failed error
			var unread []error
			for _, el := range list {
				s[loop.Elem] = el
				if err := m.run(pc, in.D); err != nil {
					return err
				}
				if in.Op == OpMap {
					out = append(out, s[loop.Result])
					if m.careful && failed == nil {
						failed = m.errs[loop.Result]
					}
					if m.ElementErrors && m.careful {
						unread = append(unread, m.errs[loop.Result])
					}
				} else if m.keeps(loop, &unread) {
					out = append(out, el)
				}
			}
			if in.Op == OpWhere {
				m.filtered(in.Dst, out, len(out), unread)
				pc = in.D
				continue
			}
			s[in.Dst] = out
			if failed != nil && loop.BindType.IsResource() {
				if err := llx.JoinElementErrors(unread); err != nil {
					m.errs[in.Dst] = err
				}
			} else if failed != nil {
				// One element that could not be mapped spoils a list of
				// values. Over the list of a resource the classic executor
				// leaves a null where an element could not be mapped, and
				// the list stands.
				m.fail(in.Dst, failed)
			}
			pc = in.D

		case OpWhereDict:
			loop := &p.Loops[in.C]
			body, end := pc, in.D
			pc = end
			var list []any
			switch v := s[in.A].(type) {
			case nil:
				s[in.Dst] = nil
				continue
			case []any:
				list = v
			case string:
				if loop.Search {
					// The body runs once, on the string as something to look
					// into, and its answer is the filter's.
					m.beCareful()
					s[loop.Key], s[loop.Elem] = nil, v
					m.raw[loop.Elem] = &llx.RawData{Type: types.StringSlice, Value: v}
					if err := m.run(body, end); err != nil {
						return err
					}
					m.raw[loop.Elem] = nil
					// With the type it came out as: looking for a null gives
					// a null that is no dict, which has no length.
					s[in.Dst], m.raw[in.Dst] = s[loop.Result], m.raw[loop.Result]
					if err := m.errs[loop.Result]; err != nil {
						m.fail(in.Dst, err)
					}
					continue
				}
				// A string where a list was expected is a list of one.
				list = []any{v}
			case map[string]any:
				if len(v) == 0 {
					s[in.Dst] = v
					continue
				}
				if err := m.needsFailed(loop); err != nil {
					m.fail(in.Dst, err)
					continue
				}
				out := make(map[string]any, len(v))
				var unread []error
				for key, el := range v {
					s[loop.Key], s[loop.Elem] = key, el
					if err := m.run(body, end); err != nil {
						return err
					}
					if m.keeps(loop, &unread) {
						out[key] = el
					}
				}
				m.filtered(in.Dst, out, len(out), unread)
				continue
			default:
				m.fail(in.Dst, errors.New("failed to call dict.where on this value"))
				continue
			}
			if len(list) == 0 {
				s[in.Dst] = list
				continue
			}
			if err := m.needsFailed(loop); err != nil {
				m.fail(in.Dst, err)
				continue
			}
			out := make([]any, 0, len(list))
			var unread []error
			for i, el := range list {
				s[loop.Key], s[loop.Elem] = i, el
				if err := m.run(body, end); err != nil {
					return err
				}
				if m.keeps(loop, &unread) {
					out = append(out, el)
				}
			}
			m.filtered(in.Dst, out, len(out), unread)

		default:
			return fmt.Errorf("vm: unknown instruction %s at %d", in.Op, pc-1)
		}
	}
	return nil
}

// equality applies MQL's rule for == and != around null: a null left side
// equals exactly a null right side, and a null right side equals nothing
// else.
func equality(leftSet, rightSet, equal, negate bool) bool {
	var res bool
	switch {
	case !leftSet:
		res = !rightSet
	case !rightSet:
		res = false
	default:
		res = equal
	}
	return res != negate
}

// call runs a builtin of the classic executor on the values in the slots.
// callObserver, if set, is shown every call of a builtin: what it was called
// on, what it was given and what it gave back. The tests set it to collect
// the values real policies put through the builtins.
var callObserver func(spec *CallSpec, bind *llx.RawData, args []*llx.RawData, res *llx.RawData)

func (m *Machine) call(in *Instr, spec *CallSpec) {
	if m.detached == nil {
		m.detached = llx.NewDetached()
	}
	m.detached.ReportElementErrors(m.ElementErrors)
	s := m.slots

	m.bind = llx.RawData{Type: spec.BindType, Value: s[in.A]}
	bind := &m.bind
	if m.careful && m.raw[in.A] != nil && !spec.Global {
		bind = m.raw[in.A]
	}

	if cap(m.args) < len(spec.Args) {
		m.args = make([]llx.RawData, len(spec.Args))
		m.argPtrs = make([]*llx.RawData, len(spec.Args))
	}
	args := m.argPtrs[:len(spec.Args)]
	for i, slot := range spec.Args {
		m.args[i] = llx.RawData{Type: spec.ArgTypes[i], Value: s[slot]}
		args[i] = &m.args[i]
		if m.careful {
			if raw := m.raw[slot]; raw != nil {
				args[i] = raw
			} else {
				m.args[i].Error = m.errs[slot]
			}
		}
	}

	if spec.Blocks {
		// The builtin knows blocks in the classic executor's form.
		bind.Value = ClassicValue(bind.Value)
		for i := range args {
			args[i].Value = ClassicValue(args[i].Value)
		}
	}

	// A builtin that panics fails its own step, as it does in the classic
	// executor, where a step that is never asked for never panics: the
	// right side of an || whose left side is true, for one.
	var res *llx.RawData
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				res, err = nil, &BuiltinPanic{Value: r, Site: panicSite(), Stack: debug.Stack()}
			}
		}()
		res, err = m.detached.Call(spec.Func, bind, args)
	}()
	if callObserver != nil && res != nil {
		callObserver(spec, bind, args, res)
	}
	if err == nil {
		err = res.Error
	}
	if err != nil {
		m.fail(in.Dst, err)
		return
	}
	s[in.Dst] = res.Value

	// A result with more to it than its value is kept whole for whoever
	// reads the slot: a value of a type other than the one announced, on
	// which the classic executor picks other builtins (a null of no type,
	// or what `flat` gives for a list out of a dict), or a walk towards a
	// key with dots in it that is still under way.
	if res.HasExecutionState() || res.Type != spec.Func.Type {
		// The builtin may have handed back what it was given, which is
		// overwritten by the next call.
		scratch := res == &m.bind
		for i := range args {
			scratch = scratch || res == &m.args[i]
		}
		if scratch {
			kept := *res
			res = &kept
		}
		m.beCareful()
		m.raw[in.Dst] = res
	}
}

// BuiltinPanic is the error of a step whose builtin panicked. A caller that
// reports panics finds in it what was panicked with, and where: the
// function and line, and the stack as it was then. Report panics with it
// if the step is part of a result.
type BuiltinPanic struct {
	Value any
	Site  string
	Stack []byte
}

// panicSite is the function and line that panicked, as "func file:line":
// the first frame below the panic that is not the runtime's own. It has to
// be called while the panic is being recovered.
func panicSite() string {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	inPanic := false
	for {
		frame, more := frames.Next()
		if inPanic && !strings.HasPrefix(frame.Function, "runtime.") {
			return fmt.Sprintf("%s %s:%d", frame.Function, frame.File, frame.Line)
		}
		if frame.Function == "runtime.gopanic" {
			inPanic = true
		}
		if !more {
			return "unknown"
		}
	}
}

func (p *BuiltinPanic) Error() string {
	return fmt.Sprintf("panic during query execution: %v", p.Value)
}

func (m *Machine) create(spec *CreateSpec) (llx.Resource, error) {
	var args map[string]*llx.Primitive
	if len(spec.Args) != 0 {
		args = make(map[string]*llx.Primitive, len(spec.Args))
		for i := range spec.Args {
			a := &spec.Args[i]
			if a.Const != nil {
				args[a.Name] = a.Const
				continue
			}
			if m.careful && m.errs[a.Slot] != nil {
				return nil, m.errs[a.Slot]
			}
			res := (&llx.RawData{Type: a.Type, Value: m.slots[a.Slot]}).Result()
			if res.Error != "" {
				return nil, fmt.Errorf("%s(%s): %s", spec.Resource, a.Name, res.Error)
			}
			args[a.Name] = res.Data
		}
	}
	if spec.From >= 0 {
		if m.careful && m.errs[spec.From] != nil {
			return nil, m.errs[spec.From]
		}
		if creator, ok := m.data.(FromCreator); ok {
			from, _ := m.slots[spec.From].(llx.Resource)
			return creator.CreateFrom(from, spec.Resource, args)
		}
	}
	// Errors are passed on as they are: the classic executor reports the
	// provider's own words.
	return m.data.Create(spec.Resource, args)
}
