// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package vm

import (
	"errors"
	"fmt"
	"regexp"
	"sort"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/types"
)

// ErrUnsupported is what Compile reports for code it cannot lower. The code
// is still valid MQL; run it with the classic executor.
var ErrUnsupported = errors.New("not supported by the vm")

// errNotNative says there is no instruction for an operation. Nothing has
// been emitted for it yet, so it can still be compiled as a call of the
// classic executor's builtin.
var errNotNative = errors.New("no instruction for this")

func unsupported(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrUnsupported}, args...)...)
}

// Compile lowers compiled MQL into a Program. The schema is the one the code
// was compiled against.
//
// Code is generated from the entrypoints backwards, so a step is only
// emitted where something needs it. That is what keeps the right side of
// && and || from running when the left side decides, as in the classic
// executor.
func Compile(code *llx.CodeV2, schema resources.ResourcesSchema) (*Program, error) {
	return CompileWith(code, schema, Options{})
}

// CompileWith is Compile with Options.
func CompileWith(code *llx.CodeV2, schema resources.ResourcesSchema, options Options) (*Program, error) {
	if code == nil || len(code.Blocks) == 0 {
		return nil, unsupported("empty code")
	}
	c := &compiler{
		code:    code,
		schema:  schema,
		options: options,
		p:       &Program{},
		scopes:  []map[uint64]int32{{}},
		same:    []map[string]int32{{}},
		names:   map[string]int32{},
		views:   map[uint64]bool{},
	}
	if len(code.Blocks[0].Entrypoints) == 0 {
		return nil, unsupported("code without a result")
	}
	points, entrypoints, err := c.points(code.Blocks[0])
	if err != nil {
		return nil, err
	}
	for _, point := range points {
		c.p.Results = append(c.p.Results, point.Slot)
		c.p.Types = append(c.p.Types, point.Type)
		c.p.Checksums = append(c.p.Checksums, point.Checksum)
		c.p.NullTypes = append(c.p.NullTypes, point.NullType)
	}
	c.p.Entrypoints = entrypoints
	return c.p, nil
}

// points emits what a block reports: its statements and, if they are asked
// for, its datapoints. It returns them with the number of statements.
func (c *compiler) points(block *llx.Block) ([]Point, int, error) {
	refs := block.Entrypoints
	if c.options.Datapoints {
		// Datapoints first: they are read whatever happens, and a statement
		// that needs one finds it there.
		for _, ref := range block.Datapoints {
			if _, err := c.value(ref); err != nil {
				return nil, 0, err
			}
		}
		refs = append(append([]uint64{}, refs...), block.Datapoints...)
	}
	var points []Point
	seen := map[uint64]bool{}
	for _, ref := range refs {
		if seen[ref] {
			continue
		}
		seen[ref] = true
		slot, err := c.value(ref)
		if err != nil {
			return nil, 0, err
		}
		if c.views[ref] {
			// The classic executor reports a resource here, not an array.
			return nil, 0, unsupported("a filtered list resource as the result")
		}
		points = append(points, Point{Slot: slot, Type: c.typeOf(ref), NullType: c.nullTypeOf(ref), Checksum: c.code.Checksums[ref]})
	}
	return points, len(block.Entrypoints), nil
}

type compiler struct {
	code    *llx.CodeV2
	schema  resources.ResourcesSchema
	options Options
	p       *Program
	// scopes remember which slot holds a step's value. Code emitted inside
	// a region that may not run, or runs once per element, is only good
	// inside that region: its scope is dropped when the region ends.
	scopes []map[uint64]int32
	// same remembers reads by what they read, not by which step asked: two
	// steps that create the same resource, or read the same field of the
	// same value, share one instruction. It is scoped like scopes.
	same  []map[string]int32
	names map[string]int32
	// loopAt is where the instruction of the loop compiled last is.
	loopAt int
	// views are steps whose value is the array of a filtered list resource.
	// The classic executor builds a resource for `users.where(...)`; here it
	// is just the filtered array, and `.list` on it is the array itself.
	views map[uint64]bool
}

func (c *compiler) slot() int32 {
	c.p.Init = append(c.p.Init, nil)
	return int32(len(c.p.Init) - 1)
}

func (c *compiler) constant(v any) int32 {
	s := c.slot()
	c.p.Init[s] = v
	return s
}

func (c *compiler) name(n string) int32 {
	if i, ok := c.names[n]; ok {
		return i
	}
	c.p.Names = append(c.p.Names, n)
	c.names[n] = int32(len(c.p.Names) - 1)
	return c.names[n]
}

func (c *compiler) emit(in Instr) int { c.p.Code = append(c.p.Code, in); return len(c.p.Code) - 1 }

func (c *compiler) push() {
	c.scopes = append(c.scopes, map[uint64]int32{})
	c.same = append(c.same, map[string]int32{})
}

func (c *compiler) pop() {
	c.scopes = c.scopes[:len(c.scopes)-1]
	c.same = c.same[:len(c.same)-1]
}

// once emits a read the first time it is asked for under the given key and
// returns the same slot to everyone who asks again while it is in scope.
func (c *compiler) once(key string, emit func() int32) int32 {
	for i := len(c.same) - 1; i >= 0; i-- {
		if s, ok := c.same[i][key]; ok {
			return s
		}
	}
	s := emit()
	c.same[len(c.same)-1][key] = s
	return s
}

func (c *compiler) lookup(ref uint64) (int32, bool) {
	for i := len(c.scopes) - 1; i >= 0; i-- {
		if s, ok := c.scopes[i][ref]; ok {
			return s, true
		}
	}
	return 0, false
}

func (c *compiler) chunk(ref uint64) (*llx.Chunk, error) {
	block, index := ref>>32, uint64(uint32(ref))
	if block == 0 || block > uint64(len(c.code.Blocks)) {
		return nil, unsupported("reference to a block that does not exist")
	}
	chunks := c.code.Blocks[block-1].Chunks
	if index == 0 || index > uint64(len(chunks)) {
		return nil, unsupported("reference to a step that does not exist")
	}
	return chunks[index-1], nil
}

// typeOf is the MQL type of a step's value.
func (c *compiler) typeOf(ref uint64) types.Type {
	chunk, err := c.chunk(ref)
	if err != nil {
		return types.Unset
	}
	if chunk.Call == llx.Chunk_PRIMITIVE {
		t := types.Type(chunk.Primitive.GetType())
		if t == types.Ref {
			if target, ok := chunk.Primitive.RefV2(); ok {
				return c.typeOf(target)
			}
		}
		return t
	}
	if chunk.Call == llx.Chunk_PROPERTY {
		return types.Type(chunk.Primitive.GetType())
	}
	if chunk.Function == nil {
		return types.Resource(chunk.Id)
	}
	return types.Type(chunk.Function.Type)
}

// nullTypeOf is the type the classic executor gives a null in place of a
// step's value. It is the step's type, except for a block called on a value
// that is not there: that is a null of the value's type, or for a list of
// its elements' type.
func (c *compiler) nullTypeOf(ref uint64) types.Type {
	chunk, err := c.chunk(ref)
	if err != nil {
		return types.Unset
	}
	if chunk.Call == llx.Chunk_PRIMITIVE {
		if types.Type(chunk.Primitive.GetType()) == types.Ref {
			if target, ok := chunk.Primitive.RefV2(); ok {
				return c.nullTypeOf(target)
			}
		}
		return c.typeOf(ref)
	}
	if f := chunk.Function; f != nil && chunk.Id == "{}" && f.Binding != 0 {
		if bt := c.typeOf(f.Binding); bt.IsArray() {
			return bt.Child()
		} else {
			return bt
		}
	}
	return c.typeOf(ref)
}

// value makes sure a step's value is computed and returns its slot.
func (c *compiler) value(ref uint64) (int32, error) {
	if s, ok := c.lookup(ref); ok {
		return s, nil
	}
	chunk, err := c.chunk(ref)
	if err != nil {
		return 0, err
	}
	var s int32
	if chunk.Call == llx.Chunk_PRIMITIVE {
		block := c.code.Blocks[ref>>32-1]
		if uint64(uint32(ref)) <= uint64(block.Parameters) {
			// A block parameter is defined by the loop that runs the block.
			return 0, unsupported("a block's parameter is used outside the block")
		}
		s, _, err = c.operand(chunk.Primitive)
		// A name for a filtered list is a filtered list.
		if target, ok := chunk.Primitive.RefV2(); ok && types.Type(chunk.Primitive.Type) == types.Ref && c.views[target] {
			c.views[ref] = true
		}
	} else if chunk.Call == llx.Chunk_PROPERTY {
		// A property is the same value wherever the query names it.
		s = c.once("prop "+chunk.Id, func() int32 {
			dst := c.slot()
			c.emit(Instr{Op: OpProp, Dst: dst, C: c.name(chunk.Id)})
			return dst
		})
	} else {
		s, err = c.call(ref, chunk)
	}
	if err != nil {
		return 0, err
	}
	c.scopes[len(c.scopes)-1][ref] = s
	return s, nil
}

// operand is a literal or a reference used as an argument.
func (c *compiler) operand(p *llx.Primitive) (int32, types.Type, error) {
	if p == nil {
		return 0, types.Unset, unsupported("missing argument")
	}
	t := types.Type(p.Type)
	switch {
	case t == types.Ref:
		ref, ok := p.RefV2()
		if !ok {
			return 0, t, unsupported("malformed reference")
		}
		s, err := c.value(ref)
		return s, c.typeOf(ref), err
	case t.IsFunction():
		return 0, t, unsupported("a block used as a value")
	case t.IsArray():
		if plain(p) {
			return c.constant(p.RawData().Value), t, nil
		}
		// An array with values of other steps in it is put together when
		// those are there.
		spec := ListSpec{Elems: make([]ListElem, len(p.Array))}
		for i, el := range p.Array {
			et := types.Type(el.GetType())
			switch {
			case et == types.Ref:
				slot, _, err := c.operand(el)
				if err != nil {
					return 0, t, err
				}
				spec.Elems[i].Slot = slot
			case plain(el):
				spec.Elems[i].Slot = c.constant(el.RawData().Value)
			default:
				return 0, t, unsupported("an array literal with arrays of values of other steps in it")
			}
		}
		c.p.Lists = append(c.p.Lists, spec)
		dst := c.slot()
		c.emit(Instr{Op: OpList, Dst: dst, C: int32(len(c.p.Lists) - 1)})
		return dst, t, nil
	case t.IsMap():
		if plain(p) {
			return c.constant(p.RawData().Value), t, nil
		}
		// A map with values of other steps in it, put together like an array.
		keys := make([]string, 0, len(p.Map))
		for key := range p.Map {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		spec := ListSpec{Elems: make([]ListElem, len(keys)), Keys: keys}
		for i, key := range keys {
			el := p.Map[key]
			switch {
			case types.Type(el.GetType()) == types.Ref:
				slot, _, err := c.operand(el)
				if err != nil {
					return 0, t, err
				}
				spec.Elems[i].Slot = slot
			case plain(el):
				spec.Elems[i].Slot = c.constant(el.RawData().Value)
			default:
				return 0, t, unsupported("a map literal with maps of values of other steps in it")
			}
		}
		c.p.Lists = append(c.p.Lists, spec)
		dst := c.slot()
		c.emit(Instr{Op: OpList, Dst: dst, C: int32(len(c.p.Lists) - 1)})
		return dst, t, nil
	case t == types.Regex:
		// A regex on its own is its source; operators that match against one
		// prepare it themselves.
		return c.constant(p.RawData().Value), t, nil
	}
	return c.constant(p.RawData().Value), t, nil
}

// plain says whether a literal is made of values only, with no reference to
// another step and no block anywhere in it.
func plain(p *llx.Primitive) bool {
	if p == nil {
		return true
	}
	if t := types.Type(p.Type); t == types.Ref || t.IsFunction() {
		return false
	}
	for _, el := range p.Array {
		if !plain(el) {
			return false
		}
	}
	for _, el := range p.Map {
		if !plain(el) {
			return false
		}
	}
	return true
}

func (c *compiler) call(ref uint64, chunk *llx.Chunk) (int32, error) {
	f := chunk.Function
	if f == nil || f.Binding == 0 {
		return c.global(ref, chunk)
	}
	if f.Nullability != llx.Function_NULLABILITY_UNSPECIFIED {
		return 0, unsupported("strict null handling")
	}
	id, args := chunk.Id, f.Args

	// where, $whereNot and map take the list and the block as arguments,
	// whether they are called on an array, a list resource or a dict.
	if (id == "where" || id == "$whereNot" || id == "map" || id == "recurse" || id == "fieldDuplicates") &&
		len(args) >= 2 && types.Type(args[1].Type).IsFunction() {
		list, lt, err := c.operand(args[0])
		if err != nil {
			return 0, err
		}
		blockRef, ok := args[1].RefV2()
		if !ok {
			return 0, unsupported("malformed block reference")
		}
		// Further arguments are values from outside that the block uses. They
		// are computed once, before the loop.
		var needs []int32
		for _, arg := range args[2:] {
			slot, _, err := c.operand(arg)
			if err != nil {
				return 0, err
			}
			needs = append(needs, slot)
		}

		op, params := OpWhere, uint32(1)
		filter := id == "where" || id == "$whereNot"
		switch {
		case id == "fieldDuplicates" && lt.IsArray():
			op = OpFieldDuplicates
		case id == "recurse" && lt == types.Dict:
			op, params = OpRecurse, 2
		case id == "map" && (lt.IsArray() || lt == types.Dict):
			op = OpMap
		case filter && lt.IsArray():
		case filter && (lt == types.Dict || (lt.IsMap() && lt.Key() == types.String)):
			// A map's block is given the key and the value, like a dict's.
			op, params = OpWhereDict, 2
		default:
			return 0, unsupported("%q with a block on %s", id, typeClass(lt))
		}
		// A filter on a dict that turns out to be a string looks for the
		// body's value in the string, as the builtin does.
		search := op == OpWhereDict && lt == types.Dict && llx.DictWhereSearchesStrings(c.code, ref)
		s, err := c.loop(op, list, blockRef, id == "$whereNot", params, needs)
		if err != nil {
			return 0, err
		}
		spec := &c.p.Loops[c.p.Code[c.loopAt].C]
		spec.Search = search
		spec.Dict = op == OpMap && lt == types.Dict
		spec.ListType, spec.BindType = lt, c.typeOf(f.Binding)
		if types.Type(f.Type).IsResource() {
			c.views[ref] = true
		}
		return s, nil
	}

	bind, err := c.value(f.Binding)
	if err != nil {
		return 0, err
	}
	bt := c.typeOf(f.Binding)

	if c.views[f.Binding] {
		switch {
		case id == "list" && len(args) == 0:
			return bind, nil
		case id == "length":
			return c.unary(OpLen, bind), nil
		}
		return 0, unsupported("%q on a filtered list", id)
	}

	if id == "{}" && len(args) >= 1 && types.Type(args[0].Type).IsFunction() {
		// A block called on a value. On an array it is called on every
		// element; a dict may turn out to be an array.
		op := OpBlock
		switch {
		case bt.IsArray():
			op = OpBlockEach
		case bt == types.Dict:
			op = OpBlockAny
		}
		return c.block(op, bind, bt, args[0], args[1:])
	}

	if bt.IsResource() {
		info := c.schema.Lookup(bt.ResourceName())
		if info == nil {
			return 0, unsupported("resource %q is not in the schema", bt.ResourceName())
		}
		if id == "length" && len(args) == 1 && types.Type(args[0].Type) == types.Ref {
			// users.length: the length of the list the resource wraps.
			list, _, err := c.operand(args[0])
			if err != nil {
				return 0, err
			}
			return c.unary(OpLen, list), nil
		}
		if _, ok := info.Fields[id]; ok && len(args) == 0 {
			return c.once(fmt.Sprintf("field %d %s", bind, id), func() int32 {
				dst := c.slot()
				c.emit(Instr{Op: OpField, Dst: dst, A: bind, C: c.name(id)})
				return dst
			}), nil
		}
		// Not a field: one of the few builtins every resource has.
		return c.builtin(ref, chunk, bind, bt)
	}

	s, err := c.native(chunk, bind, bt)
	if err != errNotNative {
		return s, err
	}
	return c.builtin(ref, chunk, bind, bt)
}

// typeClass names a type by what kind of thing it is, so that a message about
// arrays reads the same for every kind of element.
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

// native emits the instruction for a call on a value that is not a resource,
// if there is one.
func (c *compiler) native(chunk *llx.Chunk, bind int32, bt types.Type) (int32, error) {
	id, args := chunk.Id, chunk.Function.Args
	switch {
	case bt.IsArray():
		if len(args) == 0 {
			switch id {
			case "length":
				return c.unary(OpLen, bind), nil
			case "$all", "$none":
				return c.unary(OpIsEmpty, bind), nil
			case "$any":
				return c.unary(OpNotEmpty, bind), nil
			case "$one":
				return c.unary(OpHasOne, bind), nil
			}
		}
		return 0, errNotNative

	case bt.IsMap():
		if id == "[]" && len(args) == 1 && types.Type(args[0].Type) == types.String && bt.Key() == types.String {
			dst := c.slot()
			key, _ := args[0].RawData().Value.(string)
			c.emit(Instr{Op: OpMapGet, Dst: dst, A: bind, C: c.name(key)})
			return dst, nil
		}
		return 0, errNotNative
	}
	return c.operator(chunk, bind, bt)
}

// builtin emits a call of the classic executor's builtin for this step. It
// is what every operation without an instruction of its own becomes.
func (c *compiler) builtin(ref uint64, chunk *llx.Chunk, bind int32, bt types.Type) (int32, error) {
	op, rt := splitOp(chunk.Id)
	label := op
	if rt != types.Unset {
		label = op + " " + typeClass(rt)
	}
	fn, err := llx.DetachBuiltin(c.code, ref, bt)
	if err != nil {
		if errors.Is(err, llx.ErrNotDetachable) {
			return 0, unsupported("%s %s, which needs the executor", typeClass(bt), label)
		}
		if _, missing := llx.BuiltinFunctionV2(bt, chunk.Id); missing != nil && !bt.IsResource() && bt != types.Dict {
			// The type has no such builtin. The compiler let it through, and
			// the classic executor fails the step when it gets there, with
			// these words.
			dst := c.slot()
			c.emit(Instr{Op: OpFail, Dst: dst, A: bind, C: c.name(missing.Error())})
			return dst, nil
		}
		return 0, unsupported("%s %s", typeClass(bt), label)
	}
	if hasBlock(fn.Type) {
		// A builtin would hand back a block in the classic executor's form.
		return 0, unsupported("%s %s, which gives blocks", typeClass(bt), label)
	}
	spec := CallSpec{Func: fn, Label: label, BindType: bt, Blocks: hasBlock(bt)}
	if f := chunk.Function; f != nil {
		for _, arg := range f.Args {
			if _, isRef := arg.RefV2(); !isRef {
				spec.Literals += fmt.Sprintf(" %s:%x:%v", arg.Type, arg.Value, arg.Array)
			}
		}
	}
	for _, arg := range fn.Args {
		slot, err := c.value(arg)
		if err != nil {
			return 0, err
		}
		spec.Args = append(spec.Args, slot)
		spec.ArgTypes = append(spec.ArgTypes, c.typeOf(arg))
		spec.Blocks = spec.Blocks || hasBlock(c.typeOf(arg))
	}
	c.p.Calls = append(c.p.Calls, spec)
	dst := c.slot()
	c.emit(Instr{Op: OpCall, Dst: dst, A: bind, C: int32(len(c.p.Calls) - 1)})
	return dst, nil
}

func (c *compiler) unary(op Op, a int32) int32 {
	dst := c.slot()
	c.emit(Instr{Op: op, Dst: dst, A: a})
	return dst
}

// global compiles a call that is not made on a value: the creation of a
// resource, a conversion, or one of the words of the language.
func (c *compiler) global(ref uint64, chunk *llx.Chunk) (int32, error) {
	var args []*llx.Primitive
	if chunk.Function != nil {
		if chunk.Function.Nullability != llx.Function_NULLABILITY_UNSPECIFIED {
			return 0, unsupported("strict null handling")
		}
		args = chunk.Function.Args
	}
	switch chunk.Id {
	case "createResource":
		// A resource reached through another: the first argument is the
		// step it is reached from, the type says which resource it is.
		if len(args)%2 != 1 || types.Type(args[0].Type) != types.Ref {
			return 0, unsupported("createResource with unexpected arguments")
		}
		from, _, err := c.operand(args[0])
		if err != nil {
			return 0, err
		}
		return c.create(types.Type(chunk.Function.Type).ResourceName(), args[1:], from)
	case "return":
		if len(args) != 1 {
			return 0, unsupported("return with %d values", len(args))
		}
		s, _, err := c.operand(args[0])
		return s, err
	case "if":
		return c.ifCall(args)
	case "switch":
		return c.switchCall(args)
	}
	if c.schema.Lookup(chunk.Id) != nil {
		return c.create(chunk.Id, args, -1)
	}
	if chunk.Function == nil {
		return 0, unsupported("call to %q", chunk.Id)
	}

	// What is left are conversions, which the classic executor's functions do.
	fn, err := llx.DetachBuiltin(c.code, ref, types.Unset)
	if err != nil {
		return 0, unsupported("call to %q", chunk.Id)
	}
	spec := CallSpec{Func: fn, Label: chunk.Id, Global: true}
	for _, arg := range fn.Args {
		slot, err := c.value(arg)
		if err != nil {
			return 0, err
		}
		spec.Args = append(spec.Args, slot)
		spec.ArgTypes = append(spec.ArgTypes, c.typeOf(arg))
	}
	c.p.Calls = append(c.p.Calls, spec)
	// It is called on nothing: a slot that stays empty.
	nothing, dst := c.slot(), c.slot()
	c.emit(Instr{Op: OpCall, Dst: dst, A: nothing, C: int32(len(c.p.Calls) - 1)})
	return dst, nil
}

// create emits the creation of a resource: users, user(uid: 0). from is the
// slot of the resource it is reached through, or -1.
func (c *compiler) create(resource string, args []*llx.Primitive, from int32) (int32, error) {
	if c.schema.Lookup(resource) == nil {
		return 0, unsupported("call to %q", resource)
	}
	spec := CreateSpec{Resource: resource, From: from}
	// Creating a resource from literals gives the same resource every time.
	key, literal := fmt.Sprintf("create %s from %d", resource, from), true
	if len(args)%2 != 0 {
		return 0, unsupported("%s called with unnamed arguments", resource)
	}
	for i := 0; i < len(args); i += 2 {
		name, ok := args[i].RawData().Value.(string)
		if !ok || types.Type(args[i].Type) != types.String {
			return 0, unsupported("%s called with unnamed arguments", resource)
		}
		arg := CreateArg{Name: name}
		if plain(args[i+1]) {
			arg.Const = args[i+1]
			key += fmt.Sprintf(" %s=%s:%x:%v", name, args[i+1].Type, args[i+1].Value, args[i+1].Array)
		} else {
			s, t, err := c.operand(args[i+1])
			if err != nil {
				return 0, err
			}
			arg.Slot, arg.Type = s, t
			literal = false
		}
		spec.Args = append(spec.Args, arg)
	}
	emit := func() int32 {
		c.p.Creates = append(c.p.Creates, spec)
		dst := c.slot()
		c.emit(Instr{Op: OpCreate, Dst: dst, C: int32(len(c.p.Creates) - 1)})
		return dst
	}
	if !literal {
		return emit(), nil
	}
	return c.once(key, emit), nil
}

// A branch is a condition and the block that gives the value if it holds.
// uses are the steps outside the block that it reads.
type branch struct {
	cond, block, uses *llx.Primitive
}

// ifCall compiles if: conditions with their blocks, and maybe a last block
// for when none of them holds.
func (c *compiler) ifCall(args []*llx.Primitive) (int32, error) {
	if len(args) < 3 {
		return 0, unsupported("if with %d arguments", len(args))
	}
	var branches []branch
	i := 0
	for ; i+2 < len(args); i += 3 {
		branches = append(branches, branch{args[i], args[i+1], args[i+2]})
	}
	var otherwise *branch
	if i+1 < len(args) {
		otherwise = &branch{block: args[i], uses: args[i+1]}
	}
	return c.conditional(nil, false, branches, otherwise)
}

// switchCall compiles switch: maybe a value the cases are about, cases, and
// maybe a default, which the compiler marks by a condition of no type.
func (c *compiler) switchCall(args []*llx.Primitive) (int32, error) {
	if len(args) < 2 || (len(args)-1)%3 != 0 {
		return 0, unsupported("switch with %d arguments", len(args))
	}
	var branches []branch
	var otherwise *branch
	for i := 1; i+2 < len(args); i += 3 {
		b := branch{args[i], args[i+1], args[i+2]}
		if types.Type(args[i].Type) == types.Unset {
			otherwise = &b
			continue
		}
		branches = append(branches, b)
	}
	var subject *llx.Primitive
	if types.Type(args[0].Type) != types.Unset {
		subject = args[0]
	}
	return c.conditional(subject, true, branches, otherwise)
}

// conditional emits the code of if and switch. The conditions are tried in
// order; the first that holds decides the value. What comes after a
// condition only runs if it did not hold.
//
// The two differ in what a condition that cannot be had means. To a switch it
// is the error of the whole. To an if it is that only if a field could not
// be read; see readError.
func (c *compiler) conditional(subject *llx.Primitive, isSwitch bool, branches []branch, otherwise *branch) (int32, error) {
	dst := c.slot()
	about := int32(-1) // the slot of the value a switch is about
	var toEnd []int    // instructions that continue at the end
	depth := 0
	defer func() {
		for ; depth > 0; depth-- {
			c.pop()
		}
	}()

	// A value that is needed and could not be had is the result's error.
	need := func(p *llx.Primitive) (int32, error) {
		slot, _, err := c.operand(p)
		if err == nil {
			toEnd = append(toEnd, c.emit(Instr{Op: OpNeed, Dst: dst, A: slot}))
		}
		return slot, err
	}
	// body emits a block that gives one value, and puts the value in dst.
	body := func(b *branch) error {
		blockRef, ok := b.block.RefV2()
		if !ok || !types.Type(b.block.Type).IsFunction() || blockRef>>32 == 0 || blockRef>>32 > uint64(len(c.code.Blocks)) {
			return unsupported("malformed block reference")
		}
		block := c.code.Blocks[blockRef>>32-1]
		if b.uses != nil {
			for _, use := range b.uses.Array {
				if _, err := need(use); err != nil {
					return err
				}
			}
		}
		var value int32
		var err error
		switch {
		case block.Parameters > 1 || (block.Parameters == 1 && about < 0) || len(block.Entrypoints) == 0:
			return unsupported("a block with %d parameters in a condition", block.Parameters)
		case block.SingleValue:
			// The block's value is that of its first statement. A switch
			// hands its block the value it is about.
			if block.Parameters == 1 {
				c.scopes[len(c.scopes)-1][blockRef&^0xFFFFFFFF|1] = about
			}
			value, err = c.value(block.Entrypoints[0])
		case block.Parameters == 1:
			return unsupported("a block of statements called on the value of a switch")
		default:
			// Statements in braces, whose value is all of their values.
			value, err = c.block(OpBlockAlone, 0, types.Unset, b.block, nil)
		}
		if err != nil {
			return err
		}
		c.emit(Instr{Op: OpMove, Dst: dst, A: value})
		return nil
	}

	if subject != nil {
		slot, err := need(subject)
		if err != nil {
			return 0, err
		}
		about = slot
	}
	for i := range branches {
		cond, ct, err := c.operand(branches[i].cond)
		if err != nil {
			return 0, err
		}
		if ct != types.Bool {
			// Anything can be a condition; what counts as true depends on
			// its type.
			c.p.Kinds = append(c.p.Kinds, ct)
			truthy := c.slot()
			c.emit(Instr{Op: OpTruthyOf, Dst: truthy, A: cond, C: int32(len(c.p.Kinds) - 1)})
			cond = truthy
		}
		at := c.emit(Instr{Op: OpIfNot, Dst: dst, A: cond})
		if isSwitch {
			c.p.Code[at].B = 1
		}
		toEnd = append(toEnd, at)

		c.push()
		err = body(&branches[i])
		c.pop()
		if err != nil {
			return 0, err
		}
		toEnd = append(toEnd, c.emit(Instr{Op: OpJump}))
		c.p.Code[at].C = int32(len(c.p.Code))
		c.push()
		depth++
	}
	if otherwise != nil {
		if err := body(otherwise); err != nil {
			return 0, err
		}
	} else {
		c.emit(Instr{Op: OpNoValue, Dst: dst})
	}

	end := int32(len(c.p.Code))
	for _, at := range toEnd {
		if c.p.Code[at].Op == OpJump {
			c.p.Code[at].C = end
		} else {
			c.p.Code[at].D = end
		}
	}
	return dst, nil
}

// block emits a block as a value: the instruction, then the block's
// statements, which run once for the value it is called on, or once per
// element of it.
func (c *compiler) block(op Op, bind int32, bt types.Type, blockArg *llx.Primitive, uses []*llx.Primitive) (int32, error) {
	blockRef, ok := blockArg.RefV2()
	index := blockRef >> 32
	if !ok || index == 0 || index > uint64(len(c.code.Blocks)) {
		return 0, unsupported("malformed block reference")
	}
	block := c.code.Blocks[index-1]
	params := int32(1)
	if op == OpBlockAlone {
		params = 0
	}
	if block.Parameters != params || len(block.Chunks) < int(params) {
		return 0, unsupported("a block with %d parameters", block.Parameters)
	}

	spec := BlockSpec{Elem: -1}
	for _, use := range uses {
		slot, _, err := c.operand(use)
		if err != nil {
			return 0, err
		}
		spec.Needs = append(spec.Needs, slot)
	}
	if params == 1 {
		spec.Elem = c.slot()
		if op == OpBlock && bt.IsResource() {
			spec.OnType = bt
		}
	}
	dst := c.slot()
	at := c.emit(Instr{Op: op, Dst: dst, A: bind})

	c.push()
	if params == 1 {
		c.scopes[len(c.scopes)-1][(index<<32)|1] = spec.Elem
	}
	points, entrypoints, err := c.points(block)
	c.pop()
	if err != nil {
		return 0, err
	}
	spec.Points, spec.Entrypoints = points, entrypoints

	c.p.Blocks = append(c.p.Blocks, spec)
	c.p.Code[at].C = int32(len(c.p.Blocks) - 1)
	c.p.Code[at].D = int32(len(c.p.Code))
	return dst, nil
}

// loop emits a where or map over the array in arr. The block's code is
// emitted right after the instruction and runs once per element.
func (c *compiler) loop(op Op, arr int32, blockRef uint64, negate bool, params uint32, needs []int32) (int32, error) {
	index := blockRef >> 32
	if index == 0 || index > uint64(len(c.code.Blocks)) {
		return 0, unsupported("reference to a block that does not exist")
	}
	block := c.code.Blocks[index-1]
	if uint32(block.Parameters) != params || len(block.Entrypoints) != 1 || len(block.Chunks) < int(params) {
		return 0, unsupported("a block that does not take one element and give one value")
	}

	spec := LoopSpec{Key: -1, Negate: negate, Needs: needs, ResultType: c.typeOf(block.Entrypoints[0])}
	if params == 2 {
		// A dict's block is given the index or key, then the element.
		spec.Key = c.slot()
	}
	spec.Elem = c.slot()
	dst := c.slot()
	c.p.Loops = append(c.p.Loops, spec)
	loop := int32(len(c.p.Loops) - 1)
	at := c.emit(Instr{Op: op, Dst: dst, A: arr, C: loop})

	c.push()
	if params == 2 {
		c.scopes[len(c.scopes)-1][(index<<32)|1] = spec.Key
	}
	c.scopes[len(c.scopes)-1][(index<<32)|uint64(params)] = spec.Elem
	result, err := c.value(block.Entrypoints[0])
	c.pop()
	if err != nil {
		return 0, err
	}
	c.p.Loops[loop].Result = result
	c.p.Code[at].D = int32(len(c.p.Code))
	c.loopAt = at
	return dst, nil
}

// splitOp separates an operator from the type of its right side: "==\a" is
// == against a string.
func splitOp(id string) (string, types.Type) {
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 {
			return id[:i], types.Type(id[i:])
		}
	}
	return id, types.Unset
}

func (c *compiler) operator(chunk *llx.Chunk, left int32, lt types.Type) (int32, error) {
	args := chunk.Function.Args
	op, rt := splitOp(chunk.Id)

	if len(args) == 0 {
		if op == "length" && lt == types.String {
			return c.unary(OpLen, left), nil
		}
		return 0, errNotNative
	}
	if len(args) != 1 || c.operandType(args[0]) != rt {
		return 0, errNotNative
	}
	unknown := errNotNative

	if op == "&&" || op == "||" {
		if lt != types.Bool || rt != types.Bool {
			return 0, unknown
		}
		return c.shortCircuit(op == "||", left, args[0])
	}

	negated := op == "!="
	if op == "==" || negated {
		pick := func(eq, ne Op) Op {
			if negated {
				return ne
			}
			return eq
		}
		switch {
		case rt == types.Nil:
			return c.unary(pick(OpIsNull, OpNotNull), left), nil
		case lt == types.String && rt == types.Regex:
			if types.Type(args[0].Type) != types.Regex {
				return 0, errNotNative
			}
			source, _ := args[0].RawData().Value.(string)
			re, err := regexp.Compile(source)
			if err != nil {
				return 0, fmt.Errorf("regular expression /%s/: %w", source, err)
			}
			dst := c.slot()
			c.emit(Instr{Op: pick(OpMatch, OpNoMatch), Dst: dst, A: left, B: c.constant(re)})
			return dst, nil
		case lt == types.String && rt == types.String:
			return c.binary(pick(OpEqString, OpNeString), left, args[0], rt)
		case lt == types.Int && rt == types.Int:
			return c.binary(pick(OpEqInt, OpNeInt), left, args[0], rt)
		case lt == types.Bool && rt == types.Bool:
			return c.binary(pick(OpEqBool, OpNeBool), left, args[0], rt)
		}
		return 0, unknown
	}

	if lt == types.Int && rt == types.Int {
		switch op {
		case "<":
			return c.binary(OpLtInt, left, args[0], rt)
		case "<=":
			return c.binary(OpLeInt, left, args[0], rt)
		case ">":
			return c.binary(OpGtInt, left, args[0], rt)
		case ">=":
			return c.binary(OpGeInt, left, args[0], rt)
		}
	}
	if op == "contains" && lt == types.String && rt == types.String {
		return c.binary(OpContainsString, left, args[0], rt)
	}
	return 0, unknown
}

// operandType is the type an argument's value will have, without computing
// the value.
func (c *compiler) operandType(p *llx.Primitive) types.Type {
	t := types.Type(p.GetType())
	if t == types.Ref {
		if ref, ok := p.RefV2(); ok {
			return c.typeOf(ref)
		}
	}
	return t
}

func (c *compiler) binary(op Op, left int32, arg *llx.Primitive, want types.Type) (int32, error) {
	right, rt, err := c.operand(arg)
	if err != nil {
		return 0, err
	}
	if rt != want {
		return 0, unsupported("an argument of type %s where %s was announced", rt.Label(), want.Label())
	}
	dst := c.slot()
	c.emit(Instr{Op: op, Dst: dst, A: left, B: right})
	return dst, nil
}

// shortCircuit emits && or ||. The result starts as what the left side alone
// decides; the right side's code sits behind a jump and only runs when the
// left side leaves the question open.
func (c *compiler) shortCircuit(or bool, left int32, arg *llx.Primitive) (int32, error) {
	dst := c.slot()
	jump := OpJumpIfFalse
	decided := int32(0)
	if or {
		jump, decided = OpJumpIfTrue, 1
	}
	c.emit(Instr{Op: OpSetBool, Dst: dst, C: decided})
	at := c.emit(Instr{Op: jump, Dst: dst, A: left})

	c.push()
	right, rt, err := c.operand(arg)
	c.pop()
	if err != nil {
		return 0, err
	}
	if rt != types.Bool {
		return 0, unsupported("a %s on the right of a logical operator", rt.Label())
	}
	c.emit(Instr{Op: OpTruthy, Dst: dst, A: right})
	c.p.Code[at].C = int32(len(c.p.Code))
	return dst, nil
}
