// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package llx

import (
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"

	"go.mondoo.com/mql/types"
)

// Detached execution runs one builtin function of the executor on values that
// are already there, without running an executor around it.
//
// The builtins are where MQL's operators and methods are defined: what
// `dict == string` means, what `[]` does on a missing key, how a null on
// either side is answered. Another way to execute compiled code has to give
// the same answers, and the way to be sure of that is to call the same
// functions rather than to write them again.
//
// Most builtins only read their arguments from the executor. Those can run
// detached: the arguments are handed over instead. The ones that run a block,
// read a resource or wait for something need a real executor and are refused.

// ErrNotDetachable is reported for a builtin that needs a real executor.
var ErrNotDetachable = errors.New("this builtin needs the executor")

// detachedBlock is the block the arguments of a detached call are said to be
// in. No real code has a block with this index.
const detachedBlock = 0xFFFFFFFF

// DetachedFunc is one call in compiled code, prepared to run detached.
type DetachedFunc struct {
	handler func(*blockExecutor, *RawData, *Chunk, uint64) (*RawData, uint64, error)
	// chunk is the call as compiled, except that the arguments which refer to
	// other steps refer to the values handed to Call instead.
	chunk *Chunk
	block *Block
	ref   uint64
	typ   types.Type
	// global is set for a function that is not called on a value.
	global bool

	// Args are the steps whose values the call takes, in the order Call
	// expects them. Literal arguments are not among them.
	Args []uint64
	// Type is the type of value the call announces.
	Type types.Type
}

// DetachBuiltin prepares the call at ref, made on a value of type bind, to run
// detached. It reports ErrNotDetachable if that call needs the executor.
//
// A call that is not made on a value, such as the conversion int(x), is
// prepared the same way; bind is not looked at, and Call takes no value for
// it.
func DetachBuiltin(code *CodeV2, ref uint64, bind types.Type) (*DetachedFunc, error) {
	block, index := ref>>32, uint64(uint32(ref))
	if block == 0 || block > uint64(len(code.Blocks)) || index == 0 || index > uint64(len(code.Blocks[block-1].Chunks)) {
		return nil, errors.New("no such step")
	}
	chunk := code.Blocks[block-1].Chunks[index-1]
	f := chunk.Function
	if chunk.Call != Chunk_FUNCTION || f == nil {
		return nil, fmt.Errorf("%w: not a call", ErrNotDetachable)
	}
	if f.Nullability != Function_NULLABILITY_UNSPECIFIED {
		// Strict null handling is decided by the executor before the builtin
		// is reached.
		return nil, fmt.Errorf("%w: strict null handling", ErrNotDetachable)
	}

	d := &DetachedFunc{
		block: code.Blocks[block-1],
		ref:   ref,
		Type:  types.Type(f.Type),
	}
	var err error
	if f.Binding == 0 {
		// A function that is not called on a value: a conversion.
		global, ok := globalFunctionsV2[chunk.Id]
		if !ok || !detachedGlobals[chunk.Id] {
			return nil, fmt.Errorf("%w: %s", ErrNotDetachable, chunk.Id)
		}
		d.global = true
		d.handler = func(e *blockExecutor, _ *RawData, chunk *Chunk, ref uint64) (*RawData, uint64, error) {
			return global(e, chunk.Function, ref)
		}
	} else {
		// A resource may define a field of the same name as a builtin; the
		// caller has looked for that. What is left on a resource are the few
		// builtins every resource has.
		if d.handler, err = detachableHandler(bind, chunk.Id); err != nil {
			return nil, err
		}
		d.typ = bind.Underlying()
	}
	args := make([]*Primitive, len(f.Args))
	for i, arg := range f.Args {
		if args[i], err = d.detachArg(arg); err != nil {
			return nil, err
		}
	}
	d.chunk = &Chunk{
		Call:      chunk.Call,
		Id:        chunk.Id,
		Primitive: chunk.Primitive,
		Function:  &Function{Type: f.Type, Binding: f.Binding, Args: args},
	}
	return d, nil
}

// detachArg returns the argument with every reference to a step replaced by
// a reference to a value that Call is handed.
func (d *DetachedFunc) detachArg(arg *Primitive) (*Primitive, error) {
	if arg == nil {
		return nil, nil
	}
	typ := types.Type(arg.Type)
	switch typ.Underlying() {
	case types.Ref:
		ref, ok := arg.RefV2()
		if !ok {
			return nil, errors.New("malformed reference")
		}
		d.Args = append(d.Args, ref)
		return RefPrimitiveV2(detachedBlock<<32 | uint64(len(d.Args))), nil
	case types.FunctionLike:
		return nil, fmt.Errorf("%w: takes a block", ErrNotDetachable)
	case types.ArrayLike:
		if len(arg.Array) == 0 {
			return arg, nil
		}
		out := &Primitive{Type: arg.Type, Value: arg.Value, Array: make([]*Primitive, len(arg.Array))}
		for i, el := range arg.Array {
			var err error
			if out.Array[i], err = d.detachArg(el); err != nil {
				return nil, err
			}
		}
		return out, nil
	case types.MapLike:
		if len(arg.Map) == 0 {
			return arg, nil
		}
		out := &Primitive{Type: arg.Type, Value: arg.Value, Map: make(map[string]*Primitive, len(arg.Map))}
		for k, el := range arg.Map {
			var err error
			if out.Map[k], err = d.detachArg(el); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	return arg, nil
}

func detachableHandler(bind types.Type, id string) (func(*blockExecutor, *RawData, *Chunk, uint64) (*RawData, uint64, error), error) {
	if id == TranslateChunkID {
		return nil, fmt.Errorf("%w: %s", ErrNotDetachable, id)
	}
	h, err := BuiltinFunctionV2(bind, id)
	if err != nil {
		return nil, err
	}
	if name := builtinName(h.f); detachedNeedsExecutor[name] || strings.Contains(name, ".") {
		return nil, fmt.Errorf("%w: %s", ErrNotDetachable, name)
	}
	return h.f, nil
}

// builtinName is the name of the Go function behind a builtin.
func builtinName(f func(*blockExecutor, *RawData, *Chunk, uint64) (*RawData, uint64, error)) string {
	full := runtime.FuncForPC(reflect.ValueOf(f).Pointer()).Name()
	full = full[strings.LastIndex(full, "/")+1:]
	return full[strings.Index(full, ".")+1:]
}

// Detached runs detached calls. It keeps what a call needs between calls, so
// it must not be used from several goroutines at once.
type Detached struct {
	e    blockExecutor
	args []*stepCache
}

// NewDetached returns a runner for detached calls.
func NewDetached() *Detached {
	d := &Detached{}
	d.e.id = "detached"
	d.e.blockRef = detachedBlock << 32
	d.e.cache = newCache()
	return d
}

// ReportElementErrors sets whether the builtins follow the ElementErrors
// feature; see MQLExecutorV2.ReportElementErrors.
func (d *Detached) ReportElementErrors(on bool) {
	d.e.elementErrors = on
}

// Call runs the builtin on bind with the values of the steps the call names
// in DetachedFunc.Args. An error of an argument travels in its RawData, as it
// does in the executor; the builtin decides whether it looks at it.
//
// The result may be one of the arguments or a value shared by everyone, and
// must not be changed.
func (d *Detached) Call(f *DetachedFunc, bind *RawData, args []*RawData) (*RawData, error) {
	handler := f.handler
	if f.global {
		bind = nil
	} else if t := bind.Type.Underlying(); t != f.typ {
		// The executor picks the builtin by the type the value has when it
		// arrives, which is not always the type that was announced: a field
		// read on a null resource is of type null, for one.
		var err error
		if handler, err = detachableHandler(bind.Type, f.chunk.Id); err != nil {
			return nil, err
		}
	}

	for i, arg := range args {
		if i == len(d.args) {
			d.args = append(d.args, &stepCache{})
		}
		d.args[i].Result = arg
		// Stored every time: a builtin may have replaced the entry.
		d.e.cache.data[detachedBlock<<32|uint64(i+1)] = d.args[i]
	}
	d.e.block = f.block

	// A builtin that panics panics here too: whoever runs the code decides
	// what a panic means, as with the executor.
	res, waitFor, err := handler(&d.e, bind, f.chunk, f.ref)
	if err != nil {
		return nil, err
	}
	if waitFor != 0 || res == nil {
		return nil, fmt.Errorf("%w: %s waits for another step", ErrNotDetachable, f.chunk.Id)
	}
	return res, nil
}

// HasExecutionState says whether a value carries state of the execution that
// is not in its Type, Value and Error: a walk towards a key with dots in it,
// or a null that an optional link produced. Whoever passes such a value on
// has to pass on the RawData itself.
func (r *RawData) HasExecutionState() bool {
	return r != nil && (r.dictPath != nil || r.ShortCircuited)
}

// detachedGlobals are the functions not called on a value that only read
// their arguments. The others run blocks or create resources.
var detachedGlobals = map[string]bool{
	"string": true, "$regex": true, "float": true, "int": true, "bool": true,
	"dict": true, "version": true, "semver": true, "typeof": true,
	"score": true, "ip": true,
}

// detachedNeedsExecutor are the builtins that do more with the executor than
// read their arguments. TestDetachedNeedsExecutorIsComplete derives the same
// list from the source.
var detachedNeedsExecutor = map[string]bool{
	"arrayBlockListV2":       true,
	"arrayBlockV2":           true,
	"arrayFieldDuplicatesV2": true,
	"arrayMapV2":             true,
	"arrayWhereNotV2":        true,
	"arrayWhereV2":           true,
	"dictBlockCallV2":        true,
	"dictMapV2":              true,
	"dictRecurse":            true,
	"dictWhere":              true,
	"dictWhereNot":           true,
	"mapBlockCallV2":         true,
	"mapWhereNotV2":          true,
	"mapWhereV2":             true,
	"resourceMapV2":          true,
	"resourceWhereNotV2":     true,
	"resourceWhereV2":        true,
	"runAssetRoot":           true,
}

// FieldDuplicates gives the entries of a list whose field equals that of
// another entry, as the fieldDuplicates builtin does. fields are the values
// of the field, one per entry; listType and bindType are the types of the
// list and of what fieldDuplicates was called on.
func FieldDuplicates(list []any, fields []*RawData, listType types.Type, bindType types.Type) *RawData {
	return fieldDuplicates(list, fields, listType, bindType)
}

// DictWhereSearchesStrings says whether the where or $whereNot at ref, if it
// meets a string instead of a list, looks for a substring rather than treating
// the string as a list of one. That case stays with the executor.
func DictWhereSearchesStrings(code *CodeV2, ref uint64) bool {
	chunk := code.Chunk(ref)
	if chunk == nil || chunk.Function == nil || len(chunk.Function.Args) < 2 {
		return false
	}
	fref, ok := chunk.Function.Args[1].RefV2()
	if !ok {
		return false
	}
	block := code.Block(fref)
	if block == nil || len(block.Chunks) == 0 {
		return true
	}
	return isStringSliceSearch(code, block, fref) && !feedsQuantifier(code, ref)
}
