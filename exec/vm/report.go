// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package vm

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"google.golang.org/protobuf/proto"
)

// Enabled says whether the process was asked to execute on the vm where it
// can: MQL_EXEC=vm. It is the switch for callers that offer both executors;
// nothing in this package looks at it.
func Enabled() bool { return enabled }

var enabled = os.Getenv("MQL_EXEC") == "vm"

// Counts says what Report did in this process so far.
type Counts struct {
	// Ran is how many times Report ran code on the vm.
	Ran uint64
	// Declined is how many times it handed code back to the classic
	// executor: code the vm does not take, or a run that could not start.
	Declined uint64
}

// ReportCounts gives what Report did in this process so far. Taken twice, the
// difference is what it did in between.
func ReportCounts() Counts {
	return Counts{Ran: ran.Load(), Declined: declined.Load()}
}

var ran, declined atomic.Uint64

// Report runs compiled code on the vm against a runtime and reports the way
// the classic executor does: every entrypoint and datapoint through send, by
// its checksum. It is the one call a caller of llx.NewExecutorV2 replaces
// that call with.
//
// It reports false if the vm does not take the code. Nothing has been sent
// then, and the caller runs the classic executor.
//
// A panic in the data source or in a builtin is not caught here. The caller
// of the classic executor catches those, and reports where they came from.
//
// Code is compiled the first time it is seen and kept: a policy's checks are
// compiled once, however many assets they run on. Report can be called from
// several goroutines.
func Report(code *llx.CodeV2, rt llx.Runtime, props map[string]*llx.Primitive, send llx.ResultCallback) bool {
	return ReportWithContext(context.Background(), code, rt, props, send)
}

// ReportWithContext is Report for a caller that may stop waiting. The run ends
// soon after ctx does: between two instructions, not inside a builtin or a call
// of the runtime. It then reports true without having sent anything, since the
// classic executor would have no time to run the code either.
func ReportWithContext(ctx context.Context, code *llx.CodeV2, rt llx.Runtime, props map[string]*llx.Primitive, send llx.ResultCallback) bool {
	program := compiled.get(code, rt.Schema())
	if program == nil {
		declined.Add(1)
		return false
	}
	machine := machines.Get().(*Machine)
	defer func() {
		// A machine waiting for its next run should not keep an asset's
		// resources alive.
		machine.Props, machine.data, machine.letPanic, machine.ctx = nil, nil, false, nil
		clear(machine.slots)
		clear(machine.results)
		machines.Put(machine)
	}()
	machine.Props, machine.letPanic, machine.ctx = props, true, ctx
	// The classic executor asks for fields under a name of its own and has
	// the runtime forget the name when it is done. So does this.
	watcher := "vm/" + strconv.FormatUint(reports.Add(1), 36)
	defer func() { _ = rt.Unregister(watcher) }()
	results, err := machine.Run(program, runtimeData{rt: rt, watcher: watcher})
	// A builtin's panic that made it into a result is the caller's to
	// catch and report, as it is with the classic executor. It is handed
	// on as the BuiltinPanic, which knows where the builtin panicked: by
	// now the stack no longer does.
	for i := range results {
		var panicked *BuiltinPanic
		if errors.As(results[i].Err, &panicked) {
			ran.Add(1)
			panic(panicked)
		}
	}
	if err != nil && ctx.Err() != nil {
		ran.Add(1)
		return true
	}
	if err != nil {
		declined.Add(1)
		return false
	}
	ran.Add(1)
	for _, res := range program.Classic(results) {
		send(res)
	}
	return true
}

var (
	machines = sync.Pool{New: func() any { return &Machine{} }}
	reports  atomic.Uint64
)

// compiled keeps the programs of code that has been seen, and remembers what
// was refused, so that neither is compiled twice.
var compiled = programCache{limit: 16384}

type programCache struct {
	mu      sync.RWMutex
	entries map[programKey]*Program
	limit   int
}

// A program depends on the code and on the schema it was compiled against:
// whether a name is a field of a resource is the schema's to say.
type programKey struct {
	code   [sha256.Size]byte
	schema uintptr
}

// codeDigest is a digest of everything of the code that goes into a program:
// its blocks, and the checksums its results are reported under. The id a
// bundle carries is not used in its place, since nothing makes sure that two
// bundles with the same id have the same code.
func codeDigest(code *llx.CodeV2) (digest [sha256.Size]byte, ok bool) {
	h := sha256.New()
	var err error
	buf := binary.LittleEndian.AppendUint64(nil, uint64(len(code.GetBlocks())))
	h.Write(buf)
	for _, block := range code.GetBlocks() {
		// Deterministic, because a map literal is a map in the message too.
		buf, err = proto.MarshalOptions{Deterministic: true}.MarshalAppend(buf[:0], block)
		if err != nil {
			return digest, false
		}
		var size [8]byte
		binary.LittleEndian.PutUint64(size[:], uint64(len(buf)))
		h.Write(size[:])
		h.Write(buf)
	}
	refs := make([]uint64, 0, len(code.GetChecksums()))
	for ref := range code.GetChecksums() {
		refs = append(refs, ref)
	}
	slices.Sort(refs)
	for _, ref := range refs {
		sum := code.Checksums[ref]
		buf = binary.LittleEndian.AppendUint64(buf[:0], ref)
		buf = binary.LittleEndian.AppendUint64(buf, uint64(len(sum)))
		h.Write(append(buf, sum...))
	}
	h.Sum(digest[:0])
	return digest, true
}

func (c *programCache) get(code *llx.CodeV2, schema resources.ResourcesSchema) *Program {
	// Code that has no digest, or a schema that is not one object in memory,
	// cannot be told apart from another: compile every time.
	digest, ok := codeDigest(code)
	key := programKey{code: digest}
	if v := reflect.ValueOf(schema); v.IsValid() && v.Kind() == reflect.Pointer {
		key.schema = v.Pointer()
	}
	if !ok || key.schema == 0 {
		program, _ := CompileWith(code, schema, Options{Datapoints: true})
		return program
	}

	c.mu.RLock()
	program, ok := c.entries[key]
	c.mu.RUnlock()
	if ok {
		return program
	}
	// A refusal is kept as a nil program.
	program, _ = CompileWith(code, schema, Options{Datapoints: true})
	c.mu.Lock()
	if c.entries == nil || len(c.entries) >= c.limit {
		c.entries = map[programKey]*Program{}
	}
	c.entries[key] = program
	c.mu.Unlock()
	return program
}
