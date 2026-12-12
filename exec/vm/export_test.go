// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package vm

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/types"
)

// The tests are in package vm_test, so that they can compare with
// exec.ExecuteCode, which itself can run code on the vm. These are the few
// internals they look at.

// Inspector answers questions about compiled code the way the compiler does.
type Inspector struct{ c *compiler }

func NewInspector(code *llx.CodeV2, schema resources.ResourcesSchema) Inspector {
	return Inspector{&compiler{code: code, schema: schema}}
}

func (i Inspector) Chunk(ref uint64) (*llx.Chunk, error) { return i.c.chunk(ref) }
func (i Inspector) TypeOf(ref uint64) types.Type         { return i.c.typeOf(ref) }

var (
	SplitOp   = splitOp
	HasRecord = hasRecord
)

// ObserveCalls sets what is shown every call of a builtin, or nothing.
func ObserveCalls(f func(spec *CallSpec, bind *llx.RawData, args []*llx.RawData, res *llx.RawData)) {
	callObserver = f
}
