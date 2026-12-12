// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package vm

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// Result is what one statement gave. A statement that could not be computed
// has an Err. It may have a Value as well: of a block in which one statement
// failed, the others are still there.
type Result struct {
	Value any
	Err   error
	// Gaps are the parts a provider could not read of what the value was
	// computed from. The value is the one computed from what was read.
	Gaps []*llx.Error
}

// Record is the value of a block: the results of its statements, in their
// order. `users { name uid }` gives one Record per user, with two results.
//
// A block is a query within a query, and a Record is to the block what the
// results of a run are to the query.
type Record struct {
	// Block says what the results are: which statement, of what type.
	Block *BlockSpec
	// Results are the results of the block's statements, in the order of
	// Block.Points.
	Results []Result
	// On is the resource the block was called on, if it was called on one.
	On llx.Resource
}

// Err is the error of the first statement that failed, or nil.
func (r *Record) Err() error {
	for i := range r.Results {
		if err := r.Results[i].Err; err != nil {
			return err
		}
	}
	return nil
}

// Point is one statement of a block or of a query whose value is reported.
type Point struct {
	// Slot is where a run leaves the value.
	Slot int32
	// Type is the MQL type the code announces for it. NullType is the type
	// the classic executor gives a null in its place, which is another for
	// a block: a block called on nothing is a null of what it was called on.
	Type     types.Type
	NullType types.Type
	// Checksum identifies the statement, as it does in the code bundle; the
	// bundle's labels are keyed by it.
	Checksum string
}

// BlockSpec describes a block: what its Records hold.
type BlockSpec struct {
	// Points are the block's statements, followed by its datapoints if the
	// program was compiled with them. Entrypoints says how many of the
	// Points are statements.
	Points      []Point
	Entrypoints int
	// Elem is the slot the value the block is called on is put in, or -1
	// for a block that is not called on anything, like the braces of an if.
	Elem int32
	// OnType is the type of that value if it is a resource.
	OnType types.Type
	// Needs are slots of values from outside that the block uses.
	Needs []int32
}
