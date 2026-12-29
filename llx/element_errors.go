// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package llx

import (
	"sort"

	"go.mondoo.com/mql/utils/multierr"
)

// Errors of single elements (the ElementErrors feature).
//
// A filter runs its block once per element. Where the block has an error the
// element was not judged: whether it matches is not known. By default a filter
// counts it as an element that does not match, so
// `list.none(field == "bad")` is true if the field of the only bad element
// could not be read.
//
// With the feature the list a filter gives has the errors of those elements as
// its error, and what is computed from the list has that error too. The one
// exception are the quantifiers, where the elements that were judged can be
// enough: a list with a match has `none` false and `any` true whatever the
// others are, and with two matches `one` is false. A block on the list runs on
// the elements that match, and has the error next to what it gives.
//
// `all` is not affected. It lists the elements that do not hold, an element
// that could not be judged among them, and so is false already.

// ReportElementErrors sets whether the code runs with the ElementErrors
// feature. It has to be called before the code is run.
func (c *MQLExecutorV2) ReportElementErrors(on bool) {
	for _, be := range c.blockExecutors {
		be.elementErrors = on
	}
}

// JoinElementErrors makes one error of the errors of elements, which may be
// nil. The same message is only kept once. An error that is the only one is
// returned as it is, with its kind. Several are ordered by their message: the
// entries of a map have no order of their own.
func JoinElementErrors(errs []error) error {
	var all multierr.Errors
	all.Add(errs...)
	joined, ok := all.Deduplicate().(*multierr.Errors)
	if !ok {
		return nil
	}
	if len(joined.Errors) == 1 {
		return joined.Errors[0]
	}
	sort.Slice(joined.Errors, func(i, j int) bool {
		return joined.Errors[i].Error() < joined.Errors[j].Error()
	})
	return joined
}

// QuantifierOfKept answers a quantifier ($none, $any or $one) over a filter
// that could not judge every element, from the number of elements it kept. It
// is not decided if the answer depends on the elements that were not judged.
func QuantifierOfKept(id string, kept int) (answer bool, decided bool) {
	switch id {
	case "$none":
		return false, kept > 0
	case "$any":
		return true, kept > 0
	case "$one":
		return false, kept > 1
	}
	return false, false
}

// unread returns the error because of which the block's answer is not known,
// or nil if it is: a statement that is false decides it whatever the others
// are.
func (a arrayBlockCallResult) unread() error {
	var errs []error
	for _, res := range a.entrypoints {
		rd, ok := res.(*RawData)
		if !ok || rd == nil {
			continue
		}
		if rd.Error != nil {
			errs = append(errs, rd.Error)
		} else if yes, valid := rd.IsTruthy(); valid && !yes {
			return nil
		}
	}
	return JoinElementErrors(errs)
}

// keeps says whether a filter keeps the element its block gave res for. With
// ElementErrors, an element that was not judged is not kept, and its error is
// added to unread.
func (e *blockExecutor) keeps(res arrayBlockCallResult, invert bool, unread *[]error) bool {
	if e.elementErrors && !invert {
		if err := res.unread(); err != nil {
			*unread = append(*unread, err)
			return false
		}
	}
	return res.isTruthy() == !invert
}

// openFilter is what a filter that could not judge every element leaves for the
// steps after it.
type openFilter struct {
	// kept is the number of elements that match.
	kept int
	// list has these elements, for a filter on a list resource. Its value is a
	// resource, and what follows asks for the list of it.
	list *RawData
}

// filterError returns the error of the list the filter at ref gives, and notes
// what the filter kept for a quantifier that follows. It has to be called
// before the list is stored.
func (e *blockExecutor) filterError(ref uint64, kept int, unread []error) error {
	err := JoinElementErrors(unread)
	if err != nil {
		e.openFilters.Store(ref, openFilter{kept: kept})
	}
	return err
}

// resourceFilterError is filterError for a filter on a list resource.
func (e *blockExecutor) resourceFilterError(ref uint64, kept *RawData, unread []error) error {
	err := JoinElementErrors(unread)
	if err != nil {
		list := *kept
		list.Error = err
		elements, _ := kept.Value.([]any)
		e.openFilters.Store(ref, openFilter{kept: len(elements), list: &list})
	}
	return err
}

// afterOpenFilter returns the value of the chunk at ref if it is called on a
// list with the errors of single elements and has a value nonetheless: a
// quantifier that the other elements decide, or the list of a list resource,
// which is there but has the same error. Otherwise it returns nil.
func (e *blockExecutor) afterOpenFilter(chunk *Chunk, binding uint64, ref uint64) *RawData {
	filter, ok := e.openFilterAt(binding)
	if !ok {
		return nil
	}
	if chunk.Id == "list" {
		if filter.list != nil {
			e.openFilters.Store(ref, openFilter{kept: filter.kept})
		}
		return filter.list
	}
	if answer, decided := QuantifierOfKept(chunk.Id, filter.kept); decided {
		return BoolData(answer)
	}
	return nil
}

// blockOnOpenFilter says whether the chunk is a block on the elements that a
// filter with the errors of others kept. It runs on them, so that they can be
// shown, and arrayBlockListV2 adds the error of the list to its own.
func (e *blockExecutor) blockOnOpenFilter(chunk *Chunk, binding uint64, list *RawData) bool {
	if chunk.Id != "{}" || !list.Type.IsArray() {
		return false
	}
	filter, ok := e.openFilterAt(binding)
	return ok && filter.kept > 0
}

// openFilterAt returns what the filter at ref left, if it could not judge every
// element.
func (e *blockExecutor) openFilterAt(ref uint64) (openFilter, bool) {
	for e != nil && !e.isInMyBlock(ref) {
		e = e.parent
	}
	if e == nil {
		return openFilter{}, false
	}
	filter, ok := e.openFilters.Load(ref)
	if !ok {
		return openFilter{}, false
	}
	return filter.(openFilter), true
}
