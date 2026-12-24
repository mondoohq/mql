// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package vm

import (
	"sync"

	"go.mondoo.com/mql/llx"
)

// FromRuntime lets a Machine read from an llx.Runtime, which is what the
// classic executor reads from. Every provider the runtime has works through
// it; nothing about a provider changes.
//
// The runtime is asked for one field at a time and the call blocks until it
// has answered.
//
// A provider may answer with a value of which it could not read every part,
// and say which parts. Field hands such a value on with what the provider
// said next to it, as an error that llx.CoverageGapsOf knows; the machine
// keeps both.
func FromRuntime(rt llx.Runtime) Data { return runtimeData{rt: rt} }

type runtimeData struct {
	rt llx.Runtime
	// watcher is the name the fields are asked for under. A runtime may keep
	// what was asked for under a name until it is told to forget the name.
	watcher string
}

func (d runtimeData) Create(resource string, args map[string]*llx.Primitive) (llx.Resource, error) {
	return d.rt.CreateResource(resource, args)
}

// CreateFrom creates a resource in the runtime the resource it is reached
// through belongs to, and keeps it there for what is read from it.
func (d runtimeData) CreateFrom(from llx.Resource, resource string, args map[string]*llx.Primitive) (llx.Resource, error) {
	rt := d.rt
	var foreign llx.Runtime
	if bound, ok := from.(llx.RuntimeBoundResource); ok {
		if other := bound.MqlRuntime(); other != nil {
			rt, foreign = other, other
		}
	}
	res, err := rt.CreateResource(resource, args)
	if err != nil {
		return nil, err
	}
	return llx.BindResource(res, foreign), nil
}

func (d runtimeData) Field(resource llx.Resource, field string) (any, error) {
	rt := d.rt
	// A resource that belongs to another asset is answered by that asset's
	// runtime, and so is every resource in the answer, as in the classic
	// executor.
	var foreign llx.Runtime
	if bound, ok := resource.(llx.RuntimeBoundResource); ok {
		if other := bound.MqlRuntime(); other != nil {
			rt, foreign = other, other
		}
	}

	// A runtime answers through a callback: usually before WatchAndUpdate
	// returns, but it may answer later and from elsewhere, and then this
	// waits for it, as the classic executor does. Only the first answer
	// counts; a runtime may call again when a field changes.
	answer := &fieldAnswer{}
	answer.arrived.L = &answer.mu
	err := rt.WatchAndUpdate(resource, field, d.watcher, func(res any, err error) {
		answer.mu.Lock()
		if !answer.there {
			answer.value, answer.err, answer.there = res, err, true
			answer.arrived.Broadcast()
		}
		answer.mu.Unlock()
	})
	if err != nil {
		return nil, err
	}
	answer.mu.Lock()
	for !answer.there {
		answer.arrived.Wait()
	}
	value, fieldErr := llx.BindResourceValues(answer.value, foreign), answer.err
	answer.mu.Unlock()

	if fieldErr != nil {
		// A partial value is reported as an error next to the value; the
		// value stands.
		if _, partial := llx.CoverageGapsOf(fieldErr); partial {
			return value, fieldErr
		}
		return nil, fieldErr
	}
	return value, nil
}

type fieldAnswer struct {
	mu      sync.Mutex
	arrived sync.Cond
	there   bool
	value   any
	err     error
}
