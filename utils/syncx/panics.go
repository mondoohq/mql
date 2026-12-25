// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package syncx

import (
	"runtime/debug"
	"sync"

	"github.com/rs/zerolog/log"
)

// Panics hands a panic in a goroutine to the goroutine that waits for it.
//
// A provider recovers from a panic only in the goroutine that serves the
// request, where it becomes the error of that request. In any other goroutine
// a panic ends the provider process, and with it every scan that uses it.
//
//	var panics syncx.Panics
//	wg.Go(func() { panics.Catch(work) })
//	wg.Wait()
//	panics.Rethrow()
type Panics struct {
	mu     sync.Mutex
	caught bool
	value  any
}

// Catch runs f and keeps the first panic of all its calls. The stack is logged
// here, since it is gone by the time of Rethrow.
func (p *Panics) Catch(f func()) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		log.Error().Interface("panic", r).Str("stack", string(debug.Stack())).Msg("panic in a parallel task")
		p.mu.Lock()
		defer p.mu.Unlock()
		if !p.caught {
			p.caught, p.value = true, r
		}
	}()
	f()
}

// Rethrow panics with the value Catch kept, if there is one. Call it once all
// goroutines have finished.
func (p *Panics) Rethrow() {
	p.mu.Lock()
	caught, value := p.caught, p.value
	p.mu.Unlock()
	if caught {
		panic(value)
	}
}
