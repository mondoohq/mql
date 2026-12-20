// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import "sync"

type memoEntry struct {
	once sync.Once
	val  any
	err  error
}

// Memo runs fetch once per key for the life of the connection and returns its
// result to every caller. Lists that several resources read (the apps, an
// app's machines and volumes, the members) are fetched once per scan. A failed
// fetch is not kept: callers waiting on it get the error, and the next caller
// fetches again, so a transient failure does not stick for the whole scan.
func (c *FlyioConnection) Memo(key string, fetch func() (any, error)) (any, error) {
	c.memoMu.Lock()
	if c.memo == nil {
		c.memo = map[string]*memoEntry{}
	}
	e, ok := c.memo[key]
	if !ok {
		e = &memoEntry{}
		c.memo[key] = e
	}
	c.memoMu.Unlock()

	e.once.Do(func() { e.val, e.err = fetch() })
	if e.err != nil {
		c.memoMu.Lock()
		if c.memo[key] == e {
			delete(c.memo, key)
		}
		c.memoMu.Unlock()
	}
	return e.val, e.err
}

// Memoized is the typed form of Memo.
func Memoized[T any](c *FlyioConnection, key string, fetch func() (T, error)) (T, error) {
	v, err := c.Memo(key, func() (any, error) { return fetch() })
	if err != nil {
		var zero T
		return zero, err
	}
	return v.(T), nil
}
