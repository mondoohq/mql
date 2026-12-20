// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"

	"go.mondoo.com/mql/llx"
)

// loadOnce runs a load until it settles. A load that succeeds, or that fails
// for a lasting reason (a refused token, an endpoint the agent does not serve,
// an answer that does not parse), is kept for the lifetime of the connection.
// A load that fails for a passing reason (rate limiting, an unavailable agent,
// a transport error) is returned to its caller but not kept, so the next field
// asking for the same list tries again instead of inheriting the failure.
type loadOnce struct {
	mu   sync.Mutex
	done bool
}

// Do runs load unless an earlier run settled. load reports its failure through
// errp, which Do clears before each run. The error returned is the settled
// error, or the passing one of this run.
func (l *loadOnce) Do(load func(), errp *error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.done {
		return *errp
	}
	*errp = nil
	load()
	if *errp != nil && isTransientError(*errp) {
		return *errp
	}
	l.done = true
	return *errp
}

// isTransientError reports whether a failure may go away on its own. Only the
// kinds that describe a lasting answer from the agent are settled; anything
// unclassified, such as a timeout or a refused connection, is retried.
func isTransientError(err error) bool {
	switch llx.KindOf(err) {
	case llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED,
		llx.ErrorKind_ERROR_KIND_FORBIDDEN,
		llx.ErrorKind_ERROR_KIND_NOT_FOUND,
		llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE,
		llx.ErrorKind_ERROR_KIND_GONE,
		llx.ErrorKind_ERROR_KIND_MALFORMED_DATA:
		return false
	}
	return true
}

// settled reports whether an earlier run settled, waiting for a run in
// progress to finish.
func (l *loadOnce) settled() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.done
}
