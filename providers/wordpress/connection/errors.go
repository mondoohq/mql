// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"io/fs"
	"net"
	"syscall"

	"go.mondoo.com/mql/llx"
)

// What a failure means, in the kinds every consumer shares (ADR 046). A kind
// is a claim, so only a failure that says what to do gets one: a site that
// hides its version, or a wp-config.php that sets a constant from code,
// stays unclassified.

// unreachable classifies a request that got no answer. A refused connection
// and a name that does not resolve are a site that is not there right now; a
// timeout or a TLS failure stays unclassified, as ADR 046 has it.
func unreachable(err error) error {
	if err == nil || llx.KindOf(err) != llx.ErrorKind_ERROR_KIND_UNSPECIFIED {
		return err
	}
	if _, ok := errors.AsType[*net.DNSError](err); ok || errors.Is(err, syscall.ECONNREFUSED) {
		return llx.Unavailable(err)
	}
	return err
}

// unreadable classifies a file the provider could not read: one it may not
// read is forbidden, one that is not there is not found.
func unreadable(err error) error {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return llx.Forbidden(err)
	case errors.Is(err, fs.ErrNotExist):
		return llx.NotFound(err)
	}
	return err
}
