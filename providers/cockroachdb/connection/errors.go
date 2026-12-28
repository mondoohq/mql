// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net"
	"strings"
	"syscall"

	"github.com/jackc/pgx/v5/pgconn"
	"go.mondoo.com/mql/llx"
)

// Classify gives a failed statement or connection its error kind (ADR 046).
// permissions are the privileges the read needed, recorded on a refusal. An
// answer of the server is judged by its SQLSTATE: 42501
// (insufficient_privilege) is Forbidden, class 28 (invalid authorization) is a
// rejected login, and 57P03 (cannot_connect_now) is a node that does not serve
// yet. A refused connection and a name that does not resolve are Unavailable.
// Any other error is returned as is.
func Classify(err error, permissions ...string) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch {
		case pgErr.Code == "42501":
			return llx.Forbidden(err, llx.WithPermissions(permissions...))
		case strings.HasPrefix(pgErr.Code, "28"):
			// Every statement needs the login, so all of them fail.
			return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
		case pgErr.Code == "57P03":
			return llx.Unavailable(err)
		}
		return err
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) || errors.Is(err, syscall.ECONNREFUSED) {
		return llx.Unavailable(err)
	}
	return err
}
