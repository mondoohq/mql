// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Measured: postgres:16 (PostgreSQL 16.16, Debian 16.16-1.pgdg13+1, arm64),
// 2026-12-04, `SELECT name, setting FROM pg_config()` run with psql as the
// postgres superuser. CONFIGURE and the compiler flag rows are left out.
var measuredPg16ConfigRows = [][]any{
	{"BINDIR", "/usr/lib/postgresql/16/bin"},
	{"INCLUDEDIR", "/usr/include/postgresql"},
	{"LIBDIR", "/usr/lib/aarch64-linux-gnu"},
	{"PKGLIBDIR", "/usr/lib/postgresql/16/lib"},
	{"SHAREDIR", "/usr/share/postgresql/16"},
	{"SYSCONFDIR", "/etc/postgresql-common"},
	{"VERSION", "PostgreSQL 16.16 (Debian 16.16-1.pgdg13+1)"},
}

func TestReadPgConfigRows(t *testing.T) {
	got, err := readPgConfigRows(&fakePgRows{rows: measuredPg16ConfigRows})
	require.NoError(t, err)
	assert.Len(t, got, 7)
	assert.Equal(t, "/usr/share/postgresql/16", got["SHAREDIR"])
	assert.Equal(t, "/usr/lib/postgresql/16/lib", got["PKGLIBDIR"])
	assert.Equal(t, "/usr/lib/postgresql/16/bin", got["BINDIR"])
	assert.Equal(t, "/usr/lib/aarch64-linux-gnu", got["LIBDIR"])
	assert.Equal(t, "/etc/postgresql-common", got["SYSCONFDIR"])
}

// Synthetic: the server fails mid-stream; no target showed this.
func TestReadPgConfigRowsStreamError(t *testing.T) {
	_, err := readPgConfigRows(&fakePgRows{rows: measuredPg16ConfigRows, err: errors.New("conn reset")})
	assert.Error(t, err)
}

func TestReadPgControlRow(t *testing.T) {
	// Measured: postgres:18 (PostgreSQL 18.7, Debian 18.7-1.pgdg13+5, arm64),
	// 2026-12-04, pg_control_system(), pg_control_checkpoint() and
	// pg_control_init() read with psql. 18 is the first release whose initdb
	// enables data checksums by default, hence version 1.
	modified := time.Date(2026, 12, 4, 5, 6, 23, 0, time.UTC)
	got, err := readPgControlRow(&fakePgRows{rows: [][]any{{
		int64(1800), int64(202506291), modified,
		"0/1773F18", modified,
		int64(1), int64(16777216), int64(8192),
	}}})
	require.NoError(t, err)
	assert.Equal(t, int64(1800), got.controlVersion)
	assert.Equal(t, int64(202506291), got.catalogVersion)
	assert.Equal(t, modified, got.lastModified)
	assert.Equal(t, "0/1773F18", got.checkpointLsn)
	assert.Equal(t, modified, got.checkpointTime)
	assert.Equal(t, int64(1), got.dataChecksumVersion)
	assert.Equal(t, int64(16777216), got.walSegmentSize)
	assert.Equal(t, int64(8192), got.blockSize)

	// Measured: postgres:13 (PostgreSQL 13.23, Debian 13.23-1.pgdg13+1, arm64),
	// 2026-12-04, same query. initdb ran without --data-checksums.
	got, err = readPgControlRow(&fakePgRows{rows: [][]any{{
		int64(1300), int64(202007201), modified,
		"0/15DD4E0", modified,
		int64(0), int64(16777216), int64(8192),
	}}})
	require.NoError(t, err)
	assert.Equal(t, int64(1300), got.controlVersion)
	assert.Equal(t, int64(0), got.dataChecksumVersion)
}

// Synthetic: no row comes back; no target showed this, but a zero-valued
// state would report checksums as disabled.
func TestReadPgControlRowEmpty(t *testing.T) {
	_, err := readPgControlRow(&fakePgRows{})
	assert.Error(t, err)
}

func TestClassifyPgConfigError(t *testing.T) {
	// Measured: postgres:13, 16, 17 and 18, 2026-12-04. A role without
	// superuser, including members of pg_read_all_settings and pg_monitor,
	// gets "ERROR: permission denied for view pg_config" (SQLSTATE 42501).
	denied := &pgconn.PgError{Code: "42501", Message: "permission denied for view pg_config"}
	err := classifyPgConfigError(denied)
	assert.True(t, errors.Is(err, llx.ErrForbidden), "want Forbidden, got %v", err)

	// Synthetic: any other error is returned as is, never as Forbidden.
	other := errors.New("connection refused")
	assert.Same(t, other, classifyPgConfigError(other))
	assert.NoError(t, classifyPgConfigError(nil))
}

// Synthetic: a server older than 9.6 has neither pg_config nor the
// pg_control functions; no target showed this.
func TestErrBeforePg96IsNotApplicable(t *testing.T) {
	assert.True(t, errors.Is(errBeforePg96("pg_config"), llx.ErrNotApplicable))
}
