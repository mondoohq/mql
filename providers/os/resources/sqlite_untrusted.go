// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"database/sql"
	"time"

	_ "github.com/glebarez/go-sqlite" // registers the "sqlite" database/sql driver
)

// untrustedSQLiteTimeout bounds every statement run against a database copied
// off a target.
const untrustedSQLiteTimeout = 10 * time.Second

// openUntrustedSQLite opens a local copy of a SQLite database read from a
// target. Anyone who can write the original controls its schema, so:
//
//   - When the copy has a write-ahead log next to it, the log is folded into
//     the database first. A checkpoint copies pages and runs none of the
//     schema's views or triggers. The log matters: an application that is
//     running keeps its latest commits there.
//   - The database is then opened read-only and immutable, with query_only
//     set and trusted_schema off, so schema-defined functions cannot run.
//
// Callers check that the tables they read are tables (see
// untrustedSQLiteHasTable) and run queries with untrustedSQLiteContext.
func openUntrustedSQLite(localPath string, hasWAL bool) (*sql.DB, error) {
	if hasWAL {
		if err := checkpointSQLiteCopy(localPath); err != nil {
			return nil, err
		}
	}
	return sql.Open("sqlite", "file:"+localPath+"?mode=ro&immutable=1&_pragma=query_only(1)&_pragma=trusted_schema(0)")
}

func checkpointSQLiteCopy(localPath string) error {
	db, err := sql.Open("sqlite", "file:"+localPath+"?_pragma=trusted_schema(0)")
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := untrustedSQLiteContext()
	defer cancel()
	_, err = db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	return err
}

// untrustedSQLiteContext returns the deadline for one statement.
func untrustedSQLiteContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), untrustedSQLiteTimeout)
}

// untrustedSQLiteHasTable reports whether name is a plain table. A view of
// the same name, whose query could be arbitrarily expensive, does not count.
func untrustedSQLiteHasTable(db *sql.DB, name string) (bool, error) {
	ctx, cancel := untrustedSQLiteContext()
	defer cancel()
	var n int
	err := db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?", name).Scan(&n)
	return n > 0, err
}
