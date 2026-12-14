// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"time"

	_ "github.com/glebarez/go-sqlite" // registers the "sqlite" database/sql driver
	"github.com/spf13/afero"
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

// copySQLiteOffTarget copies a database and its write-ahead log, when it has
// one, off the target to localPath, since the target may be remote. It
// reports whether a log was copied, for openUntrustedSQLite.
func copySQLiteOffTarget(afs *afero.Afero, dbPath, localPath string, maxSize int64) (bool, error) {
	hasWAL := false
	for _, suffix := range []string{"", "-wal"} {
		data, err := readBoundedRegularFile(afs, dbPath+suffix, maxSize)
		if err != nil {
			if suffix != "" && isAbsentPath(err) {
				continue
			}
			return false, err
		}
		if err := os.WriteFile(localPath+suffix, data, 0o600); err != nil {
			return false, err
		}
		hasWAL = suffix != ""
	}
	return hasWAL, nil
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

// untrustedSQLiteMaxValue caps the size of one value read from an untrusted
// database. Callers filter on it in SQL (`length(col) <= ?`), so an oversized
// value is never loaded. The driver offers no way to set SQLITE_LIMIT_LENGTH
// on a connection, so the query filter is the cap.
const untrustedSQLiteMaxValue = 32 << 20

// untrustedSQLiteHasTable reports whether name is an ordinary table whose
// columns are all stored ones. Anything else under that name could run code or
// an arbitrarily expensive query when read, so it does not count:
//   - a view
//   - a virtual table, whose module decides what a read does. It is told
//     apart by structure, never by its CREATE text, which a crafted file can
//     disguise: it has no b-tree (rootpage 0 in sqlite_master) and
//     pragma_table_list reports it as "virtual".
//   - a table with generated or hidden columns (table_xinfo hidden != 0),
//     whose values are computed by expressions the database defines
func untrustedSQLiteHasTable(db *sql.DB, name string) (bool, error) {
	ctx, cancel := untrustedSQLiteContext()
	defer cancel()

	var rootpage int64
	err := db.QueryRowContext(ctx, "SELECT rootpage FROM sqlite_master WHERE type = 'table' AND name = ?", name).Scan(&rootpage)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if rootpage == 0 {
		return false, nil
	}

	var kind string
	err = db.QueryRowContext(ctx, "SELECT type FROM pragma_table_list WHERE schema = 'main' AND name = ?", name).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if kind != "table" {
		return false, nil
	}

	var hidden int
	err = db.QueryRowContext(ctx, "SELECT count(*) FROM pragma_table_xinfo(?) WHERE hidden <> 0", name).Scan(&hidden)
	if err != nil {
		return false, err
	}
	return hidden == 0, nil
}
