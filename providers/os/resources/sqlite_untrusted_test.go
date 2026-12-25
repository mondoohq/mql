// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// untrustedTestDB creates a database with the given schema and opens it the
// way an untrusted copy is opened.
func untrustedTestDB(t *testing.T, schema ...string) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	w, err := sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	for _, stmt := range schema {
		_, err := w.Exec(stmt)
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())

	db, err := openUntrustedSQLite(path, false)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	return db
}

func TestUntrustedSQLiteHasTable(t *testing.T) {
	tests := []struct {
		name   string
		schema []string
		want   bool
	}{
		{"plain table", []string{"CREATE TABLE docs (domain TEXT, payload TEXT)"}, true},
		{"missing", []string{"CREATE TABLE other (x TEXT)"}, false},
		{"view", []string{"CREATE VIEW docs AS SELECT 'settings' AS domain, '{}' AS payload"}, false},
		{"virtual table", []string{"CREATE VIRTUAL TABLE docs USING fts5(domain, payload)"}, false},
		{"virtual table, odd spacing and case", []string{"  create   virtual table docs using fts5(domain, payload)"}, false},
		// SQLite only loads schema text that starts with "CREATE ", but a
		// comment after it hides the rest from a prefix match. An rtree has
		// no hidden columns, so only the structural check catches it.
		{"virtual table with a comment in its CREATE text", []string{
			"CREATE VIRTUAL TABLE docs USING rtree(id, minx, maxx)",
			"PRAGMA writable_schema = ON",
			"UPDATE sqlite_master SET sql = replace(sql, 'CREATE VIRTUAL', 'CREATE /* TABLE */ VIRTUAL') WHERE name = 'docs'",
		}, false},
		{"generated column", []string{"CREATE TABLE docs (domain TEXT, raw TEXT, payload TEXT GENERATED ALWAYS AS (upper(raw)) VIRTUAL)"}, false},
		{"stored generated column", []string{"CREATE TABLE docs (domain TEXT, raw TEXT, payload TEXT GENERATED ALWAYS AS (upper(raw)) STORED)"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := untrustedTestDB(t, tt.schema...)
			got, err := untrustedSQLiteHasTable(db, "docs")
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestOpenUntrustedSQLiteIsReadOnly(t *testing.T) {
	db := untrustedTestDB(t, "CREATE TABLE docs (domain TEXT, payload TEXT)")
	_, err := db.Exec("INSERT INTO docs VALUES ('a', 'b')")
	assert.Error(t, err)
}

// Synthetic: values readUntrustedSQLiteTable leaves out of a row, and a table
// it must not read.
func TestReadUntrustedSQLiteTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	w, err := sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	for _, stmt := range []string{
		"CREATE TABLE jobs (id INTEGER, note TEXT, doc TEXT)",
		`INSERT INTO jobs VALUES (1, NULL, '{"a":{"n":1764579600000,"b":true},"prompt":"p"}')`,
		"INSERT INTO jobs VALUES (2, printf('%.*c', 70000, 'x'), '{')",
		"CREATE VIEW jobs_view AS SELECT 1 AS id",
	} {
		_, err := w.Exec(stmt)
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	afs := &afero.Afero{Fs: afero.NewOsFs()}

	cols := []untrustedSQLiteColumn{
		{name: "id"}, {name: "note"}, {name: "absent"},
		{name: "doc", jsonPath: "$.a.n"}, {name: "doc", jsonPath: "$.a.b"}, {name: "doc", jsonPath: "$.x"},
	}
	rows, found, err := readUntrustedSQLiteTable(afs, path, "jobs", cols)
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, []map[string]string{
		{"id": "1", "doc.a.n": "1764579600000", "doc.a.b": "1"},
		{"id": "2"},
	}, rows)

	_, found, err = readUntrustedSQLiteTable(afs, path, "jobs_view", cols)
	require.NoError(t, err)
	assert.False(t, found)
	_, _, err = readUntrustedSQLiteTable(afs, path+".absent", "jobs", cols)
	assert.True(t, isAbsentPath(err))
}
