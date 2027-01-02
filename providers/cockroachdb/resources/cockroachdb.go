// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/jackc/pgx/v5"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/cockroachdb/connection"
)

func (r *mqlCockroachdb) id() (string, error) {
	return "cockroachdb", nil
}

func crdbConnection(runtime *plugin.Runtime) *connection.CockroachdbConnection {
	return runtime.Connection.(*connection.CockroachdbConnection)
}

// query runs a read-only statement on the cluster and returns its rows.
func query(runtime *plugin.Runtime, sql string, args ...any) (pgx.Rows, error) {
	pool, err := crdbConnection(runtime).Client()
	if err != nil {
		return nil, err
	}
	rows, err := pool.Query(context.Background(), sql, args...)
	return rows, connection.Classify(err)
}

// refused classifies a failed read, naming the privilege it needed when the
// cluster refused it for lack of one.
func refused(err error, permission string) error {
	return connection.Classify(err, permission)
}

// toAnySlice converts a string slice to []any for llx.
func toAnySlice(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		out = append(out, s)
	}
	return out
}
