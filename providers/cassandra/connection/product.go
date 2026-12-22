// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"

	"github.com/gocql/gocql"
)

const (
	// ProductCassandra is Apache Cassandra.
	ProductCassandra = "Apache Cassandra"
	// ProductScyllaDB is ScyllaDB, which speaks Cassandra's protocol and
	// reports a Cassandra release it is compatible with as its release_version.
	ProductScyllaDB = "ScyllaDB"
)

// CQL error codes of the native protocol specification.
const (
	cqlErrCodeUnavailable  = 0x1000
	cqlErrCodeOverloaded   = 0x1001
	cqlErrCodeBootstrap    = 0x1002
	cqlErrCodeReadTimeout  = 0x1200
	cqlErrCodeReadFailure  = 0x1300
	cqlErrCodeInvalidQuery = 0x2200
)

// IsMissingTable reports whether the server rejected a query as invalid, which
// is how it answers one on a keyspace or table it does not have.
func IsMissingTable(err error) bool {
	re, ok := errors.AsType[gocql.RequestError](err)
	return ok && re.Code() == cqlErrCodeInvalidQuery
}

// IsScyllaDB reports whether the cluster runs ScyllaDB. It reads
// system_schema.scylla_tables, a table only ScyllaDB has and lets every role
// read.
func (c *CassandraConnection) IsScyllaDB() (bool, error) {
	c.productLock.Lock()
	defer c.productLock.Unlock()
	if c.isScyllaDB != nil {
		return *c.isScyllaDB, nil
	}
	session, err := c.Session()
	if err != nil {
		return false, err
	}
	is, err := scyllaFromProbe(session.Query(`SELECT table_name FROM system_schema.scylla_tables LIMIT 1`).Iter().Close())
	if err != nil {
		return false, err
	}
	c.isScyllaDB = &is
	return is, nil
}

// scyllaFromProbe interprets the outcome of reading ScyllaDB's own schema
// table. Any answer that rejects the query means the server is not ScyllaDB. A
// server too busy to answer, or a broken connection, says nothing.
func scyllaFromProbe(err error) (bool, error) {
	if err == nil {
		return true, nil
	}
	re, ok := errors.AsType[gocql.RequestError](err)
	if !ok {
		return false, err
	}
	switch re.Code() {
	case cqlErrCodeUnavailable, cqlErrCodeOverloaded, cqlErrCodeBootstrap, cqlErrCodeReadTimeout, cqlErrCodeReadFailure:
		return false, err
	}
	return false, nil
}

// ScyllaDBVersion returns the version of ScyllaDB the connected node runs. The
// role needs SELECT on system.versions.
func (c *CassandraConnection) ScyllaDBVersion() (string, error) {
	session, err := c.Session()
	if err != nil {
		return "", err
	}
	var version string
	err = session.Query(`SELECT version FROM system.versions WHERE key = 'local'`).Scan(&version)
	return version, err
}
