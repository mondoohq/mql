// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "sync"

// These mql<Resource>Internal structs are embedded into the generated resource
// structs. They carry the parent context (owning role, containing database)
// that typed references and per-database queries need.

type mqlPostgresdbDatabaseInternal struct {
	cacheOwner string
}

type mqlPostgresdbSchemaInternal struct {
	cacheDatabase string
	cacheOwner    string
}

type mqlPostgresdbFunctionInternal struct {
	cacheDatabase string
	cacheOwner    string
}

type mqlPostgresdbTableInternal struct {
	cacheDatabase string
	cacheOwner    string
	// cacheSchemaColumns is shared by every relation one schema.tables() call
	// lists, so reading the columns of all of them costs one query.
	cacheSchemaColumns *pgSchemaColumns
}

type mqlPostgresdbTablespaceInternal struct {
	cacheOwner string
}

type mqlPostgresdbExtensionInternal struct {
	cacheOwner string
}

type mqlPostgresdbForeignServerInternal struct {
	cacheOwner    string
	cacheDatabase string
}

type mqlPostgresdbPublicationInternal struct {
	cacheOwner string
}

type mqlPostgresdbSubscriptionInternal struct {
	cacheOwner string
}

type mqlPostgresdbSslConnectionInternal struct {
	cacheUser string
}

type mqlPostgresdbInstanceInternal struct {
	controlLock    sync.Mutex
	controlFetched bool
	controlState   *pgControlState
	controlErr     error

	tlsLock    sync.Mutex
	tlsFetched bool
	tlsState   *pgTLSSettings
	tlsErr     error
}
