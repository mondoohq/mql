// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"time"

	"go.mondoo.com/mql/llx"
)

// pgVersion96 is the first release with the pg_config view and the
// pg_control_system(), pg_control_checkpoint() and pg_control_init() functions.
const pgVersion96 = 90600

// pgConfigPermission names what reading pg_config takes. Its EXECUTE grant
// belongs to the bootstrap superuser only, and no predefined role (not
// pg_read_all_settings, not pg_monitor) is given it.
const pgConfigPermission = "superuser"

const pgConfigQuery = "SELECT name, setting FROM pg_catalog.pg_config"

// pgControlQuery reads the control file fields through the three functions
// that expose them. All three are executable by every role.
const pgControlQuery = `SELECT s.pg_control_version, s.catalog_version_no, s.pg_control_last_modified,
		c.checkpoint_lsn::text, c.checkpoint_time,
		i.data_page_checksum_version, i.bytes_per_wal_segment, i.database_block_size
	FROM pg_catalog.pg_control_system() s, pg_catalog.pg_control_checkpoint() c, pg_catalog.pg_control_init() i`

// pgControlState is one row of pgControlQuery.
type pgControlState struct {
	controlVersion      int64
	catalogVersion      int64
	lastModified        time.Time
	checkpointLsn       string
	checkpointTime      time.Time
	dataChecksumVersion int64
	walSegmentSize      int64
	blockSize           int64
}

// errBeforePg96 is returned by the pg_config and pg_control fields on a server
// that has neither.
func errBeforePg96(what string) error {
	return llx.NotApplicable(errors.New(what + " requires PostgreSQL 9.6 or later"))
}

// classifyPgConfigError turns a refused pg_config read into a Forbidden error.
// The pg_config fields are new, so the refusal is an error whatever
// StructuredErrors says; any other error is returned as is.
func classifyPgConfigError(err error) error {
	if err == nil {
		return nil
	}
	if isPermissionDenied(err) {
		return llx.Forbidden(err, llx.WithPermissions(pgConfigPermission))
	}
	return err
}

// readPgConfigRows collects pgConfigQuery rows into a name/value map.
func readPgConfigRows(rows pgRowScanner) (map[string]any, error) {
	res := map[string]any{}
	for rows.Next() {
		var name, setting string
		if err := rows.Scan(&name, &setting); err != nil {
			return nil, err
		}
		res[name] = setting
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return res, nil
}

// readPgControlRow reads the single row of pgControlQuery.
func readPgControlRow(rows pgRowScanner) (*pgControlState, error) {
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, errors.New("pg_control functions returned no row")
	}
	var s pgControlState
	if err := rows.Scan(&s.controlVersion, &s.catalogVersion, &s.lastModified,
		&s.checkpointLsn, &s.checkpointTime,
		&s.dataChecksumVersion, &s.walSegmentSize, &s.blockSize); err != nil {
		return nil, err
	}
	return &s, rows.Err()
}

func (r *mqlPostgresdbInstance) pgConfig() (map[string]any, error) {
	if !pgAtLeast(r.MqlRuntime, pgVersion96) {
		return nil, errBeforePg96("pg_config")
	}
	pool, err := pgPool(r.MqlRuntime, "")
	if err != nil {
		return nil, err
	}
	rows, err := pool.Query(pgContext(), pgConfigQuery)
	if err != nil {
		return nil, classifyPgConfigError(err)
	}
	defer rows.Close()
	res, err := readPgConfigRows(rows)
	return res, classifyPgConfigError(err)
}

// pgConfigValue reads one pg_config entry, sharing the pgConfig query and its
// error.
func (r *mqlPostgresdbInstance) pgConfigValue(name string) (string, error) {
	cfg := r.GetPgConfig()
	if cfg.Error != nil {
		return "", cfg.Error
	}
	v, _ := cfg.Data[name].(string)
	return v, nil
}

func (r *mqlPostgresdbInstance) shareDir() (string, error) {
	return r.pgConfigValue("SHAREDIR")
}

func (r *mqlPostgresdbInstance) pkgLibDir() (string, error) {
	return r.pgConfigValue("PKGLIBDIR")
}

func (r *mqlPostgresdbInstance) binDir() (string, error) {
	return r.pgConfigValue("BINDIR")
}

func (r *mqlPostgresdbInstance) libDir() (string, error) {
	return r.pgConfigValue("LIBDIR")
}

func (r *mqlPostgresdbInstance) sysConfDir() (string, error) {
	return r.pgConfigValue("SYSCONFDIR")
}

// control reads the control file fields once for all the fields that need
// them. The error is kept with the value, so a failed read is not retried by
// every field.
func (r *mqlPostgresdbInstance) control() (*pgControlState, error) {
	r.controlLock.Lock()
	defer r.controlLock.Unlock()
	if r.controlFetched {
		return r.controlState, r.controlErr
	}
	r.controlFetched = true
	if !pgAtLeast(r.MqlRuntime, pgVersion96) {
		r.controlErr = errBeforePg96("pg_control")
		return nil, r.controlErr
	}
	pool, err := pgPool(r.MqlRuntime, "")
	if err != nil {
		r.controlErr = err
		return nil, err
	}
	rows, err := pool.Query(pgContext(), pgControlQuery)
	if err != nil {
		r.controlErr = err
		return nil, err
	}
	defer rows.Close()
	r.controlState, r.controlErr = readPgControlRow(rows)
	return r.controlState, r.controlErr
}

func (r *mqlPostgresdbInstance) controlVersion() (int64, error) {
	s, err := r.control()
	if err != nil {
		return 0, err
	}
	return s.controlVersion, nil
}

func (r *mqlPostgresdbInstance) catalogVersion() (int64, error) {
	s, err := r.control()
	if err != nil {
		return 0, err
	}
	return s.catalogVersion, nil
}

func (r *mqlPostgresdbInstance) controlLastModified() (*time.Time, error) {
	s, err := r.control()
	if err != nil {
		return nil, err
	}
	return &s.lastModified, nil
}

func (r *mqlPostgresdbInstance) checkpointLsn() (string, error) {
	s, err := r.control()
	if err != nil {
		return "", err
	}
	return s.checkpointLsn, nil
}

func (r *mqlPostgresdbInstance) checkpointTime() (*time.Time, error) {
	s, err := r.control()
	if err != nil {
		return nil, err
	}
	return &s.checkpointTime, nil
}

func (r *mqlPostgresdbInstance) dataChecksumVersion() (int64, error) {
	s, err := r.control()
	if err != nil {
		return 0, err
	}
	return s.dataChecksumVersion, nil
}

func (r *mqlPostgresdbInstance) walSegmentSize() (int64, error) {
	s, err := r.control()
	if err != nil {
		return 0, err
	}
	return s.walSegmentSize, nil
}

func (r *mqlPostgresdbInstance) blockSize() (int64, error) {
	s, err := r.control()
	if err != nil {
		return 0, err
	}
	return s.blockSize, nil
}
