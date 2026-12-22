// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"database/sql"
	"time"
)

// BackupTimes holds when the last backup of each type of one database
// finished, nil for a type without a recorded backup.
type BackupTimes struct {
	Full         *time.Time
	Differential *time.Time
	Log          *time.Time
}

// backupTimesQuery reads the last backup of each type of every database at
// once, instead of the whole history. Backups are recorded under the name of
// the database, so those from before it was created belong to a dropped
// database of the same name. Both times are in the time zone of the server.
const backupTimesQuery = `SELECT d.name, b.type, {utc:MAX(b.backup_finish_date)}
	FROM sys.databases d
	JOIN msdb.dbo.backupset b ON b.database_name = d.name AND b.backup_finish_date >= d.create_date
	WHERE b.type IN ('D', 'I', 'L')
	GROUP BY d.name, b.type`

// BackupTimes reads the last backups recorded in msdb for a database. The
// query runs once per connection and covers every database.
func (c *MssqlConnection) BackupTimes(database string) (BackupTimes, error) {
	c.backupsOnce.Do(func() {
		c.backups, c.backupsErr = c.readBackupTimes()
	})
	return c.backups[database], c.backupsErr
}

func (c *MssqlConnection) readBackupTimes() (map[string]BackupTimes, error) {
	client, err := c.Client()
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	rows, err := client.QueryContext(ctx, c.LocalTimes(ctx, client, backupTimesQuery))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	res := map[string]BackupTimes{}
	for rows.Next() {
		var name, typeCode string
		var finished sql.NullTime
		if err := rows.Scan(&name, &typeCode, &finished); err != nil {
			return nil, err
		}
		if finished.Valid {
			t := res[name]
			t.set(typeCode, finished.Time)
			res[name] = t
		}
	}
	return res, rows.Err()
}

// set records the time of a backup by its msdb.dbo.backupset type code.
func (t *BackupTimes) set(typeCode string, finished time.Time) {
	switch typeCode {
	case "D":
		t.Full = &finished
	case "I":
		t.Differential = &finished
	case "L":
		t.Log = &finished
	}
}
