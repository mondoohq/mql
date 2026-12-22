// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"database/sql"
	"regexp"
)

// localTimeColumn matches a {utc:<expression>} marker in a query.
var localTimeColumn = regexp.MustCompile(`\{utc:([^}]*)\}`)

// Conversions of a datetime in the time zone of the server to UTC. The first
// follows the daylight saving rules in force at that time, and needs
// CURRENT_TIMEZONE_ID, which older servers do not have. The second applies the
// current offset of the server to every time, so it can be off by the daylight
// saving hour.
const (
	utcByTimeZone = `CONVERT(DATETIME, ${1} AT TIME ZONE CURRENT_TIMEZONE_ID() AT TIME ZONE 'UTC')`
	utcByOffset   = `DATEADD(MINUTE, -DATEPART(TZOFFSET, SYSDATETIMEOFFSET()), ${1})`
)

// LocalTimes replaces every {utc:<expression>} marker in a query with the
// expression converted to UTC.
//
// Most catalog views hold a datetime in the time zone of the server, without an
// offset, and the driver reads every datetime as UTC. The exceptions are
// sys.certificates and sys.dm_database_encryption_keys, which hold UTC.
func (c *MssqlConnection) LocalTimes(ctx context.Context, client *sql.DB, query string) string {
	c.utcOnce.Do(func() {
		var now sql.NullTime
		c.utcExpr = utcByTimeZone
		if err := client.QueryRowContext(ctx, "SELECT "+expandLocalTimes("{utc:GETDATE()}", utcByTimeZone)).Scan(&now); err != nil {
			c.utcExpr = utcByOffset
		}
	})
	return expandLocalTimes(query, c.utcExpr)
}

func expandLocalTimes(query, expr string) string {
	return localTimeColumn.ReplaceAllString(query, expr)
}
