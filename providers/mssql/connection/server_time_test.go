// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import "testing"

func TestExpandLocalTimes(t *testing.T) {
	// Synthetic: an expression with commas, quotes and parentheses, next to a
	// plain column and one that is already UTC.
	const query = `SELECT {utc:p.create_date}, {utc:NULLIF(f(p.name, 'x'), '19000101')}, start_date FROM t`
	for expr, want := range map[string]string{
		utcByTimeZone: `SELECT CONVERT(DATETIME, p.create_date AT TIME ZONE CURRENT_TIMEZONE_ID() AT TIME ZONE 'UTC'), ` +
			`CONVERT(DATETIME, NULLIF(f(p.name, 'x'), '19000101') AT TIME ZONE CURRENT_TIMEZONE_ID() AT TIME ZONE 'UTC'), start_date FROM t`,
		utcByOffset: `SELECT DATEADD(MINUTE, -DATEPART(TZOFFSET, SYSDATETIMEOFFSET()), p.create_date), ` +
			`DATEADD(MINUTE, -DATEPART(TZOFFSET, SYSDATETIMEOFFSET()), NULLIF(f(p.name, 'x'), '19000101')), start_date FROM t`,
	} {
		if got := expandLocalTimes(query, expr); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
}
