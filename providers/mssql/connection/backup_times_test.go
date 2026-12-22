// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"strings"
	"testing"
	"time"
)

func TestBackupTimesSet(t *testing.T) {
	// Measured: the type codes and times msdb.dbo.backupset recorded on SQL
	// Server 2022 RTM-CU28-GDR on Linux (Docker), 2026-12-22, for one full,
	// one differential, and one log backup.
	full := time.Date(2026, 12, 22, 18, 16, 3, 0, time.UTC)
	differential := full.Add(2 * time.Second)
	log := full.Add(4 * time.Second)

	var got BackupTimes
	got.set("D", full)
	if got.Full == nil || !got.Full.Equal(full) || got.Differential != nil || got.Log != nil {
		t.Errorf("after a full backup = %+v", got)
	}
	got.set("I", differential)
	got.set("L", log)
	if !got.Full.Equal(full) || got.Differential == nil || !got.Differential.Equal(differential) || got.Log == nil || !got.Log.Equal(log) {
		t.Errorf("after all three = %+v", got)
	}
}

// The marker syntax ends at the first closing brace, so the aggregate must
// come out whole in both conversions.
func TestBackupTimesQueryExpands(t *testing.T) {
	for _, expr := range []string{utcByTimeZone, utcByOffset} {
		q := expandLocalTimes(backupTimesQuery, expr)
		if strings.ContainsAny(q, "{}") || !strings.Contains(q, "MAX(b.backup_finish_date)") {
			t.Errorf("query = %s", q)
		}
	}
}
