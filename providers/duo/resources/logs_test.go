// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: from https://duo.com/docs/adminapi#authentication-logs
// (mintime and maxtime in milliseconds, events readable two minutes after
// they happen, at most 1000 per request, sort ts:desc).
func TestAuthLogParams(t *testing.T) {
	at := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	p := authLogParams(at)
	assert.Equal(t, "1796990400000", p.Get("mintime")) // 2026-12-11T12:00:00Z
	assert.Equal(t, "1797595080000", p.Get("maxtime")) // 2026-12-18T11:58:00Z
	assert.Equal(t, "1000", p.Get("limit"))
	assert.Equal(t, "ts:desc", p.Get("sort"))
}

// Synthetic: from duo_client_python get_administrator_log (mintime in
// seconds).
func TestAdminLogParams(t *testing.T) {
	at := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	assert.Equal(t, "1796990400", adminLogParams(at.Add(-logWindow).Unix()).Get("mintime"))
}

// adminLogsAt builds n administrator log events in second ts.
func adminLogsAt(ts int64, n int) []apiAdminLog {
	out := make([]apiAdminLog, n)
	for i := range out {
		t := time.Unix(ts, 0).UTC()
		out[i] = apiAdminLog{Timestamp: unixTime{v: &t}, Username: "admin", Action: "user_update"}
	}
	return out
}

// fakeAdminLog serves events oldest first, adminLogPageSize at a time, the
// way /admin/v1/logs/administrator answers a mintime.
func fakeAdminLog(events []apiAdminLog, calls *[]int64) adminLogPager {
	return func(mintime int64) ([]apiAdminLog, error) {
		*calls = append(*calls, mintime)
		var page []apiAdminLog
		for _, e := range events {
			if adminLogSecond(e) >= mintime {
				page = append(page, e)
				if len(page) == adminLogPageSize {
					break
				}
			}
		}
		return page, nil
	}
}

// Synthetic: a short first page is the whole window; no target showed this.
func TestReadAdminLogsOnePage(t *testing.T) {
	var calls []int64
	events := append(adminLogsAt(100, 3), adminLogsAt(200, 2)...)
	logs, truncated, err := readAdminLogs(50, fakeAdminLog(events, &calls))
	require.NoError(t, err)
	assert.False(t, truncated)
	assert.Len(t, logs, 5)
	assert.Equal(t, []int64{50}, calls)
}

// Synthetic: more than one page of events, with the page boundary falling
// inside a second; every event is read once and the newest are included. No
// target showed this.
func TestReadAdminLogsPagesForward(t *testing.T) {
	var calls []int64
	var events []apiAdminLog
	events = append(events, adminLogsAt(100, 990)...)
	events = append(events, adminLogsAt(101, 20)...) // straddles the first page
	events = append(events, adminLogsAt(102, 500)...)
	logs, truncated, err := readAdminLogs(100, fakeAdminLog(events, &calls))
	require.NoError(t, err)
	assert.False(t, truncated)
	assert.Len(t, logs, len(events), "no event is lost or read twice")
	assert.Equal(t, []int64{100, 101}, calls)
	assert.Equal(t, int64(102), adminLogSecond(logs[len(logs)-1]), "the newest events are read")
}

// Synthetic: a full page inside a single second cannot be split; it is kept
// and the next page starts one second later. No target showed this.
func TestReadAdminLogsFullSecond(t *testing.T) {
	var calls []int64
	events := append(adminLogsAt(100, adminLogPageSize), adminLogsAt(105, 1)...)
	logs, truncated, err := readAdminLogs(100, fakeAdminLog(events, &calls))
	require.NoError(t, err)
	assert.False(t, truncated)
	assert.Len(t, logs, adminLogPageSize+1)
	assert.Equal(t, []int64{100, 101}, calls)
}

// Synthetic: the page bound stops the walk and says so; no target showed this.
func TestReadAdminLogsTruncated(t *testing.T) {
	var calls []int64
	var events []apiAdminLog
	for s := int64(0); s < maxAdminLogPages+2; s++ {
		events = append(events, adminLogsAt(1000+s, adminLogPageSize)...)
	}
	_, truncated, err := readAdminLogs(1000, fakeAdminLog(events, &calls))
	require.NoError(t, err)
	assert.True(t, truncated)
	assert.Len(t, calls, maxAdminLogPages)
}

// Synthetic: a refused page fails the field; no target showed this.
func TestReadAdminLogsError(t *testing.T) {
	_, _, err := readAdminLogs(0, func(int64) ([]apiAdminLog, error) {
		return nil, llx.Forbidden(errors.New("denied"))
	})
	assert.ErrorIs(t, err, llx.ErrForbidden)
}

// Synthetic: administrator log entries carry no ID. Identical entries must
// still get distinct IDs, or the second is reported as the first; differing
// entries must not collide; and the IDs are stable across reads.
func TestAdminLogIDs(t *testing.T) {
	obj := "kiosk"
	desc := `{"status": "Bypass"}`
	entry := apiAdminLog{Username: "Hal Helpdesk", Action: "user_update", Object: &obj, Description: &desc}
	other := entry
	other.Action = "user_delete"
	logs := []apiAdminLog{entry, entry, other}

	ids := adminLogIDs(logs)
	assert.Len(t, ids, 3)
	assert.NotEqual(t, ids[0], ids[1])
	assert.NotEqual(t, ids[0], ids[2])
	assert.Equal(t, ids, adminLogIDs(logs))
}

// Synthetic: an enrollment and the authentication that follows can share a
// txid.
func TestAuthLogID(t *testing.T) {
	a := apiAuthLog{Txid: "t1", EventType: "enrollment"}
	b := apiAuthLog{Txid: "t1", EventType: "authentication"}
	assert.NotEqual(t, authLogID(a), authLogID(b))
}

// Synthetic: from https://duo.com/docs/adminapi#authentication-logs and the
// administrator log of duo_client_python.
func TestLogs(t *testing.T) {
	runtime, fake := newTestRuntime(t, nil)
	root := testRoot(t, runtime)

	logs := root.GetAuthenticationLogs()
	require.NoError(t, logs.Error)
	require.Len(t, logs.Data, 2)
	assert.Contains(t, fake.queries["/admin/v2/logs/authentication"], "sort=ts%3Adesc")
	assert.Contains(t, fake.queries["/admin/v2/logs/authentication"], "limit=1000")

	ok := byField(t, logs.Data, func(l *mqlDuoAuthenticationLog) string { return l.Result.Data }, "success")
	assert.Equal(t, "duo_push", ok.Factor.Data)
	assert.Equal(t, "user_approved", ok.Reason.Data)
	assert.Equal(t, "Chrome", ok.AccessDevice.Data.(map[string]any)["browser"])
	user := ok.GetUser()
	require.NoError(t, user.Error)
	assert.Equal(t, "jsmith", user.Data.Username.Data)
	in := ok.GetIntegration()
	require.NoError(t, in.Error)
	assert.Equal(t, "Intranet", in.Data.Name.Data)

	denied := byField(t, logs.Data, func(l *mqlDuoAuthenticationLog) string { return l.Result.Data }, "denied")
	assert.True(t, denied.TrustedEndpointStatus.IsNull())
	noUser := denied.GetUser()
	require.NoError(t, noUser.Error)
	assert.True(t, noUser.IsNull())
	// An integration deleted since the event.
	noIn := denied.GetIntegration()
	require.NoError(t, noIn.Error)
	assert.True(t, noIn.IsNull())

	adminLogs := root.GetAdministratorLogs()
	require.NoError(t, adminLogs.Error)
	// Two identical entries stay two entries.
	require.Len(t, adminLogs.Data, 3)
	login := adminLogs.Data[0].(*mqlDuoAdministratorLog)
	assert.Equal(t, "admin_login", login.Action.Data)
	assert.True(t, login.Object.IsNull())
	assert.Equal(t, int64(1765962000), login.CreatedAt.Data.Unix())
	assert.NotSame(t, adminLogs.Data[1], adminLogs.Data[2])
	assert.Equal(t, "Ada Owner", login.AdminName.Data)
	actor := login.GetAdmin()
	require.NoError(t, actor.Error)
	require.NotNil(t, actor.Data)
	assert.Equal(t, "Ada Owner", actor.Data.Name.Data)
	assert.Equal(t, "owner", actor.Data.RoleId.Data)
}

// Synthetic: from https://duo.com/docs/adminapi#authentication-logs (the
// metadata carries next_offset and total_objects, a number or an object with
// a value and a relation). Duo sets next_offset on the last page as well.
func TestAuthLogTruncated(t *testing.T) {
	next := json.RawMessage(`["1765965000000","txid"]`)
	tests := []struct {
		name  string
		meta  apiAuthLogPaging
		n     int
		trunc bool
	}{
		{"total object equals the page", apiAuthLogPaging{NextOffset: next, TotalObjects: json.RawMessage(`{"relation":"eq","value":2}`)}, 2, false},
		{"total object exceeds the page", apiAuthLogPaging{NextOffset: next, TotalObjects: json.RawMessage(`{"relation":"gte","value":5000}`)}, 1000, true},
		{"total number exceeds the page", apiAuthLogPaging{NextOffset: next, TotalObjects: json.RawMessage(`1500`)}, 1000, true},
		{"no total, full page with next_offset", apiAuthLogPaging{NextOffset: next}, 1000, true},
		{"no total, short page with next_offset", apiAuthLogPaging{NextOffset: next}, 10, false},
		{"no total, full page without next_offset", apiAuthLogPaging{NextOffset: json.RawMessage(`null`)}, 1000, false},
		{"no metadata", apiAuthLogPaging{}, 1000, false},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.trunc, tc.meta.Truncated(tc.n, logLimit), tc.name)
	}
}
