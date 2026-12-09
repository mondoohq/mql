// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/Snowflake-Labs/terraform-provider-snowflake/pkg/sdk"
)

func TestParseKeySetStatement(t *testing.T) {
	cases := []struct {
		name      string
		statement string
		wantUser  string
		wantSlot  int
		wantOK    bool
	}{
		{
			// Verbatim shape from ACCOUNT_USAGE on a live account, after the
			// projection redacts the key material.
			"alter user sets the primary key",
			"ALTER USER tas50 SET RSA_PUBLIC_KEY = '<redacted>';",
			"TAS50", 1, true,
		},
		{
			// The trap: RSA_PUBLIC_KEY_2 contains RSA_PUBLIC_KEY as a prefix,
			// so a substring test would record this as a primary-slot rotation
			// and report the primary key as newer than it really is.
			"alter user sets the secondary key",
			"ALTER USER svc_etl SET RSA_PUBLIC_KEY_2 = '<redacted>';",
			"SVC_ETL", 2, true,
		},
		{
			"create user with a key",
			"CREATE USER bot_1 PASSWORD = '<redacted>' RSA_PUBLIC_KEY = '<redacted>'",
			"BOT_1", 1, true,
		},
		{
			"if not exists is skipped over",
			"CREATE USER IF NOT EXISTS bot_2 RSA_PUBLIC_KEY='<redacted>'",
			"BOT_2", 1, true,
		},
		{
			"if exists is skipped over",
			"ALTER USER IF EXISTS bot_3 SET RSA_PUBLIC_KEY='<redacted>'",
			"BOT_3", 1, true,
		},
		{
			"quoted identifier",
			`ALTER USER "Mixed_Case" SET RSA_PUBLIC_KEY = '<redacted>'`,
			"MIXED_CASE", 1, true,
		},
		{
			"lower case statement",
			"alter user tas50 set rsa_public_key = '<redacted>'",
			"TAS50", 1, true,
		},
		{
			// Removing a key is not installing one. Counting it would report a
			// withdrawn credential as freshly rotated.
			"unset is not a set",
			"ALTER USER tas50 UNSET RSA_PUBLIC_KEY",
			"", 0, false,
		},
		{
			"unset of the second slot is not a set",
			"ALTER USER tas50 UNSET RSA_PUBLIC_KEY_2",
			"", 0, false,
		},
		{
			// Targets the current user, who is not named; attributing it to
			// anyone would be a guess.
			"statement with no user name",
			"ALTER USER SET RSA_PUBLIC_KEY = '<redacted>'",
			"", 0, false,
		},
		{
			"unrelated alter user",
			"ALTER USER tas50 SET NETWORK_POLICY = MQL_VERIFY_POLICY;",
			"", 0, false,
		},
		{"empty", "", "", 0, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseKeySetStatement(tc.statement)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if got.user != tc.wantUser || got.slot != tc.wantSlot {
				t.Errorf("got user=%q slot=%d, want user=%q slot=%d",
					got.user, got.slot, tc.wantUser, tc.wantSlot)
			}
		})
	}
}

func TestFoldKeySetRows(t *testing.T) {
	at := func(day int) time.Time {
		return time.Date(2026, 8, day, 12, 0, 0, 0, time.UTC)
	}

	t.Run("keeps the most recent rotation per slot", func(t *testing.T) {
		// Rows arrive oldest first, so the later statement must win. Keeping
		// the earlier one would report a rotated key as overdue.
		got := foldKeySetRows([]keySetRow{
			{at(1), "ALTER USER tas50 SET RSA_PUBLIC_KEY = '<redacted>'"},
			{at(11), "ALTER USER tas50 SET RSA_PUBLIC_KEY = '<redacted>'"},
		})
		entry := got["TAS50"]
		if entry[0] == nil || !entry[0].Equal(at(11)) {
			t.Errorf("primary slot = %v, want %v", entry[0], at(11))
		}
		if entry[1] != nil {
			t.Errorf("secondary slot = %v, want nil", entry[1])
		}
	})

	t.Run("tracks the two slots independently", func(t *testing.T) {
		got := foldKeySetRows([]keySetRow{
			{at(1), "ALTER USER svc SET RSA_PUBLIC_KEY = '<redacted>'"},
			{at(9), "ALTER USER svc SET RSA_PUBLIC_KEY_2 = '<redacted>'"},
		})
		entry := got["SVC"]
		if entry[0] == nil || !entry[0].Equal(at(1)) {
			t.Errorf("primary slot = %v, want %v", entry[0], at(1))
		}
		if entry[1] == nil || !entry[1].Equal(at(9)) {
			t.Errorf("secondary slot = %v, want %v", entry[1], at(9))
		}
	})

	t.Run("separates users", func(t *testing.T) {
		got := foldKeySetRows([]keySetRow{
			{at(1), "ALTER USER a SET RSA_PUBLIC_KEY = '<redacted>'"},
			{at(2), "ALTER USER b SET RSA_PUBLIC_KEY = '<redacted>'"},
		})
		if len(got) != 2 {
			t.Fatalf("got %d users, want 2", len(got))
		}
		if got["A"][0].Equal(*got["B"][0]) {
			t.Error("two users must not share a timestamp")
		}
	})

	t.Run("ignores statements that set no key", func(t *testing.T) {
		got := foldKeySetRows([]keySetRow{
			{at(1), "ALTER USER tas50 SET NETWORK_POLICY = P"},
			{at(2), "ALTER USER tas50 UNSET RSA_PUBLIC_KEY"},
		})
		if len(got) != 0 {
			t.Errorf("got %v, want no entries", got)
		}
	})

	t.Run("no rows yields no entries, never a zero time", func(t *testing.T) {
		// A zero time would date every key to year one and read as long
		// overdue for rotation.
		got := foldKeySetRows(nil)
		if len(got) != 0 {
			t.Errorf("got %v, want empty", got)
		}
	})
}

func TestParseDescribedLastSet(t *testing.T) {
	cases := []struct {
		name   string
		value  string
		want   time.Time
		wantOK bool
	}{
		{
			// Synthetic: the zone-less form Snowflake documents for DESCRIBE
			// USER *_LAST_SET_TIME values, read as UTC.
			"documented zone-less form",
			"2020-10-08 01:33:13.43",
			time.Date(2020, 10, 8, 1, 33, 13, 430000000, time.UTC), true,
		},
		{
			// Synthetic: the SHOW form with an offset, in case DESCRIBE renders
			// one; the offset must be honoured, not dropped.
			"form with a zone offset",
			"2026-08-11 13:04:05.123 -0700",
			time.Date(2026, 8, 11, 20, 4, 5, 123000000, time.UTC), true,
		},
		{
			// Synthetic: Snowflake's documented "set before the time was
			// recorded" sentinel. Reporting it would date the key to 1969.
			"low sentinel is no date",
			"1969-12-31 23:59:59.999",
			time.Time{}, false,
		},
		{
			// Synthetic: the documented high sentinel.
			"high sentinel is no date",
			"292278994-08-17 07:12:55.807",
			time.Time{}, false,
		},
		{"empty", "", time.Time{}, false},
		{"garbage", "yesterday", time.Time{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseDescribedLastSet(tc.value)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (got %v)", ok, tc.wantOK, got)
			}
			if ok && !got.Equal(tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDescribedKeySetAt(t *testing.T) {
	primary := time.Date(2024, 3, 1, 9, 30, 0, 0, time.UTC)
	secondary := time.Date(2026, 7, 2, 10, 0, 0, 0, time.UTC)

	t.Run("reads each slot's own set time", func(t *testing.T) {
		// Synthetic: a primary key set over a year ago, which the one-year
		// query history no longer covers, and a recent secondary key.
		d := &sdk.UserDetails{
			RsaPublicKey: "MIIB...", RsaPublicKeyFp: "SHA256:a=",
			RsaPublicKeyLastSetTime: "2024-03-01 09:30:00.000",
			RsaPublicKey2:           "MIIB...", RsaPublicKey2Fp: "SHA256:b=",
			RsaPublicKey2LastSetTime: "2026-07-02 10:00:00.000",
		}
		got, decided := describedKeySetAt(d, 1)
		if !decided || got == nil || !got.Equal(primary) {
			t.Errorf("slot 1 = %v (decided %v), want %v", got, decided, primary)
		}
		got, decided = describedKeySetAt(d, 2)
		if !decided || got == nil || !got.Equal(secondary) {
			t.Errorf("slot 2 = %v (decided %v), want %v", got, decided, secondary)
		}
	})

	t.Run("empty slot is decided as null", func(t *testing.T) {
		// Synthetic: no key in the second slot. The history may still hold a
		// statement that set one and was later undone; that must not win.
		d := &sdk.UserDetails{RsaPublicKey: "MIIB...", RsaPublicKeyLastSetTime: "2024-03-01 09:30:00.000"}
		got, decided := describedKeySetAt(d, 2)
		if !decided || got != nil {
			t.Errorf("got %v (decided %v), want nil, decided", got, decided)
		}
	})

	t.Run("key without a recorded time falls back to history", func(t *testing.T) {
		// Synthetic: a key installed before Snowflake recorded the time.
		d := &sdk.UserDetails{RsaPublicKey: "MIIB...", RsaPublicKeyFp: "SHA256:a="}
		if got, decided := describedKeySetAt(d, 1); decided {
			t.Errorf("got %v decided, want fallback", got)
		}
		d.RsaPublicKeyLastSetTime = "1969-12-31 23:59:59.999"
		if got, decided := describedKeySetAt(d, 1); decided {
			t.Errorf("sentinel: got %v decided, want fallback", got)
		}
	})

	t.Run("no description falls back to history", func(t *testing.T) {
		// Synthetic: DESCRIBE USER was refused.
		if got, decided := describedKeySetAt(nil, 1); decided {
			t.Errorf("got %v decided, want fallback", got)
		}
	})
}
