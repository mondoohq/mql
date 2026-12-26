// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"
)

// Synthetic: every case in this file is invented; no target was read.

// TestPageWalkerNext covers the guard around CircleCI's next_page_token walk.
// An endpoint that re-issues a token it already handed out makes a naive loop
// append the same page forever, so the failure mode is an out-of-memory scan
// rather than a wrong answer. Each case drives a fresh zero-value walker,
// which also proves the seen map is created lazily.
func TestPageWalkerNext(t *testing.T) {
	type step struct {
		token    string
		wantNext string
		wantDone bool
		wantErr  bool
	}

	cases := []struct {
		name  string
		steps []step
	}{
		{
			name:  "empty token ends the walk",
			steps: []step{{token: "", wantNext: "", wantDone: true}},
		},
		{
			name: "a fresh token advances",
			steps: []step{
				{token: "page-a", wantNext: "page-a"},
				{token: "page-b", wantNext: "page-b"},
				{token: "", wantNext: "", wantDone: true},
			},
		},
		{
			name: "the same token twice is a fault",
			steps: []step{
				{token: "page-a", wantNext: "page-a"},
				{token: "page-a", wantErr: true},
			},
		},
		{
			name: "an A to B to A cycle errors on the repeat",
			steps: []step{
				{token: "page-a", wantNext: "page-a"},
				{token: "page-b", wantNext: "page-b"},
				{token: "page-a", wantErr: true},
			},
		},
		{
			name: "an empty token after a real page still ends cleanly",
			steps: []step{
				{token: "page-a", wantNext: "page-a"},
				{token: "", wantNext: "", wantDone: true},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// zero value on purpose: the seen map is lazily created
			var w pageWalker
			for i, s := range tc.steps {
				next, done, err := w.next(s.token)
				if s.wantErr {
					if err == nil {
						t.Fatalf("step %d (%q): expected an error, got next=%q done=%v", i, s.token, next, done)
					}
					if done {
						t.Fatalf("step %d (%q): an error must not report done", i, s.token)
					}
					continue
				}
				if err != nil {
					t.Fatalf("step %d (%q): unexpected error: %v", i, s.token, err)
				}
				if next != s.wantNext {
					t.Fatalf("step %d (%q): expected next %q, got %q", i, s.token, s.wantNext, next)
				}
				if done != s.wantDone {
					t.Fatalf("step %d (%q): expected done %v, got %v", i, s.token, s.wantDone, done)
				}
			}
		})
	}
}

// TestPageWalkerZeroValueIsUsable states the lazy-map property on its own,
// since every caller declares the walker with var and never initializes it.
func TestPageWalkerZeroValueIsUsable(t *testing.T) {
	var w pageWalker
	if w.seen != nil {
		t.Fatalf("expected a nil seen map on the zero value, got %v", w.seen)
	}
	next, done, err := w.next("page-a")
	if err != nil || done || next != "page-a" {
		t.Fatalf("zero-value walker: got next=%q done=%v err=%v", next, done, err)
	}
	if w.seen == nil {
		t.Fatal("expected the seen map to be created on first use")
	}
}

// TestParseCircleciTime pins the timestamp parser. The important half is the
// failure path: returning the zero time instead of nil would report 1 January
// year 1 as a real creation date.
func TestParseCircleciTime(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string // RFC3339 the result must equal; "" means nil
	}{
		{"rfc3339 utc", "2026-01-02T03:04:05Z", "2026-01-02T03:04:05Z"},
		{"rfc3339 with fractional seconds", "2026-01-02T03:04:05.123Z", "2026-01-02T03:04:05.123Z"},
		{"rfc3339 with a non-zulu offset", "2026-01-02T03:04:05+02:00", "2026-01-02T01:04:05Z"},
		{"rfc3339 with a negative offset", "2026-01-02T03:04:05-05:00", "2026-01-02T08:04:05Z"},
		{"empty means the api reported no timestamp", "", ""},
		{"date only is not rfc3339", "2026-01-02", ""},
		{"garbage", "not-a-timestamp", ""},
		{"whitespace", "   ", ""},
		{"unix seconds are not accepted", "1767322745", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseCircleciTime(tc.input)

			if tc.want == "" {
				if got != nil {
					t.Fatalf("expected nil, got %v", *got)
				}
				return
			}

			if got == nil {
				t.Fatalf("expected %s, got nil", tc.want)
			}
			// a zero time would be a silent 1 January year 1
			if got.IsZero() {
				t.Fatalf("expected %s, got the zero time", tc.want)
			}
			want, err := time.Parse(time.RFC3339, tc.want)
			if err != nil {
				t.Fatalf("bad test expectation %q: %v", tc.want, err)
			}
			if !got.Equal(want) {
				t.Fatalf("expected %s, got %s", want, *got)
			}
		})
	}
}
