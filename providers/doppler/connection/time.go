// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Time decodes a Doppler timestamp. The API sends RFC 3339 strings and null
// for an unset time; null and an empty string decode to an unset Time rather
// than to the zero year. A value that is not an RFC 3339 timestamp fails the
// decode, which the client reports as malformed data.
type Time struct {
	t *time.Time
}

func (t *Time) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" || s == "" || s == `""` {
		t.t = nil
		return nil
	}
	var str string
	if err := json.Unmarshal(b, &str); err != nil {
		return err
	}
	parsed, err := time.Parse(time.RFC3339Nano, str)
	if err != nil {
		return fmt.Errorf("parse timestamp %q: %w", str, err)
	}
	t.t = &parsed
	return nil
}

// Ptr returns the decoded time, or nil when it was unset.
func (t Time) Ptr() *time.Time {
	return t.t
}
