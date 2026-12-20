// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The DomRobot API is served over XML-RPC and JSON-RPC from the same
// backend, and its JSON is loose about scalar types: ids and counters can
// arrive as numbers or as numeric strings, flags as booleans, 0/1, or
// "yes"/"no", and the tfa method as "0". These types accept every form, so a
// record decodes the same whichever form a method answers with.

// Int is an integer that may arrive as a JSON number or a numeric string.
type Int int64

func (i *Int) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	s := strings.Trim(string(b), `"`)
	if s == "" {
		return nil
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		*i = Int(v)
		return nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fmt.Errorf("cannot decode %s as an integer", string(b))
	}
	*i = Int(f)
	return nil
}

// String is a string that may arrive as a JSON string or a number.
type String string

func (s *String) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	if b[0] == '"' {
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		*s = String(v)
		return nil
	}
	*s = String(b)
	return nil
}

// Bool is a flag that may arrive as a JSON boolean, a number (0/1), or a
// string ("0", "1", "true", "false", "yes", "no"). Valid is false when the
// field was absent or null, so an unset flag reads as null, not false.
type Bool struct {
	Value bool
	Valid bool
}

func (v *Bool) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	s := strings.ToLower(strings.Trim(string(b), `"`))
	switch s {
	case "true", "1", "yes":
		*v = Bool{Value: true, Valid: true}
	case "false", "0", "no":
		*v = Bool{Value: false, Valid: true}
	case "":
		return nil
	default:
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			*v = Bool{Value: f != 0, Valid: true}
			return nil
		}
		return fmt.Errorf("cannot decode %s as a boolean", string(b))
	}
	return nil
}

// Ptr returns the flag as a pointer, nil when it was not set.
func (v Bool) Ptr() *bool {
	if !v.Valid {
		return nil
	}
	b := v.Value
	return &b
}

// timeLayouts are the forms of the DomRobot dateTime type ("Date in ISO 8601
// format"), with and without a zone, and the bare date.
var timeLayouts = []string{
	time.RFC3339Nano,
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05",
	"2006-01-02T15:04:05.000Z0700",
	"2006-01-02T15:04:05Z0700",
	"2006-01-02",
}

// ParseTime parses a DomRobot dateTime. It returns nil for an empty or
// unparseable value and for the zero date some records carry, so an unset
// date reads as null, not year 1.
func ParseTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "0000-00-00") {
		return nil
	}
	for _, layout := range timeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			if t.IsZero() {
				return nil
			}
			return &t
		}
	}
	return nil
}
