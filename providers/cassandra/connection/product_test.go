// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"testing"
)

type requestError struct{ code int }

func (e requestError) Code() int       { return e.code }
func (e requestError) Message() string { return "synthetic" }
func (e requestError) Error() string   { return "synthetic" }

func TestScyllaFromProbe(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		isScylla bool
		wantErr  bool
	}{
		{"table exists", nil, true, false},
		{"no such table", requestError{0x2200}, false, false},
		{"wrapped", fmt.Errorf("probe: %w", requestError{0x2200}), false, false},
		{"unknown table refused", requestError{0x2100}, false, false},
		{"server error", requestError{0x0000}, false, false},
		{"overloaded", requestError{0x1001}, false, true},
		{"read timeout", requestError{0x1200}, false, true},
		{"connection lost", errors.New("gocql: connection closed"), false, true},
	} {
		got, err := scyllaFromProbe(tc.err)
		if got != tc.isScylla || (err != nil) != tc.wantErr {
			t.Errorf("%s: got %v, %v", tc.name, got, err)
		}
	}
}
