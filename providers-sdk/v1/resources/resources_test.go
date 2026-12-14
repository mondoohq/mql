// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsMissingUpstreamError(t *testing.T) {
	msg := MissingUpstreamError{}.Error()
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"the type":                  {MissingUpstreamError{}, true},
		"wrapped":                   {fmt.Errorf("vulnerability report: %w", MissingUpstreamError{}), true},
		"the message from a plugin": {errors.New(msg), true},
		"the message, prefixed":     {errors.New("rpc error: " + msg), true},
		"the message, padded":       {errors.New("\n" + msg + "\n"), true},
		"another error":             {errors.New("boom"), false},
		"part of the message":       {errors.New("To use this resource, you must authenticate with Mondoo Platform."), false},
		"nil":                       {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, IsMissingUpstreamError(tc.err))
		})
	}
}
