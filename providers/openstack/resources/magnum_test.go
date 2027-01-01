// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLabelBool(t *testing.T) {
	// Synthetic: label values built for each reading; no target showed this.
	labels := map[string]string{
		"lower":    "true",
		"off":      "false",
		"title":    "True",
		"padded":   " FALSE ",
		"empty":    "",
		"number":   "1",
		"word":     "yes",
		"sentence": "true,false",
	}

	for key, want := range map[string]bool{"lower": true, "off": false, "title": true, "padded": false} {
		got := labelBool(labels, key)
		if assert.NotNil(t, got, key) {
			assert.Equal(t, want, *got, key)
		}
	}

	// An absent label and a value that is not a boolean are unknown, never a
	// default of true or false.
	for _, key := range []string{"absent", "empty", "number", "word", "sentence"} {
		assert.Nil(t, labelBool(labels, key), key)
	}
	assert.Nil(t, labelBool(nil, "lower"))
}

func TestLabelList(t *testing.T) {
	// Synthetic: the comma-delimited format Magnum documents for
	// master_lb_allowed_cidrs; no target showed this.
	labels := map[string]string{
		"cidrs":  "192.168.0.0/16, 10.0.0.0/8",
		"single": "203.0.113.0/24",
		"ragged": ",10.0.0.0/8,, ",
		"empty":  "",
	}
	assert.Equal(t, []string{"192.168.0.0/16", "10.0.0.0/8"}, labelList(labels, "cidrs"))
	assert.Equal(t, []string{"203.0.113.0/24"}, labelList(labels, "single"))
	assert.Equal(t, []string{"10.0.0.0/8"}, labelList(labels, "ragged"))

	// An absent or empty label is an empty list, not nil and not [""].
	for _, key := range []string{"empty", "absent"} {
		got := labelList(labels, key)
		require.NotNil(t, got, key)
		assert.Empty(t, got, key)
	}
}
