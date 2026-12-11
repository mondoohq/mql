// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/openai/openai-go/v4"
	"github.com/stretchr/testify/assert"
)

// Synthetic: shutdown_date shaped after openai-go v3.109.0 (model.go); no
// live model list was read.
func TestMapModelShutdownDate(t *testing.T) {
	announced := decodeJSON[openai.Model](t, `{"id":"gpt-4-0613","object":"model","created":1686588896,"owned_by":"openai","shutdown_date":"2026-06-30"}`)
	args := mapModel(announced)
	assert.Equal(t, time.Date(2026, 6, 30, 0, 0, 0, 0, time.UTC), timeValue(t, args, "shutdownDate").UTC())

	// a shutdown that has not been announced must not read as year 1
	for _, payload := range []string{
		`{"id":"gpt-5","object":"model","created":1754000000,"owned_by":"system","shutdown_date":null}`,
		`{"id":"gpt-5","object":"model","created":1754000000,"owned_by":"system"}`,
	} {
		args := mapModel(decodeJSON[openai.Model](t, payload))
		assertNullFields(t, args, "shutdownDate")
	}
}
