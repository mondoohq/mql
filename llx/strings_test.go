// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package llx

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/types"
)

func TestTimeToDurationString(t *testing.T) {
	const mins = 60
	const hours = 60 * mins
	const days = 24 * hours

	for seconds, want := range map[int64]string{
		0:                           "0 seconds",
		42:                          "42 seconds",
		5*mins + 3:                  "5 minutes 3 seconds",
		4*days + 13*hours + 42*mins: "4 days 13 hours 42 minutes",
		2 * days:                    "2 days",
		-42:                         "-42 seconds",
		-(48*mins + 24):             "-48 minutes -24 seconds",
		// The Baltimore CyberTrust Root expired on 2025-05-12, and its
		// expiresIn read "-48 minutes -24 seconds" 508 days later.
		-(508*days + 48*mins + 24): "-508 days -48 minutes -24 seconds",
		-(3*days + 2*hours):        "-3 days -2 hours",
		-days:                      "-1 days",
	} {
		assert.Equal(t, want, TimeToDurationString(DurationToTime(seconds)), "%d seconds", seconds)
	}
}

func TestStringifyValue_time(t *testing.T) {
	// Measured: ubuntu:tenacious (Ubuntu 27.04 daily, 2026-12-10) records its
	// image config "created" as 1970-01-01T00:00:00Z, and docker.image
	// createdAt printed "719528 days".
	epoch := time.Unix(0, 0).UTC()
	assert.Equal(t, "1970-01-01 00:00:00 +0000 UTC", StringifyValue(&epoch, types.Time))

	// Synthetic: a duration, such as time.now - x, still prints as one.
	dur := DurationToTime(2*24*60*60 + 5)
	assert.Equal(t, "2 days 5 seconds", StringifyValue(&dur, types.Time))

	never := NeverFutureTime
	assert.Equal(t, "Never", StringifyValue(&never, types.Time))
}
