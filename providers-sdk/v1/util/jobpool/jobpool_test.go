// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package jobpool

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPoolReportsAPanicAsTheJobsError(t *testing.T) {
	var unset map[string]int
	pool := CreatePool([]*Job{
		NewJob(func() (JobResult, error) { unset["x"] = 1; return "never", nil }),
		NewJob(func() (JobResult, error) { return "ok", nil }),
	}, 2)
	pool.Run()

	assert.ErrorContains(t, pool.Jobs[0].Err, "nil map")
	assert.Nil(t, pool.Jobs[0].Result)
	assert.NoError(t, pool.Jobs[1].Err)
	assert.Equal(t, "ok", pool.Jobs[1].Result)
}
