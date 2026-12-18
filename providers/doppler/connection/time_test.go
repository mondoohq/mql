// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTimeUnmarshal(t *testing.T) {
	var v struct {
		T Time `json:"t"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{"t":"2019-11-19T07:19:00.476Z"}`), &v))
	require.NotNil(t, v.T.Ptr())
	assert.Equal(t, time.Date(2019, 11, 19, 7, 19, 0, 476000000, time.UTC), v.T.Ptr().UTC())

	// Synthetic: absent and empty timestamps decode to null, not year 1.
	for _, in := range []string{`{"t":null}`, `{"t":""}`, `{}`} {
		v.T = Time{}
		require.NoError(t, json.Unmarshal([]byte(in), &v), in)
		assert.Nil(t, v.T.Ptr(), in)
	}

	// Synthetic: a value that is not a timestamp fails the decode instead of
	// reading as null.
	assert.Error(t, json.Unmarshal([]byte(`{"t":"not a time"}`), &v))
	assert.Error(t, json.Unmarshal([]byte(`{"t":12}`), &v))
}
