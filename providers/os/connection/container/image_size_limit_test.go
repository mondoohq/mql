// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package container

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// All cases are synthetic.
func TestImageSizeLimit(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    int64
		wantErr bool
	}{
		{name: "unset means no limit", value: "", want: 0},
		{name: "only whitespace means no limit", value: "  ", want: 0},
		{name: "byte count", value: "1073741824", want: 1073741824},
		{name: "whitespace around the value", value: " 4096\n", want: 4096},
		{name: "zero", value: "0", wantErr: true},
		{name: "negative", value: "-1", wantErr: true},
		{name: "unit suffix", value: "10Gi", wantErr: true},
		{name: "not a number", value: "none", wantErr: true},
		{name: "fraction", value: "1.5", wantErr: true},
		{name: "larger than int64", value: "9223372036854775808", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(imageSizeLimitEnv, tt.value)
			got, err := imageSizeLimit()
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), imageSizeLimitEnv)
				assert.Contains(t, err.Error(), tt.value)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// All cases are synthetic.
func TestLimitImageSize(t *testing.T) {
	const data = "0123456789"
	stream := func() io.ReadCloser { return io.NopCloser(strings.NewReader(data)) }

	t.Run("no limit returns the stream itself", func(t *testing.T) {
		r := &closeRecorder{Reader: strings.NewReader(data)}
		assert.Same(t, r, limitImageSize(r, 0))
	})

	t.Run("under the limit", func(t *testing.T) {
		got, err := io.ReadAll(limitImageSize(stream(), int64(len(data))+1))
		require.NoError(t, err)
		assert.Equal(t, data, string(got))
	})

	t.Run("exactly the limit", func(t *testing.T) {
		got, err := io.ReadAll(limitImageSize(stream(), int64(len(data))))
		require.NoError(t, err)
		assert.Equal(t, data, string(got))
	})

	t.Run("one byte over the limit", func(t *testing.T) {
		_, err := io.ReadAll(limitImageSize(stream(), int64(len(data))-1))
		require.ErrorIs(t, err, ErrImageTooLarge)
		assert.Contains(t, err.Error(), "larger than 9 bytes")
		assert.Contains(t, err.Error(), imageSizeLimitEnv)
	})

	t.Run("over the limit across several reads", func(t *testing.T) {
		r := limitImageSize(io.NopCloser(iotest.OneByteReader(strings.NewReader(data))), 4)
		got, err := io.ReadAll(r)
		require.ErrorIs(t, err, ErrImageTooLarge)
		assert.Len(t, got, 5, "the read that crosses the limit is the last one")
	})

	t.Run("an error of the stream is passed on", func(t *testing.T) {
		broken := errors.New("connection reset")
		_, err := io.ReadAll(limitImageSize(io.NopCloser(iotest.ErrReader(broken)), 100))
		require.ErrorIs(t, err, broken)
		assert.NotErrorIs(t, err, ErrImageTooLarge)
	})

	t.Run("close closes the stream", func(t *testing.T) {
		c := &closeRecorder{Reader: strings.NewReader(data)}
		require.NoError(t, limitImageSize(c, 100).Close())
		assert.True(t, c.closed)
	})
}

type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}
