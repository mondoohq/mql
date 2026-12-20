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

// Synthetic: the scalar forms the DomRobot API documents (int, boolean,
// tfaMethod "0", https://account.inwx.de/en/help/apidoc/f/ch03.html) and the
// string forms a JSON bridge of an XML-RPC backend can produce; no target
// showed these.
func TestIntDecode(t *testing.T) {
	var v struct {
		A Int  `json:"a"`
		B Int  `json:"b"`
		C *Int `json:"c"`
		D *Int `json:"d"`
		E Int  `json:"e"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{"a": 61140, "b": "110069", "c": null, "e": ""}`), &v))
	assert.Equal(t, Int(61140), v.A)
	assert.Equal(t, Int(110069), v.B)
	assert.Nil(t, v.C)
	assert.Nil(t, v.D, "absent is nil, not 0")
	assert.Equal(t, Int(0), v.E)

	var bad Int
	assert.Error(t, json.Unmarshal([]byte(`"abc"`), &bad))
}

func TestStringDecode(t *testing.T) {
	var v struct {
		A String `json:"a"`
		B String `json:"b"`
		C String `json:"c"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{"a": "0", "b": 12345, "c": null}`), &v))
	assert.Equal(t, String("0"), v.A)
	assert.Equal(t, String("12345"), v.B)
	assert.Equal(t, String(""), v.C)
}

func TestBoolDecode(t *testing.T) {
	cases := map[string]*bool{
		`true`:    ptr(true),
		`false`:   ptr(false),
		`1`:       ptr(true),
		`0`:       ptr(false),
		`"1"`:     ptr(true),
		`"0"`:     ptr(false),
		`"yes"`:   ptr(true),
		`"no"`:    ptr(false),
		`"true"`:  ptr(true),
		`"False"`: ptr(false),
		`null`:    nil,
		`""`:      nil,
	}
	for in, want := range cases {
		var v struct {
			B Bool `json:"b"`
		}
		require.NoError(t, json.Unmarshal([]byte(`{"b": `+in+`}`), &v), in)
		assert.Equal(t, want, v.B.Ptr(), in)
	}

	var absent struct {
		B Bool `json:"b"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{}`), &absent))
	assert.Nil(t, absent.B.Ptr(), "absent is null, not false")

	var bad Bool
	assert.Error(t, json.Unmarshal([]byte(`"maybe"`), &bad))
}

func ptr[T any](v T) *T { return &v }

func TestParseTime(t *testing.T) {
	cases := map[string]time.Time{
		"2024-05-23T14:25:10Z":      time.Date(2024, 5, 23, 14, 25, 10, 0, time.UTC),
		"2024-05-23T14:25:10+02:00": time.Date(2024, 5, 23, 12, 25, 10, 0, time.UTC),
		// The timestamp example of the datatypes chapter: '2004-05-23T14:25:10'.
		"2004-05-23T14:25:10": time.Date(2004, 5, 23, 14, 25, 10, 0, time.UTC),
		"2004-05-23 14:25:10": time.Date(2004, 5, 23, 14, 25, 10, 0, time.UTC),
		"2027-03-04":          time.Date(2027, 3, 4, 0, 0, 0, 0, time.UTC),
	}
	for in, want := range cases {
		got := ParseTime(in)
		require.NotNil(t, got, in)
		assert.True(t, want.Equal(*got), "%s: got %s", in, got)
	}

	for _, in := range []string{"", "  ", "0000-00-00 00:00:00", "0001-01-01T00:00:00Z", "yesterday"} {
		assert.Nil(t, ParseTime(in), in)
	}
}
