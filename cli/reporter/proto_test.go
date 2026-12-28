// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package reporter

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

// Synthetic: names in another encoding than UTF-8; no target showed this.
func TestReportToJSON_InvalidUTF8(t *testing.T) {
	r := &Report{
		Assets: map[string]*Asset{
			"a": {Mrn: "a", Name: "caf\xe9", Labels: map[string]string{"k\xe9": "1", "k\xe8": "1"}},
			"b": {Mrn: "b", Name: "café"},
		},
		Data: map[string]*DataValues{"a": {Values: map[string]*DataValue{"q": {Content: structpb.NewListValue(&structpb.ListValue{
			Values: []*structpb.Value{structpb.NewStringValue("x\xff"), structpb.NewNumberValue(1)},
		})}}}},
		Errors: map[string]string{"b": "bad \xff"},
	}
	b, err := r.ToJSON()
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"assets": {
			"a": {"mrn": "a", "name": "caf\ufffd", "labels": {"k\ufffd": "1", "k\ufffd\ufffd": "1"}},
			"b": {"mrn": "b", "name": "café"}
		},
		"data": {"a": {"values": {"q": {"content": ["x\ufffd", 1]}}}},
		"errors": {"b": "bad \ufffd"}
	}`, string(b))
	assert.Equal(t, "caf\xe9", r.Assets["a"].Name, "the report itself does not change")
}
