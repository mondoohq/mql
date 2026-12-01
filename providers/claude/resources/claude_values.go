// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"

	"go.mondoo.com/mql/llx"
)

// minorUnits reads a monetary amount the API sends as an integer decimal
// string in the currency's minor unit ("2500" is $25.00). An empty string is
// an absent amount and reads as null: zero would claim a cap that blocks all
// spend, or a session that cost nothing.
func minorUnits(amount string) (*llx.RawData, error) {
	if amount == "" {
		return llx.NilData, nil
	}
	v, err := strconv.ParseInt(amount, 10, 64)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("parsing amount %q: %w", amount, err))
	}
	return llx.IntData(v), nil
}

// executionRoleArn reports the IAM role of an aws_role execution identity.
// Any other identity names no role, which reads as null rather than as an
// empty ARN.
func executionRoleArn(identityType, roleARN string) *llx.RawData {
	if identityType != "aws_role" || roleARN == "" {
		return llx.NilData
	}
	return llx.StringData(roleARN)
}

// supportedCapabilityKeys lists the keys of a capability object whose value
// reports `"supported": true`, sorted. The Models API keys a capability's
// options by name, for example effort levels or context management
// strategies, and adds options over time, so reading the keys from the raw
// object keeps a new option visible without an SDK update. The capability's
// own top-level `supported` flag is a boolean, not an option, and is skipped
// because it does not decode as an object.
func supportedCapabilityKeys(raw string) ([]any, error) {
	res := []any{}
	if raw == "" {
		return res, nil
	}

	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return nil, fmt.Errorf("parsing capability: %w", err)
	}

	keys := make([]string, 0, len(obj))
	for key, value := range obj {
		var option struct {
			Supported bool `json:"supported"`
		}
		if json.Unmarshal(value, &option) != nil {
			continue
		}
		if option.Supported {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)

	for _, key := range keys {
		res = append(res, key)
	}
	return res, nil
}
