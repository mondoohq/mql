// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package awspolicy

import (
	"encoding/json"
	"fmt"
)

type IamPolicyDocument struct {
	Version   string           `json:"Version,omitempty"`
	Id        string           `json:"Id,omitempty"`
	Statement policyStatements `json:"Statement,omitempty"`
}

type IamPolicyStatement struct {
	Sid          string           `json:"Sid,omitempty"`
	Effect       string           `json:"Effect,omitempty"`
	Action       statementSection `json:"Action,omitempty"`
	NotAction    statementSection `json:"NotAction,omitempty"`
	NotResource  statementSection `json:"NotResource,omitempty"`
	Principal    statementSection `json:"Principal,omitempty"`
	NotPrincipal statementSection `json:"NotPrincipal,omitempty"`
	Resource     statementSection `json:"Resource,omitempty"`
}

type policyStatements []IamPolicyStatement

type statementSection []string

// can be string or []string
func (v *statementSection) UnmarshalJSON(b []byte) error {
	var raw any
	err := json.Unmarshal(b, &raw)
	if err != nil {
		return err
	}

	var section []string
	switch v := raw.(type) {
	case string:
		section = []string{v}
	case []any:
		for _, item := range v {
			section = append(section, item.(string))
		}
	case map[string]any:
		for _, item := range v {
			m, err := json.Marshal(item)
			if err == nil {
				section = append(section, string(m))
			}
		}
	default:
		return fmt.Errorf("invalid %T value element, policy action and resource only support string or []string", v)
	}
	*v = section
	return nil
}

// can be single object or array
func (v *policyStatements) UnmarshalJSON(b []byte) error {
	var raw any
	err := json.Unmarshal(b, &raw)
	if err != nil {
		return err
	}

	statements := []IamPolicyStatement{}

	switch raw.(type) {
	case []any:
		err = json.Unmarshal(b, &statements)
		if err != nil {
			return err
		}
	case any:
		statement := IamPolicyStatement{}
		err = json.Unmarshal(b, &statement)
		if err != nil {
			return err
		}
		statements = append(statements, statement)
	}
	*v = statements
	return nil
}
