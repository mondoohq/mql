// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"reflect"
	"testing"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
)

func TestAgentHealthIssueArgs(t *testing.T) {
	// Synthetic: an issue whose remediation steps arrive out of order, field
	// names from the SDK's AgentHealthIssueData; no target showed this.
	d := decodeAs[datadogV2.AgentHealthIssueData](t, `{
		"id": "issue-1", "type": "agent_health_issues",
		"attributes": {
			"issue_name": "check_failure", "issue_type": "integration", "title": "Check failing",
			"resource_id": "host-1", "resource_kind": "host", "severity": "high", "state": "open",
			"first_seen_at": "2026-01-02T03:04:05Z",
			"remediation": {"summary": "Fix the config", "steps": [{"order": 2, "text": "restart"}, {"order": 1, "text": "edit conf.yaml"}]}
		}
	}`)
	args := agentHealthIssueArgs(d)
	for field, want := range map[string]any{
		"severity":           "high",
		"state":              "open",
		"resourceKind":       "host",
		"resourceId":         "host-1",
		"remediationSummary": "Fix the config",
	} {
		if got := args[field].Value; got != want {
			t.Errorf("expected %s %v, got %v", field, want, got)
		}
	}
	if got := args["remediationSteps"].Value.([]any); !reflect.DeepEqual(got, []any{"edit conf.yaml", "restart"}) {
		t.Fatalf("expected steps in stated order, got %v", got)
	}
}

func TestAgentHealthRemediationStepsAbsent(t *testing.T) {
	if got := agentHealthRemediationSteps(nil); len(got) != 0 {
		t.Fatalf("expected no steps, got %v", got)
	}
}
