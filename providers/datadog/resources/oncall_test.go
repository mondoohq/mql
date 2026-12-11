// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"testing"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
)

func TestListEscalationPoliciesCollectsSteps(t *testing.T) {
	// Synthetic: two pages of one policy each, every policy with one step
	// that arrives only as an included record; no target showed this.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("include"); got != "steps" {
			t.Errorf("expected include=steps, got %q", got)
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page[number]"))
		if page > 1 {
			fmt.Fprint(w, `{"data":[],"meta":{"page":{"total":2}}}`)
			return
		}
		fmt.Fprintf(w, `{"data":[{"id":"pol-%[1]d","type":"policies","attributes":{"name":"p%[1]d","retries":1},
			"relationships":{"steps":{"data":[{"id":"step-%[1]d","type":"steps"}]}}}],
			"included":[{"id":"step-%[1]d","type":"steps","attributes":{"escalate_after_seconds":600,"assignment":"round-robin"}}],
			"meta":{"page":{"total":2}}}`, page)
	}))
	defer srv.Close()

	client, ctx := testApiClient(t, srv)
	policies, steps, _, err := listEscalationPolicies(ctx, datadogV2.NewOnCallApi(client))
	if err != nil {
		t.Fatal(err)
	}
	if len(policies) != 2 {
		t.Fatalf("expected 2 policies, got %d", len(policies))
	}
	if _, ok := steps["step-1"]; !ok || len(steps) != 2 {
		t.Fatalf("expected the steps of both pages, got %v", reflect.ValueOf(steps).MapKeys())
	}
	stepIds, _ := escalationPolicyRefs(policies[1])
	if !reflect.DeepEqual(stepIds, []string{"step-1"}) {
		t.Fatalf("unexpected step ids %v", stepIds)
	}
	args := escalationStepArgs(steps["step-0"], nil)
	if got := args["assignment"].Value; got != "round-robin" {
		t.Fatalf("unexpected assignment %v", got)
	}
	if got := args["escalateAfterSeconds"].Value; got != int64(600) {
		t.Fatalf("unexpected escalateAfterSeconds %v", got)
	}
}

func TestEscalationStepTargets(t *testing.T) {
	// Synthetic: a step paging one of each target kind, field names from the
	// SDK's EscalationPolicyStep; no target showed this.
	s := decodeAs[datadogV2.EscalationPolicyStep](t, `{"id":"step-1","type":"steps","relationships":{"targets":{"data":[
		{"id":"user-1","type":"users"},
		{"id":"team-1","type":"teams"},
		{"id":"sched-1","type":"schedules"},
		{"id":"sched-2","type":"schedule_target"}
	]}}}`)
	users, teams, schedules := escalationStepTargets(s)
	if !reflect.DeepEqual(users, []string{"user-1"}) {
		t.Fatalf("unexpected users %v", users)
	}
	if !reflect.DeepEqual(teams, []string{"team-1"}) {
		t.Fatalf("unexpected teams %v", teams)
	}
	if !reflect.DeepEqual(schedules, []string{"sched-1", "sched-2"}) {
		t.Fatalf("unexpected schedules %v", schedules)
	}
}

func TestEscalationPolicyArgsAbsentValuesAreNull(t *testing.T) {
	// Synthetic: a policy with only a name.
	p := decodeAs[datadogV2.EscalationPolicyListItem](t, `{"id":"pol-x","type":"policies","attributes":{"name":"bare"}}`)
	args := escalationPolicyArgs(p)
	for _, field := range []string{"retries", "resolvePageOnPolicyEnd"} {
		if v := args[field].Value; v != nil {
			t.Errorf("expected %s to be null, got %v", field, v)
		}
	}
	stepIds, teamIds := escalationPolicyRefs(p)
	if len(stepIds) != 0 || len(teamIds) != 0 {
		t.Fatalf("expected no refs, got %v %v", stepIds, teamIds)
	}
}
