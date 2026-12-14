// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	logme "github.com/stackitcloud/stackit-sdk-go/services/logme/v2api"
	postgresflex "github.com/stackitcloud/stackit-sdk-go/services/postgresflex/v2api"
	secretsmanager "github.com/stackitcloud/stackit-sdk-go/services/secretsmanager/v1api"
)

func TestPostgresParameterArgs(t *testing.T) {
	decode := func(payload string) *postgresflex.PostgresDatabaseParameter {
		var p postgresflex.PostgresDatabaseParameter
		if err := json.Unmarshal([]byte(payload), &p); err != nil {
			t.Fatalf("decoding parameter: %v", err)
		}
		return &p
	}
	// Synthetic: a changed setting awaiting restart, shaped after the SDK's
	// PostgresDatabaseParameter model; no live account was checked.
	args := postgresParameterArgs("inst-1", decode(`{"name":"log_connections","value":"on","defaultValue":"off",`+
		`"resetValue":"off","pendingRestart":true,"context":"superuser-backend","dataType":"bool","edit":false}`))
	if args["value"].Value != "on" || args["defaultValue"].Value != "off" || args["context"].Value != "superuser-backend" {
		t.Fatalf("value/defaultValue/context = %v/%v/%v", args["value"].Value, args["defaultValue"].Value, args["context"].Value)
	}
	if args["pendingRestart"].Value != true {
		t.Fatalf("pendingRestart = %v, want true", args["pendingRestart"].Value)
	}
	if args["editable"].Value != false {
		t.Fatalf("editable = %v, want false (a reported false, not null)", args["editable"].Value)
	}

	// Synthetic: a parameter that reports no value and no restart flag.
	args = postgresParameterArgs("inst-1", decode(`{"name":"shared_preload_libraries"}`))
	if args["value"].Value != nil || args["pendingRestart"].Value != nil || args["editable"].Value != nil {
		t.Fatalf("value/pendingRestart/editable = %v/%v/%v, want null", args["value"].Value, args["pendingRestart"].Value, args["editable"].Value)
	}

	if postgresParameterArgs("inst-2", decode(`{"name":"log_connections"}`))["__id"].Value ==
		postgresParameterArgs("inst-1", decode(`{"name":"log_connections"}`))["__id"].Value {
		t.Fatal("one parameter on two instances shares a cache key")
	}
}

// TestLogMeInstanceArgs pins instanceStatus to the response's instanceStatus
// key, kept apart from the lifecycle `status` key that feeds `state`, and
// reads it null when the response omits it.
func TestLogMeInstanceArgs(t *testing.T) {
	decode := func(payload string) *logme.Instance {
		var inst logme.Instance
		if err := json.Unmarshal([]byte(payload), &inst); err != nil {
			t.Fatalf("decoding instance: %v", err)
		}
		return &inst
	}
	base := `"instanceId":"i1","name":"logs","cfGuid":"cf-1","cfOrganizationGuid":"o","cfSpaceGuid":"s","dashboardUrl":"","imageUrl":"","offeringName":"logme2","offeringVersion":"2","planId":"p","planName":"stackit-logme2-1.2.50-single","parameters":{},"lastOperation":{"type":"create","state":"succeeded","description":""}`

	// Synthetic: the two status keys disagree, so a mapper reading the wrong
	// one fails; no target was scanned for this change.
	args := logMeInstanceArgs("eu01", decode(`{`+base+`,"status":"active","instanceStatus":"deploying"}`))
	if got := args["instanceStatus"].Value; got != "deploying" {
		t.Fatalf("instanceStatus = %v, want deploying", got)
	}
	if got := args["state"].Value; got != "active" {
		t.Fatalf("state = %v, want active", got)
	}
	if got := args["status"].Value; got != "succeeded" {
		t.Fatalf("status = %v, want succeeded", got)
	}

	// Synthetic: a response without instanceStatus, as returned before the
	// field was added to the API.
	args = logMeInstanceArgs("eu01", decode(`{`+base+`}`))
	if args["instanceStatus"].Value != nil {
		t.Fatalf("instanceStatus = %v, want null when the response omits it", args["instanceStatus"].Value)
	}
}

func TestSecretsManagerInstanceUpdateTimes(t *testing.T) {
	// Synthetic: instance records after the SDK's Instance model; no live account was checked.
	runtime, _ := fakeRuntime(t, nil)
	decode := func(payload string) *secretsmanager.Instance {
		var inst secretsmanager.Instance
		if err := json.Unmarshal([]byte(payload), &inst); err != nil {
			t.Fatalf("decoding instance: %v", err)
		}
		return &inst
	}
	res, err := buildSecretsManagerInstance(runtime, decode(`{"id":"sm-1","name":"vault","secretsEngine":"kv","apiUrl":"https://sm.example.com",`+
		`"state":"active","secretCount":3,"creationStartDate":"2025-01-02T03:04:05Z","creationFinishedDate":"2025-01-02T03:06:00Z",`+
		`"updateStartDate":"2025-06-07T08:09:10Z","updateFinishedDate":"2025-06-07T08:10:00Z"}`))
	if err != nil {
		t.Fatal(err)
	}
	inst := res.(*mqlStackitSecretsManagerInstance)
	if inst.UpdateStartedAt.Data == nil || !inst.UpdateStartedAt.Data.Equal(time.Date(2025, 6, 7, 8, 9, 10, 0, time.UTC)) {
		t.Fatalf("updateStartedAt = %v", inst.UpdateStartedAt.Data)
	}
	if inst.UpdateFinishedAt.Data == nil || !inst.UpdateFinishedAt.Data.Equal(time.Date(2025, 6, 7, 8, 10, 0, 0, time.UTC)) {
		t.Fatalf("updateFinishedAt = %v", inst.UpdateFinishedAt.Data)
	}

	// Synthetic: a vault never updated since creation omits both dates.
	res, err = buildSecretsManagerInstance(runtime, decode(`{"id":"sm-2","name":"fresh","secretsEngine":"kv","apiUrl":"https://sm.example.com",`+
		`"state":"active","secretCount":0,"creationStartDate":"2025-01-02T03:04:05Z"}`))
	if err != nil {
		t.Fatal(err)
	}
	if d := res.(*mqlStackitSecretsManagerInstance).UpdateStartedAt.Data; d != nil {
		t.Fatalf("absent updateStartDate should read null, got %v", d)
	}
}
