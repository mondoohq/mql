// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"go.mondoo.com/mql/llx"
)

func TestActionConnectionArgsAws(t *testing.T) {
	// Synthetic: an AWS connection reading its secrets from Secrets Manager,
	// field names from the SDK's GetActionConnectionResponse; no target
	// showed this.
	resp := decodeAs[datadogV2.GetActionConnectionResponse](t, `{"data":{
		"id": "conn-aws", "type": "action_connection",
		"attributes": {
			"name": "prod-aws",
			"tags": ["env:prod"],
			"integration": {"type": "AWS", "credentials": {"type": "AWSAssumeRole", "account_id": "123456789012", "role": "DatadogActions", "external_id": "ext-secret"}},
			"external_secrets_manager": {"type": "aws_secrets_manager", "region": "us-east-1", "connection_id": "conn-sm"}
		}
	}}`)
	args, smConnectionId := actionConnectionArgs(*resp.Data)

	for field, want := range map[string]any{
		"name":                 "prod-aws",
		"integrationType":      "AWS",
		"awsAccountId":         "123456789012",
		"awsRoleName":          "DatadogActions",
		"secretsManagerType":   "aws_secrets_manager",
		"secretsManagerRegion": "us-east-1",
	} {
		if got := args[field].Value; got != want {
			t.Errorf("expected %s %v, got %v", field, want, got)
		}
	}
	if smConnectionId != "conn-sm" {
		t.Fatalf("expected secrets manager connection conn-sm, got %q", smConnectionId)
	}
	assertNoArgContains(t, args, "ext-secret")
}

func TestActionConnectionArgsHttpNeverCopiesCredentials(t *testing.T) {
	// Synthetic: an HTTP connection with a bearer token; no target showed this.
	resp := decodeAs[datadogV2.GetActionConnectionResponse](t, `{"data":{
		"id": "conn-http", "type": "action_connection",
		"attributes": {
			"name": "webhook",
			"integration": {"type": "HTTP", "base_url": "https://hooks.example.com",
				"credentials": {"type": "HTTPTokenAuth", "tokens": [{"name": "token", "type": "SECRET", "value": "s3cr3t-token"}]}}
		}
	}}`)
	args, smConnectionId := actionConnectionArgs(*resp.Data)
	if got := args["integrationType"].Value; got != "HTTP" {
		t.Fatalf("unexpected integrationType %v", got)
	}
	for _, field := range []string{"awsAccountId", "awsRoleName", "secretsManagerType", "secretsManagerRegion"} {
		if v := args[field].Value; v != nil {
			t.Errorf("expected %s to be null, got %v", field, v)
		}
	}
	if smConnectionId != "" {
		t.Fatalf("expected no secrets manager connection, got %q", smConnectionId)
	}
	assertNoArgContains(t, args, "s3cr3t-token")
}

func assertNoArgContains(t *testing.T, args map[string]*llx.RawData, secret string) {
	t.Helper()
	for k, v := range args {
		if strings.Contains(fmt.Sprint(v.Value), secret) {
			t.Fatalf("field %s carries credential material", k)
		}
	}
}

// TestActionConnectionIntegrationTypeCoversUnion walks the members of the
// SDK's integration union. A member whose type could not be read would make
// its connections report an empty integrationType.
func TestActionConnectionIntegrationTypeCoversUnion(t *testing.T) {
	typ := reflect.TypeOf(datadogV2.ActionConnectionIntegration{})
	for i := range typ.NumField() {
		f := typ.Field(i)
		if f.Type.Kind() != reflect.Pointer || f.Type.Elem().Kind() != reflect.Struct {
			continue
		}
		member := reflect.New(f.Type.Elem())
		typeField := member.Elem().FieldByName("Type")
		if !typeField.IsValid() || typeField.Kind() != reflect.String {
			t.Errorf("integration member %s has no string Type field", f.Name)
			continue
		}
		typeField.SetString("marker-" + f.Name)

		var integration datadogV2.ActionConnectionIntegration
		reflect.ValueOf(&integration).Elem().Field(i).Set(member)
		got := actionConnectionIntegrationType(integration)
		if got == nil || *got != "marker-"+f.Name {
			t.Errorf("integration member %s reads as %v", f.Name, got)
		}
	}
}

func TestWorkflowConnectionIds(t *testing.T) {
	// Synthetic: one connection named in two environments, field names from
	// the SDK's Spec; no target showed this.
	spec := decodeAs[datadogV2.Spec](t, `{"connectionEnvs":[
		{"env": "default", "connections": [{"connectionId": "c-1", "label": "INTEGRATION_AWS"}, {"connectionId": "c-2", "label": "INTEGRATION_HTTP"}]},
		{"env": "default", "connections": [{"connectionId": "c-1", "label": "INTEGRATION_AWS"}], "connectionGroups": [{"connectionGroupId": "grp-1", "label": "g", "tags": []}]}
	]}`)
	got := workflowConnectionIds(&spec)
	if !reflect.DeepEqual(got, []string{"c-1", "c-2"}) {
		t.Fatalf("expected [c-1 c-2], got %v", got)
	}
	if got := workflowConnectionIds(nil); len(got) != 0 {
		t.Fatalf("expected no connections for an absent spec, got %v", got)
	}
}
