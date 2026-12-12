// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/terraform/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// TestTerraformPlanResourceChanges_NilPlan verifies that resourceChanges() does
// not panic when the connection carries no plan. conn.Plan() returns nil for
// non-plan assets (HCL/state), and this accessor dereferenced it without a
// guard while its sibling accessors guarded it. A zero-value Connection mirrors
// what NewStateConnection / an HCL connection produce (no plan set).
func TestTerraformPlanResourceChanges_NilPlan(t *testing.T) {
	runtime := &plugin.Runtime{Connection: &connection.Connection{}}
	p := &mqlTerraformPlan{}
	p.MqlRuntime = runtime

	res, err := p.resourceChanges()
	require.NoError(t, err)
	assert.NotNil(t, res)
	assert.Empty(t, res)
}

// TestTerraformPlan_NilPlanSetsStaticFields is a regression test for
// terraform.plan.applyable / .errored / .variables resolving UNSET on an asset
// with no plan.
//
// The nil-plan branch of the init filled in only formatVersion,
// terraformVersion and resourceChanges. MQL three-valued logic then made
// `terraform.plan { !errored && applyable }` evaluate to TRUE over two nulls,
// so a "the plan is clean" assertion passed on an asset that carries no plan
// at all.
func TestTerraformPlan_NilPlanSetsStaticFields(t *testing.T) {
	runtime := &plugin.Runtime{
		Connection: &connection.Connection{},
		Resources:  &syncx.Map[plugin.Resource]{},
	}

	args, _, err := initTerraformPlan(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	require.NotNil(t, args)

	require.Contains(t, args, "applyable", "applyable must be set, not left unset")
	assert.Equal(t, false, args["applyable"].Value)
	require.Contains(t, args, "errored", "errored must be set, not left unset")
	assert.Equal(t, false, args["errored"].Value)
	require.Contains(t, args, "variables", "variables must be set, not left unset")
	assert.Empty(t, args["variables"].Value)
}

// TestTerraformPlanResourceChange_DeposedDisambiguatesID is a regression test
// for the resourceChange / proposedChange ids dropping the `deposed` key.
//
// Terraform emits a separate resource_changes entry for a deposed object with
// the SAME address, distinguished only by `deposed`. Both hashed to one cache
// key, so the deposed change was invisible while resourceChanges.length still
// counted two.
func TestTerraformPlanResourceChange_DeposedDisambiguatesID(t *testing.T) {
	rt := newRuntimeForPlanJSON(t, `{
  "format_version": "1.2",
  "terraform_version": "1.6.0",
  "resource_changes": [
    {
      "address": "aws_instance.web", "mode": "managed", "type": "aws_instance", "name": "web",
      "change": { "actions": ["update"] }
    },
    {
      "address": "aws_instance.web", "mode": "managed", "type": "aws_instance", "name": "web",
      "deposed": "abc12345",
      "change": { "actions": ["delete"] }
    }
  ]
}`)

	obj, err := NewResource(rt, "terraform.plan", map[string]*llx.RawData{})
	require.NoError(t, err)
	list, err := obj.(*mqlTerraformPlan).resourceChanges()
	require.NoError(t, err)
	require.Len(t, list, 2)

	changeIDs := map[string]bool{}
	proposedIDs := map[string]bool{}
	for i := range list {
		rc := list[i].(*mqlTerraformPlanResourceChange)
		id, err := rc.id()
		require.NoError(t, err)
		changeIDs[id] = true

		pid, err := rc.Change.Data.id()
		require.NoError(t, err)
		proposedIDs[pid] = true
	}
	assert.Len(t, changeIDs, 2, "a deposed change must not share a cache key with the current change")
	assert.Len(t, proposedIDs, 2, "the proposed change carries the same collision")

	// And the two entries must really be distinct objects with distinct actions.
	actions := map[string]bool{}
	for i := range list {
		rc := list[i].(*mqlTerraformPlanResourceChange)
		actions[rc.Change.Data.Actions.Data[0].(string)] = true
	}
	assert.Equal(t, map[string]bool{"update": true, "delete": true}, actions)
}

// TestTerraformPlanVariables_ValuelessVariableIsKept is a regression test for
// plan variables with no value being dropped entirely.
//
// Variable.Value is a json.RawMessage with omitempty, so a variable serialized
// as {} decodes to nil and json.Unmarshal(nil, ...) fails — and the loop
// `continue`d, deleting the variable from the list. An audit asserting "every
// declared variable has a value" therefore could not see the one that does not.
func TestTerraformPlanVariables_ValuelessVariableIsKept(t *testing.T) {
	rt := newRuntimeForPlanJSON(t, `{
  "format_version": "1.2",
  "terraform_version": "1.6.0",
  "variables": {
    "region": { "value": "us-east-1" },
    "db_password": {}
  }
}`)

	args, _, err := initTerraformPlan(rt, map[string]*llx.RawData{})
	require.NoError(t, err)

	list := args["variables"].Value.([]any)
	require.Len(t, list, 2, "a variable with no value must still be listed")

	byName := map[string]*mqlTerraformPlanVariable{}
	for i := range list {
		v := list[i].(*mqlTerraformPlanVariable)
		byName[v.Name.Data] = v
	}
	require.Contains(t, byName, "db_password")
	assert.Equal(t, "us-east-1", byName["region"].Value.Data)
	assert.Nil(t, byName["db_password"].Value.Data,
		"the valueless variable must read as null, not be missing")
}

// Measured: `terraform show -json` of a plan with no changes, Terraform
// 1.17.3, 2026-12-10. It has no `resource_changes` and no `variables` key.
const measuredTerraformEmptyPlan = `{"format_version":"1.2","terraform_version":"1.17.3","planned_values":{"root_module":{}},"configuration":{"root_module":{}},"timestamp":"2026-12-11T05:04:29Z","applyable":false,"complete":true,"errored":false}`

// Measured: `tofu show -json` of a plan creating one output, OpenTofu 1.13.11,
// 2026-12-10. OpenTofu writes no `applyable` key at all.
const measuredTofuOutputPlan = `{"format_version":"1.2","terraform_version":"1.13.11","planned_values":{"outputs":{"x":{"sensitive":false,"type":"number","value":1}},"root_module":{}},"output_changes":{"x":{"actions":["create"],"before":null,"after":1,"after_unknown":false,"before_sensitive":false,"after_sensitive":false}},"prior_state":{"format_version":"1.0","terraform_version":"1.13.11","values":{"outputs":{"x":{"sensitive":false,"value":1,"type":"number"}},"root_module":{}}},"configuration":{"root_module":{"outputs":{"x":{"expression":{"constant_value":1}}}}},"timestamp":"2026-12-11T05:04:31Z","errored":false}`

// A plan without changes omits `resource_changes`, and resourceChanges was
// null, so `resourceChanges.where(...).length == 0` could not pass.
func TestTerraformPlanResourceChanges_NoChangesIsEmptyList(t *testing.T) {
	rt := newRuntimeForPlanJSON(t, measuredTerraformEmptyPlan)
	obj, err := NewResource(rt, "terraform.plan", map[string]*llx.RawData{})
	require.NoError(t, err)
	plan := obj.(*mqlTerraformPlan)

	list, err := plan.resourceChanges()
	require.NoError(t, err)
	assert.NotNil(t, list)
	assert.Empty(t, list)

	assert.NotNil(t, plan.Variables.Data, "a plan without variables has an empty list")
	assert.Empty(t, plan.Variables.Data)

	require.False(t, plan.Applyable.IsNull(), "Terraform writes applyable")
	assert.False(t, plan.Applyable.Data)
	require.False(t, plan.Errored.IsNull(), "Terraform writes errored")
	assert.False(t, plan.Errored.Data)
}

// Synthetic: `"resource_changes": []`; no target showed this, Terraform omits
// the key instead.
func TestTerraformPlanResourceChanges_EmptyArrayIsEmptyList(t *testing.T) {
	rt := newRuntimeForPlanJSON(t, `{"format_version":"1.2","resource_changes":[]}`)
	obj, err := NewResource(rt, "terraform.plan", map[string]*llx.RawData{})
	require.NoError(t, err)

	list, err := obj.(*mqlTerraformPlan).resourceChanges()
	require.NoError(t, err)
	assert.NotNil(t, list)
	assert.Empty(t, list)
}

// OpenTofu omits `applyable`. Reading it as false claimed the plan cannot be
// applied, which the plan never said.
func TestTerraformPlan_AbsentApplyableIsNull(t *testing.T) {
	rt := newRuntimeForPlanJSON(t, measuredTofuOutputPlan)
	args, _, err := initTerraformPlan(rt, map[string]*llx.RawData{})
	require.NoError(t, err)

	assert.Nil(t, args["applyable"].Value, "an absent applyable is null, not false")
	assert.Equal(t, false, args["errored"].Value)
}

// Synthetic: a plan with no `configuration` key; no target showed this.
func TestTerraformPlanConfiguration_AbsentIsEmptyList(t *testing.T) {
	rt := newRuntimeForPlanJSON(t, `{"format_version":"1.2"}`)
	c := &mqlTerraformPlanConfiguration{}
	c.MqlRuntime = rt

	res, err := c.resources()
	require.NoError(t, err)
	assert.NotNil(t, res)
	pc, err := c.providerConfig()
	require.NoError(t, err)
	assert.NotNil(t, pc)
}

// newRuntimeForPlanFile loads a plan fixture from testdata/tfplan.
func newRuntimeForPlanFile(t *testing.T, name string) *plugin.Runtime {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "tfplan", name))
	require.NoError(t, err)
	return newRuntimeForPlanJSON(t, string(data))
}

func newPlan(t *testing.T, rt *plugin.Runtime) *mqlTerraformPlan {
	t.Helper()
	obj, err := NewResource(rt, "terraform.plan", map[string]*llx.RawData{})
	require.NoError(t, err)
	return obj.(*mqlTerraformPlan)
}

// The two measured fixtures are `terraform show -json` (Terraform 1.17.3) and
// `tofu show -json` (OpenTofu 1.13.11) of the same plan, made on 2026-12-10
// and pretty-printed: two import blocks (one with -generate-config-out), a
// check block that passes after apply, one that fails, a postcondition, an
// output precondition, a variable validation, and a sensitive output whose
// value is "do-not-show-me".
const (
	measuredTerraformImportChecksPlan = "terraform-1.17.3-import-checks.json"
	measuredTofuImportChecksPlan      = "opentofu-1.13.11-import-checks.json"
)

func TestTerraformPlan_CompleteAndTimestamp(t *testing.T) {
	// Measured: Terraform writes both.
	plan := newPlan(t, newRuntimeForPlanFile(t, measuredTerraformImportChecksPlan))
	require.False(t, plan.Complete.IsNull())
	assert.True(t, plan.Complete.Data)
	require.NotNil(t, plan.Timestamp.Data)
	assert.Equal(t, time.Date(2026, 12, 11, 5, 34, 5, 0, time.UTC), plan.Timestamp.Data.UTC())

	// Measured: OpenTofu writes a timestamp but no `complete`.
	plan = newPlan(t, newRuntimeForPlanFile(t, measuredTofuImportChecksPlan))
	assert.True(t, plan.Complete.IsNull(), "an absent complete is null, not false")
	require.NotNil(t, plan.Timestamp.Data)
	assert.Equal(t, time.Date(2026, 12, 11, 5, 34, 6, 0, time.UTC), plan.Timestamp.Data.UTC())

	// Synthetic: no timestamp at all, and one that does not parse.
	plan = newPlan(t, newRuntimeForPlanJSON(t, `{"format_version":"1.2"}`))
	assert.Nil(t, plan.Timestamp.Data)
	assert.True(t, plan.Complete.IsNull())
	plan = newPlan(t, newRuntimeForPlanJSON(t, `{"format_version":"1.2","timestamp":"yesterday"}`))
	assert.Nil(t, plan.Timestamp.Data)
}

func TestTerraformPlan_NilPlanNewFields(t *testing.T) {
	runtime := &plugin.Runtime{
		Connection: &connection.Connection{},
		Resources:  &syncx.Map[plugin.Resource]{},
	}
	args, _, err := initTerraformPlan(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	require.Contains(t, args, "complete")
	assert.Equal(t, false, args["complete"].Value)
	require.Contains(t, args, "timestamp")
	assert.Nil(t, args["timestamp"].Value)

	p := &mqlTerraformPlan{MqlRuntime: runtime}
	for name, fn := range map[string]func() ([]any, error){
		"resourceDrift": p.resourceDrift, "outputChanges": p.outputChanges,
		"checks": p.checks, "deferredChanges": p.deferredChanges,
	} {
		list, err := fn()
		require.NoError(t, err, name)
		assert.NotNil(t, list, name)
		assert.Empty(t, list, name)
	}
}

func outputChangesByName(t *testing.T, plan *mqlTerraformPlan) map[string]*mqlTerraformPlanOutputChange {
	t.Helper()
	list, err := plan.outputChanges()
	require.NoError(t, err)
	res := map[string]*mqlTerraformPlanOutputChange{}
	for i := range list {
		oc := list[i].(*mqlTerraformPlanOutputChange)
		res[oc.Name.Data] = oc
	}
	return res
}

func TestTerraformPlanOutputChanges_Measured(t *testing.T) {
	for _, fixture := range []string{measuredTerraformImportChecksPlan, measuredTofuImportChecksPlan} {
		t.Run(fixture, func(t *testing.T) {
			byName := outputChangesByName(t, newPlan(t, newRuntimeForPlanFile(t, fixture)))
			require.Len(t, byName, 4)

			// The plan JSON carries the sensitive value in before/after; it must
			// not come out.
			hidden := byName["hidden"]
			require.False(t, hidden.Sensitive.IsNull())
			assert.True(t, hidden.Sensitive.Data)
			assert.Equal(t, []any{"no-op"}, hidden.Actions.Data)
			assert.Nil(t, hidden.Before.Data)
			assert.Nil(t, hidden.After.Data)

			plain := byName["plain"]
			assert.False(t, plain.Sensitive.Data)
			assert.Equal(t, []any{"update"}, plain.Actions.Data)
			assert.Equal(t, "v1", plain.Before.Data)
			assert.Nil(t, plain.After.Data, "the new value is known only after apply")
			assert.Equal(t, true, plain.AfterUnknown.Data)

			created := byName["new_out"]
			assert.Equal(t, []any{"create"}, created.Actions.Data)
			assert.Nil(t, created.Before.Data)
			assert.Equal(t, "hello", created.After.Data)
			assert.Equal(t, false, created.AfterUnknown.Data)
		})
	}
}

// Synthetic: sensitivity marked on one leaf of an object, a sensitive planned
// output whose markers say false, and markers missing altogether; no target
// showed these.
func TestTerraformPlanOutputChanges_SensitivityEdgeCases(t *testing.T) {
	plan := newPlan(t, newRuntimeForPlanJSON(t, `{
  "format_version": "1.2",
  "planned_values": {"outputs": {"planned": {"sensitive": true, "value": "p"}}},
  "output_changes": {
    "partial": {"actions": ["create"], "after": {"user": "u", "password": "pw"},
                "before_sensitive": false, "after_sensitive": {"password": true}},
    "planned": {"actions": ["create"], "after": "p", "before_sensitive": false, "after_sensitive": false},
    "unmarked": {"actions": ["create"], "after": "x"}
  }
}`))
	byName := outputChangesByName(t, plan)

	assert.True(t, byName["partial"].Sensitive.Data)
	assert.Nil(t, byName["partial"].After.Data)
	assert.True(t, byName["planned"].Sensitive.Data)
	assert.Nil(t, byName["planned"].After.Data)
	assert.True(t, byName["unmarked"].Sensitive.IsNull(), "without markers sensitivity is unknown")
	assert.Nil(t, byName["unmarked"].After.Data)
}

func TestTerraformPlanChecks_Measured(t *testing.T) {
	plan := newPlan(t, newRuntimeForPlanFile(t, measuredTerraformImportChecksPlan))
	list, err := plan.checks()
	require.NoError(t, err)
	require.Len(t, list, 5)

	byAddress := map[string]*mqlTerraformPlanCheck{}
	for i := range list {
		c := list[i].(*mqlTerraformPlanCheck)
		byAddress[c.Address.Data] = c
	}

	failing := byAddress["check.always_fails"]
	require.NotNil(t, failing)
	assert.Equal(t, "check", failing.Kind.Data)
	assert.Equal(t, "always_fails", failing.Name.Data)
	assert.Equal(t, "fail", failing.Status.Data)
	require.Len(t, failing.Instances.Data, 1)
	inst := failing.Instances.Data[0].(*mqlTerraformPlanCheckInstance)
	assert.Equal(t, "fail", inst.Status.Data)
	assert.Equal(t, []any{"expected three c resources"}, inst.Problems.Data)
	assert.Nil(t, inst.InstanceKey.Data)

	res := byAddress["terraform_data.c"]
	require.NotNil(t, res)
	assert.Equal(t, "resource", res.Kind.Data)
	assert.Equal(t, "managed", res.Mode.Data)
	assert.Equal(t, "terraform_data", res.Type.Data)
	assert.Equal(t, "unknown", res.Status.Data)
	require.Len(t, res.Instances.Data, 2)
	second := res.Instances.Data[1].(*mqlTerraformPlanCheckInstance)
	assert.Equal(t, "terraform_data.c[1]", second.Address.Data)
	assert.Equal(t, int64(1), second.InstanceKey.Data)
	assert.Empty(t, second.Problems.Data)

	assert.Equal(t, "var", byAddress["var.env"].Kind.Data)
	assert.Equal(t, "pass", byAddress["var.env"].Status.Data)
	assert.Equal(t, "output_value", byAddress["output.checked"].Kind.Data)
	assert.Equal(t, "unknown", byAddress["check.a_is_v2"].Status.Data)
}

func TestTerraformPlanProposedChange_ImportingAndGeneratedConfig(t *testing.T) {
	for _, fixture := range []string{measuredTerraformImportChecksPlan, measuredTofuImportChecksPlan} {
		t.Run(fixture, func(t *testing.T) {
			list, err := newPlan(t, newRuntimeForPlanFile(t, fixture)).resourceChanges()
			require.NoError(t, err)
			byAddress := map[string]*mqlTerraformPlanProposedChange{}
			for i := range list {
				rc := list[i].(*mqlTerraformPlanResourceChange)
				byAddress[rc.Address.Data] = rc.Change.Data
			}

			gen := byAddress["terraform_data.generated"]
			require.NotNil(t, gen)
			assert.Equal(t, map[string]any{"id": "gen-id-456"}, gen.Importing.Data)
			require.False(t, gen.GeneratedConfig.IsNull())
			assert.Equal(t, "resource \"terraform_data\" \"generated\" {\n  input            = null\n  triggers_replace = null\n}", gen.GeneratedConfig.Data)

			imported := byAddress["terraform_data.imported"]
			assert.Equal(t, map[string]any{"id": "import-id-123"}, imported.Importing.Data)
			assert.True(t, imported.GeneratedConfig.IsNull(), "configuration was written by hand, none generated")

			updated := byAddress["terraform_data.a"]
			assert.Nil(t, updated.Importing.Data, "not an import")
			assert.True(t, updated.GeneratedConfig.IsNull())
		})
	}
}

// Synthetic: an identity-based import with an ID unknown until apply; no
// target showed this.
func TestTerraformPlanProposedChange_IdentityImport(t *testing.T) {
	list, err := newPlan(t, newRuntimeForPlanJSON(t, `{
  "format_version": "1.2",
  "resource_changes": [{"address": "aws_instance.web", "change": {"actions": ["no-op"],
    "importing": {"identity": {"id": "i-123", "region": "us-east-1"}, "unknown": true}}}]
}`)).resourceChanges()
	require.NoError(t, err)
	require.Len(t, list, 1)
	imp := list[0].(*mqlTerraformPlanResourceChange).Change.Data.Importing.Data
	assert.Equal(t, map[string]any{
		"identity": map[string]any{"id": "i-123", "region": "us-east-1"},
		"unknown":  true,
	}, imp)
}

// Synthetic: no installed tool could produce drift without downloading a
// provider (the builtin terraform_data resource never changes on refresh), so
// this follows the documented shape. The same address drifted and is changed
// back by the plan: the two entries carry different values and must not share
// a cache entry.
func TestTerraformPlanResourceDrift_DistinctFromResourceChanges(t *testing.T) {
	plan := newPlan(t, newRuntimeForPlanJSON(t, `{
  "format_version": "1.2",
  "resource_drift": [{"address": "aws_s3_bucket.logs", "mode": "managed", "type": "aws_s3_bucket", "name": "logs",
    "change": {"actions": ["update"], "before": {"acl": "private"}, "after": {"acl": "public-read"}}}],
  "resource_changes": [{"address": "aws_s3_bucket.logs", "mode": "managed", "type": "aws_s3_bucket", "name": "logs",
    "change": {"actions": ["update"], "before": {"acl": "public-read"}, "after": {"acl": "private"}}}]
}`))

	drift, err := plan.resourceDrift()
	require.NoError(t, err)
	require.Len(t, drift, 1)
	changes, err := plan.resourceChanges()
	require.NoError(t, err)
	require.Len(t, changes, 1)

	d := drift[0].(*mqlTerraformPlanResourceChange)
	c := changes[0].(*mqlTerraformPlanResourceChange)
	assert.NotEqual(t, d.MqlID(), c.MqlID())
	assert.NotEqual(t, d.Change.Data.MqlID(), c.Change.Data.MqlID())
	assert.Equal(t, map[string]any{"acl": "public-read"}, d.Change.Data.After.Data)
	assert.Equal(t, map[string]any{"acl": "private"}, c.Change.Data.After.Data)
	// The resource_changes ids are unchanged by the scope.
	assert.Equal(t, "terraform.plan.resourceChange/address/aws_s3_bucket.logs", c.MqlID())
}

// Synthetic: deferred changes need an experimental Terraform build; this
// follows the shape Terraform 1.17.3's JSON writer declares.
func TestTerraformPlanDeferredChanges(t *testing.T) {
	plan := newPlan(t, newRuntimeForPlanJSON(t, `{
  "format_version": "1.2",
  "complete": false,
  "resource_changes": [{"address": "aws_instance.web", "change": {"actions": ["create"]}}],
  "deferred_changes": [{"reason": "instance_count_unknown",
    "resource_change": {"address": "aws_instance.web", "change": {"actions": ["create"], "after": {"ami": "ami-1"}}}}]
}`))
	assert.False(t, plan.Complete.Data)

	list, err := plan.deferredChanges()
	require.NoError(t, err)
	require.Len(t, list, 1)
	dc := list[0].(*mqlTerraformPlanDeferredChange)
	assert.Equal(t, "instance_count_unknown", dc.Reason.Data)
	require.NotNil(t, dc.ResourceChange.Data)
	assert.Equal(t, map[string]any{"ami": "ami-1"}, dc.ResourceChange.Data.Change.Data.After.Data)

	changes, err := plan.resourceChanges()
	require.NoError(t, err)
	require.Len(t, changes, 1)
	assert.NotEqual(t, changes[0].(*mqlTerraformPlanResourceChange).MqlID(), dc.ResourceChange.Data.MqlID())
	assert.Nil(t, changes[0].(*mqlTerraformPlanResourceChange).Change.Data.After.Data)
}

// Synthetic: a for_each instance key; the measured plan only has count
// indexes.
func TestCheckInstanceKey(t *testing.T) {
	assert.Equal(t, int64(0), checkInstanceKey([]byte("0")))
	assert.Equal(t, "eu-west-1", checkInstanceKey([]byte(`"eu-west-1"`)))
	assert.Nil(t, checkInstanceKey(nil))
}

// Synthetic: plan variables listed in name order, one of them null, and
// provider configurations in key order; no target showed this. Both were
// listed in map order, and a null variable panicked.
func TestTerraformPlan_VariablesAndProviderConfigSorted(t *testing.T) {
	rt := newRuntimeForPlanJSON(t, `{
  "format_version": "1.2",
  "variables": {"zeta": {"value": 1}, "alpha": {"value": 2}, "mid": null, "beta": {"value": 3}, "gamma": {"value": 4}},
  "configuration": {"provider_config": {
    "z": {"name": "z"}, "a": {"name": "a"}, "m": {"name": "m"}, "b": {"name": "b"}, "q": {"name": "q"}
  }}
}`)
	args, _, err := initTerraformPlan(rt, map[string]*llx.RawData{})
	require.NoError(t, err)
	var names []string
	for _, v := range args["variables"].Value.([]any) {
		pv := v.(*mqlTerraformPlanVariable)
		names = append(names, pv.Name.Data)
		if pv.Name.Data == "mid" {
			assert.Nil(t, pv.Value.Data)
		}
	}
	assert.Equal(t, []string{"alpha", "beta", "gamma", "mid", "zeta"}, names)

	c := &mqlTerraformPlanConfiguration{MqlRuntime: rt}
	pc, err := c.providerConfig()
	require.NoError(t, err)
	var keys []any
	for _, e := range pc {
		keys = append(keys, e.(map[string]any)["name"])
	}
	assert.Equal(t, []any{"a", "b", "m", "q", "z"}, keys)
}

// Synthetic: a plan configuration of the wrong shape; no target showed this.
func TestTerraformPlanConfiguration_WrongShapeIsMalformedData(t *testing.T) {
	rt := newRuntimeForPlanJSON(t, `{"format_version": "1.2", "configuration": {"provider_config": []}}`)
	c := &mqlTerraformPlanConfiguration{MqlRuntime: rt}
	_, err := c.providerConfig()
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrMalformedData)
}
