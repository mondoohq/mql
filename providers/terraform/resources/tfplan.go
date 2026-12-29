// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"maps"
	"math"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/terraform/connection"
	"go.mondoo.com/mql/types"
)

func (t *mqlTerraformPlan) id() (string, error) {
	return connection.PlanResourceID, nil
}

func initTerraformPlan(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) != 0 {
		return args, nil, nil
	}
	conn := runtime.Connection.(*connection.Connection)

	plan, err := conn.Plan()
	if err != nil {
		return nil, nil, err
	}

	// TODO: This only creates compatibility with v8. Please revisit this section
	// after https://github.com/mondoohq/mql/issues/1943 is clarified.
	if plan == nil {
		// Every static field has to be filled in, not just some. MQL's
		// three-valued logic makes `terraform.plan { !errored && applyable }`
		// evaluate to TRUE over two nulls, so leaving applyable/errored unset
		// let a "the plan is clean" assertion pass on an asset with no plan at
		// all.
		return map[string]*llx.RawData{
			"formatVersion":    llx.StringData(""),
			"terraformVersion": llx.StringData(""),
			"resourceChanges":  llx.ArrayData([]any{}, types.Resource("terraform.plan.resourceChange")),
			"applyable":        llx.BoolData(false),
			"errored":          llx.BoolData(false),
			"complete":         llx.BoolData(false),
			"timestamp":        llx.NilData,
			"variables":        llx.ArrayData([]any{}, types.Resource("terraform.plan.variable")),
			"workspace":        llx.StringData(conn.Workspace()),
		}, nil, nil
	}

	args["formatVersion"] = llx.StringData(plan.FormatVersion)
	args["terraformVersion"] = llx.StringData(plan.TerraformVersion)
	args["applyable"] = llx.BoolDataPtr(plan.Applyable)
	args["errored"] = llx.BoolDataPtr(plan.Errored)
	args["complete"] = llx.BoolDataPtr(plan.Complete)
	args["timestamp"] = llx.TimeDataPtr(planTimestamp(plan.Timestamp))
	args["workspace"] = llx.StringData(conn.Workspace())
	args["variables"] = llx.ArrayData(
		variablesToArrayInterface(runtime, plan.Variables),
		types.Resource("terraform.plan.variable"),
	)

	return args, nil, nil
}

func (t *mqlTerraformPlan) resourceChanges() ([]any, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)

	plan, err := conn.Plan()
	if err != nil {
		return nil, err
	}

	// conn.Plan() returns nil for non-plan assets (HCL/state). The terraform.plan
	// init pre-fills resourceChanges on those assets so this accessor is not
	// normally reached, but guard here to stay panic-safe if that changes. Return
	// the same zero-value as the empty-ResourceChanges path below for consistency.
	if plan == nil {
		return []any{}, nil
	}

	// A plan with no changes has no `resource_changes` key at all. That is an
	// empty change set, not an unknown one.
	return newPlanResourceChanges(t.MqlRuntime, plan.ResourceChanges, changeScopeResource)
}

func (t *mqlTerraformPlan) resourceDrift() ([]any, error) {
	plan, err := t.MqlRuntime.Connection.(*connection.Connection).Plan()
	if err != nil {
		return nil, err
	}
	if plan == nil {
		return []any{}, nil
	}
	// Terraform omits `resource_drift` when the refresh found nothing.
	return newPlanResourceChanges(t.MqlRuntime, plan.ResourceDrift, changeScopeDrift)
}

func (t *mqlTerraformPlan) deferredChanges() ([]any, error) {
	plan, err := t.MqlRuntime.Connection.(*connection.Connection).Plan()
	if err != nil {
		return nil, err
	}
	res := []any{}
	if plan == nil {
		return res, nil
	}
	for i := range plan.DeferredChanges {
		dc := plan.DeferredChanges[i]
		rc, err := newPlanResourceChange(t.MqlRuntime, dc.ResourceChange, changeScopeDeferred)
		if err != nil {
			return nil, err
		}
		r, err := CreateResource(t.MqlRuntime, "terraform.plan.deferredChange", map[string]*llx.RawData{
			"__id":           llx.StringData("terraform.plan.deferredChange/" + rc.MqlID()),
			"reason":         llx.StringData(dc.Reason),
			"resourceChange": llx.ResourceData(rc, rc.MqlName()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// changeScope separates the lists a resource change can appear in. The same
// address routinely appears in resource_changes and resource_drift (a resource
// that drifted and that the plan now changes back), and the two entries carry
// different before and after values, so they must not share a cache key.
type changeScope string

const (
	changeScopeResource changeScope = ""
	changeScopeDrift    changeScope = "drift"
	changeScopeDeferred changeScope = "deferred"
)

func newPlanResourceChanges(runtime *plugin.Runtime, changes []connection.ResourceChange, scope changeScope) ([]any, error) {
	list := []any{}
	for i := range changes {
		r, err := newPlanResourceChange(runtime, changes[i], scope)
		if err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	return list, nil
}

func newPlanResourceChange(runtime *plugin.Runtime, rc connection.ResourceChange, scope changeScope) (*mqlTerraformPlanResourceChange, error) {
	// Decode errors are ignored: a value that is not an object (a dict can only
	// hold a map here) stays null.
	var before map[string]any
	if rc.Change.Before != nil {
		_ = json.Unmarshal(rc.Change.Before, &before)
	}

	var after map[string]any
	if rc.Change.After != nil {
		_ = json.Unmarshal(rc.Change.After, &after)
	}

	var afterUnknown map[string]any
	if rc.Change.AfterUnknown != nil {
		_ = json.Unmarshal(rc.Change.AfterUnknown, &afterUnknown)
	}

	var beforeSensitive map[string]any
	if rc.Change.BeforeSensitive != nil {
		_ = json.Unmarshal(rc.Change.BeforeSensitive, &beforeSensitive)
	}

	var afterSensitive map[string]any
	if rc.Change.AfterSensitive != nil {
		_ = json.Unmarshal(rc.Change.AfterSensitive, &afterSensitive)
	}

	var replacePaths []any
	if rc.Change.ReplacePaths != nil {
		if err := json.Unmarshal(rc.Change.ReplacePaths, &replacePaths); err != nil {
			return nil, llx.MalformedData(err)
		}
	}

	// An import is an object ({"id": ...}); anything else leaves it null.
	var importing map[string]any
	if len(rc.Change.Importing) > 0 {
		if err := json.Unmarshal(rc.Change.Importing, &importing); err != nil {
			log.Warn().Str("address", rc.Address).Err(err).Msg("cannot decode terraform plan import")
			importing = nil
		}
	}
	importingData := llx.NilData
	if importing != nil {
		importingData = llx.DictData(importing)
	}

	lumiChange, err := CreateResource(runtime, "terraform.plan.proposedChange", map[string]*llx.RawData{
		"__id":            llx.StringData(proposedChangeID(scope, rc.Address, rc.Deposed)),
		"address":         llx.StringData(rc.Address),
		"actions":         llx.ArrayData(convert.SliceAnyToInterface[string](rc.Change.Actions), types.String),
		"before":          llx.MapData(before, types.Any),
		"after":           llx.MapData(after, types.Any),
		"afterUnknown":    llx.MapData(afterUnknown, types.Any),
		"beforeSensitive": llx.MapData(beforeSensitive, types.Any),
		"afterSensitive":  llx.MapData(afterSensitive, types.Any),
		"replacePaths":    llx.ArrayData(replacePaths, types.Any),
		"importing":       importingData,
		"generatedConfig": llx.StringDataPtr(rc.Change.GeneratedConfig),
	})
	if err != nil {
		return nil, err
	}
	pc := lumiChange.(*mqlTerraformPlanProposedChange)
	pc.stampOnce.Do(func() { pc.deposed = rc.Deposed })

	r, err := CreateResource(runtime, "terraform.plan.resourceChange", map[string]*llx.RawData{
		"__id":            llx.StringData(resourceChangeID(scope, rc.Address, rc.Deposed)),
		"address":         llx.StringData(rc.Address),
		"previousAddress": llx.StringData(rc.PreviousAddress),
		"moduleAddress":   llx.StringData(rc.ModuleAddress),
		"mode":            llx.StringData(rc.Mode),
		"type":            llx.StringData(rc.Type),
		"name":            llx.StringData(rc.Name),
		"providerName":    llx.StringData(rc.ProviderName),
		"deposed":         llx.StringData(rc.Deposed),
		"actionReason":    llx.StringData(rc.ActionReason),
		"change":          llx.ResourceData(lumiChange, lumiChange.MqlName()),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlTerraformPlanResourceChange), nil
}

func (t *mqlTerraformPlan) outputChanges() ([]any, error) {
	plan, err := t.MqlRuntime.Connection.(*connection.Connection).Plan()
	if err != nil {
		return nil, err
	}
	res := []any{}
	if plan == nil {
		return res, nil
	}

	names := make([]string, 0, len(plan.OutputChanges))
	for name := range plan.OutputChanges {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		oc := plan.OutputChanges[name]
		var planned *bool
		if o, ok := plan.PlannedValues.Outputs[name]; ok {
			planned = &o.Sensitive
		}
		sensitive := outputSensitive(oc.BeforeSensitive, oc.AfterSensitive, planned)

		// Terraform writes the real value of a sensitive output into
		// before/after and relies on the *_sensitive markers to hide it. Values
		// are only surfaced when the markers say the output is not sensitive;
		// when they are missing, sensitivity is unknown and nothing is shown.
		before, after := llx.NilData, llx.NilData
		if sensitive != nil && !*sensitive {
			before = llx.DictData(decodeJSONValue(oc.Before))
			after = llx.DictData(decodeJSONValue(oc.After))
		}

		r, err := CreateResource(t.MqlRuntime, "terraform.plan.outputChange", map[string]*llx.RawData{
			"__id":         llx.StringData("terraform.plan.outputChange/" + name),
			"name":         llx.StringData(name),
			"actions":      llx.ArrayData(convert.SliceAnyToInterface[string](oc.Actions), types.String),
			"sensitive":    llx.BoolDataPtr(sensitive),
			"before":       before,
			"after":        after,
			"afterUnknown": llx.DictData(decodeJSONValue(oc.AfterUnknown)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// outputSensitive reports whether any part of an output is sensitive: true at
// any leaf of either marker, or a sensitive planned output. It returns nil when
// the plan carries neither marker, so sensitivity cannot be decided.
func outputSensitive(beforeSensitive, afterSensitive json.RawMessage, planned *bool) *bool {
	if planned != nil && *planned {
		return planned
	}
	if len(beforeSensitive) == 0 && len(afterSensitive) == 0 {
		return nil
	}
	res := containsTrue(decodeJSONValue(beforeSensitive)) || containsTrue(decodeJSONValue(afterSensitive))
	return &res
}

// containsTrue reports whether v, a decoded JSON value, holds true anywhere.
func containsTrue(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case []any:
		for i := range x {
			if containsTrue(x[i]) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if containsTrue(e) {
				return true
			}
		}
	}
	return false
}

// decodeJSONValue decodes any JSON value, returning nil for an absent or
// undecodable one.
func decodeJSONValue(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil
	}
	return v
}

// checkInstanceKey decodes an instance key: a count index becomes an int, a
// for_each key stays a string, and an absent key is nil.
func checkInstanceKey(raw json.RawMessage) any {
	v := decodeJSONValue(raw)
	if f, ok := v.(float64); ok && f == math.Trunc(f) {
		return int64(f)
	}
	return v
}

func (t *mqlTerraformPlan) checks() ([]any, error) {
	plan, err := t.MqlRuntime.Connection.(*connection.Connection).Plan()
	if err != nil {
		return nil, err
	}
	res := []any{}
	if plan == nil {
		return res, nil
	}

	for i := range plan.Checks {
		c := plan.Checks[i]
		// to_display is unique per checkable object; the kind keeps an output
		// and a resource apart should a future format ever overlap them.
		checkID := "terraform.plan.check/" + c.Address.Kind + "/" + c.Address.ToDisplay

		instances := []any{}
		for j := range c.Instances {
			inst := c.Instances[j]
			problems := []any{}
			for k := range inst.Problems {
				problems = append(problems, inst.Problems[k].Message)
			}
			r, err := CreateResource(t.MqlRuntime, "terraform.plan.check.instance", map[string]*llx.RawData{
				"__id":        llx.StringData(checkID + "/instance/" + inst.Address.ToDisplay),
				"address":     llx.StringData(inst.Address.ToDisplay),
				"instanceKey": llx.DictData(checkInstanceKey(inst.Address.InstanceKey)),
				"status":      llx.StringData(inst.Status),
				"problems":    llx.ArrayData(problems, types.String),
			})
			if err != nil {
				return nil, err
			}
			instances = append(instances, r)
		}

		r, err := CreateResource(t.MqlRuntime, "terraform.plan.check", map[string]*llx.RawData{
			"__id":      llx.StringData(checkID),
			"address":   llx.StringData(c.Address.ToDisplay),
			"kind":      llx.StringData(c.Address.Kind),
			"module":    llx.StringData(c.Address.Module),
			"mode":      llx.StringData(c.Address.Mode),
			"type":      llx.StringData(c.Address.Type),
			"name":      llx.StringData(c.Address.Name),
			"status":    llx.StringData(c.Status),
			"instances": llx.ArrayData(instances, types.Resource("terraform.plan.check.instance")),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// Terraform emits a separate resource_changes entry for a deposed object with
// the SAME address, distinguished only by the `deposed` key. Without it in the
// id both entries hash to one cache key, so the deposed change is invisible
// while resourceChanges.length still counts two.
//
// Every creator passes an explicit __id (see resourceChangeID), so this is
// only the fallback for an entry of the resource_changes list.
func (t *mqlTerraformPlanResourceChange) id() (string, error) {
	return resourceChangeID(changeScopeResource, t.Address.Data, t.Deposed.Data), nil
}

func (t *mqlTerraformPlanProposedChange) id() (string, error) {
	return proposedChangeID(changeScopeResource, t.Address.Data, t.deposed), nil
}

func (t *mqlTerraformPlanCheck) id() (string, error) {
	return "terraform.plan.check/" + t.Kind.Data + "/" + t.Address.Data, nil
}

func (t *mqlTerraformPlanCheckInstance) id() (string, error) {
	return "terraform.plan.check.instance/" + t.Address.Data, nil
}

func (t *mqlTerraformPlanDeferredChange) id() (string, error) {
	if t.ResourceChange.Data == nil {
		return "terraform.plan.deferredChange/" + t.Reason.Data, nil
	}
	return "terraform.plan.deferredChange/" + t.ResourceChange.Data.MqlID(), nil
}

// mqlTerraformPlanProposedChangeInternal carries the deposed key of the
// resource change this proposal belongs to. The proposal is not addressable on
// its own, so it needs the same disambiguation its parent does.
type mqlTerraformPlanProposedChangeInternal struct {
	// stampOnce guards the write below: CreateResource returns the cached
	// instance when the __id matches, so this runs on a possibly-shared struct.
	// Sharing is only safe because proposedChangeID encodes the deposed key, so
	// two entries that collide on the cache key necessarily carry the same
	// value. stampOnce is therefore a data-race guard, not a tiebreaker: drop
	// the deposed key from the id and the first writer would win over a
	// genuinely different one.
	stampOnce sync.Once
	deposed   string
}

func (t *mqlTerraformPlanConfiguration) id() (string, error) {
	return "terraform.plan.configuration", nil
}

func (t *mqlTerraformPlanVariable) id() (string, error) {
	id := t.Name
	return "terraform.plan.variable/name/" + id.Data, nil
}

type PlanConfiguration struct {
	ProviderConfig map[string]json.RawMessage `json:"provider_config"`
	RootModule     struct {
		Resources []json.RawMessage `json:"resources"`
	} `json:"root_module"`
}

func (t *mqlTerraformPlanConfiguration) providerConfig() ([]any, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)
	plan, err := conn.Plan()
	if err != nil {
		return nil, err
	}

	// TODO: This only creates compatibility with v8. Please revisit this section
	// after https://github.com/mondoohq/mql/issues/1943 is clarified.
	if plan == nil {
		return []any{}, nil
	}

	if plan.Configuration == nil {
		return []any{}, nil
	}

	pc := PlanConfiguration{}
	if err = json.Unmarshal(plan.Configuration, &pc); err != nil {
		return nil, llx.MalformedData(err)
	}

	res := []any{}
	// Sorted by the configuration's key, for a stable order.
	for _, i := range slices.Sorted(maps.Keys(pc.ProviderConfig)) {
		config := pc.ProviderConfig[i]
		var entry any
		if err := json.Unmarshal([]byte(config), &entry); err != nil {
			return nil, llx.MalformedData(err)
		}
		res = append(res, entry)
	}
	return res, nil
}

func (t *mqlTerraformPlanConfiguration) resources() ([]any, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)
	plan, err := conn.Plan()
	if err != nil {
		return nil, err
	}

	// TODO: This only creates compatibility with v8. Please revisit this section
	// after https://github.com/mondoohq/mql/issues/1943 is clarified.
	if plan == nil {
		return []any{}, nil
	}

	if plan.Configuration == nil {
		return []any{}, nil
	}

	pc := PlanConfiguration{}
	if err = json.Unmarshal(plan.Configuration, &pc); err != nil {
		return nil, llx.MalformedData(err)
	}

	res := []any{}
	for i := range pc.RootModule.Resources {
		config := pc.RootModule.Resources[i]
		var entry any
		if err := json.Unmarshal([]byte(config), &entry); err != nil {
			return nil, llx.MalformedData(err)
		}
		res = append(res, entry)
	}
	return res, nil
}

// planTimestamp parses the RFC 3339 plan timestamp, nil when absent or
// unparseable.
func planTimestamp(ts string) *time.Time {
	if ts == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		log.Warn().Str("timestamp", ts).Err(err).Msg("cannot parse terraform plan timestamp")
		return nil
	}
	return &t
}

func variablesToArrayInterface(runtime *plugin.Runtime, variables connection.Variables) []any {
	list := []any{}
	// Sorted: the variables are a map, so ranging it directly listed them in
	// a different order on every scan.
	for _, k := range slices.Sorted(maps.Keys(variables)) {
		v := variables[k]
		// Variable.Value is a json.RawMessage with omitempty, so a variable
		// serialized as {} arrives as nil and json.Unmarshal(nil, ...) fails.
		// Skipping it dropped the variable from the list entirely, so an audit
		// asserting "every declared variable has a value" could not see the one
		// that does not. Emit it with a null value instead.
		// A null entry (`"x": null`) has no value either.
		var value any
		if v != nil && len(v.Value) > 0 {
			if err := json.Unmarshal(v.Value, &value); err != nil {
				log.Warn().Str("variable", k).Err(err).Msg("cannot decode terraform plan variable value")
				value = nil
			}
		}

		variable, err := CreateResource(runtime, "terraform.plan.variable", map[string]*llx.RawData{
			"name":  llx.StringData(k),
			"value": llx.DictData(value),
		})
		if err != nil {
			log.Error().Str("variable", k).Err(err).Msg("cannot create terraform plan variable")
			continue
		}

		list = append(list, variable)
	}

	return list
}

// proposedChangeID mirrors mqlTerraformPlanProposedChange.id() for the
// resource_changes list. The creator passes it explicitly because the deposed
// key lives on the parent resource change, not on the proposal's own fields,
// and because drift and deferred entries need their scope in the id.
func proposedChangeID(scope changeScope, address, deposed string) string {
	return scopedChangeID("terraform.plan.proposedChange", scope, address, deposed)
}

// resourceChangeID mirrors mqlTerraformPlanResourceChange.id() for the
// resource_changes list and adds the scope for the others.
func resourceChangeID(scope changeScope, address, deposed string) string {
	return scopedChangeID("terraform.plan.resourceChange", scope, address, deposed)
}

func scopedChangeID(prefix string, scope changeScope, address, deposed string) string {
	id := prefix
	if scope != changeScopeResource {
		id += "/" + string(scope)
	}
	id += "/address/" + address
	if deposed != "" {
		id += "/deposed/" + deposed
	}
	return id
}

func (t *mqlTerraformPlanOutputChange) id() (string, error) {
	return "terraform.plan.outputChange/" + t.Name.Data, nil
}
