// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"slices"
	"strings"

	"github.com/databricks/databricks-sdk-go/service/catalog"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// Unity Catalog ABAC policies. A policy is listed on the securable it is
// defined on; inherited policies are left out so each policy appears once,
// under the securable that owns it.

type mqlDatabricksPolicyInternal struct {
	// cacheFunctionName is the fully qualified name of the row filter or
	// column mask function, empty for other policy types.
	cacheFunctionName string
}

func (r *mqlDatabricksCatalog) policies() ([]any, error) {
	return listPolicies(r.MqlRuntime, catalog.SecurableTypeCatalog, r.FullName.Data)
}

func (r *mqlDatabricksSchema) policies() ([]any, error) {
	return listPolicies(r.MqlRuntime, catalog.SecurableTypeSchema, r.FullName.Data)
}

func (r *mqlDatabricksTable) policies() ([]any, error) {
	return listPolicies(r.MqlRuntime, catalog.SecurableTypeTable, r.FullName.Data)
}

func listPolicies(runtime *plugin.Runtime, securableType catalog.SecurableType, fullName string) ([]any, error) {
	ws, err := workspaceClient(runtime)
	if err != nil {
		return nil, err
	}
	// ListPoliciesAll follows next_page_token until it is absent, including
	// across pages that carry no policies.
	list, err := ws.Policies.ListPoliciesAll(context.Background(), catalog.ListPoliciesRequest{
		OnSecurableType:     string(securableType),
		OnSecurableFullname: fullName,
	})
	if err != nil {
		return nil, classifyDatabricksError(err)
	}
	out := make([]any, 0, len(list))
	for i := range list {
		res, err := CreateResource(runtime, "databricks.policy", policyFields(list[i]))
		if err != nil {
			return nil, err
		}
		res.(*mqlDatabricksPolicy).cacheFunctionName = policyFunctionName(list[i])
		out = append(out, res)
	}
	return out, nil
}

// policyFunctionName is the row filter or column mask function a policy runs,
// empty for other policy types.
func policyFunctionName(p catalog.PolicyInfo) string {
	switch {
	case p.RowFilter != nil:
		return p.RowFilter.FunctionName
	case p.ColumnMask != nil:
		return p.ColumnMask.FunctionName
	}
	return ""
}

// functionArgumentDicts maps the arguments a row filter or column mask
// function receives, keeping the order the function takes them.
func functionArgumentDicts(args []catalog.FunctionArgument) []any {
	out := make([]any, 0, len(args))
	for i := range args {
		entry := map[string]any{}
		if args[i].Alias != "" {
			entry["alias"] = args[i].Alias
		}
		if args[i].Constant != "" || slices.Contains(args[i].ForceSendFields, "Constant") {
			entry["constant"] = args[i].Constant
		}
		out = append(out, entry)
	}
	return out
}

// serviceEvaluatorOf names the kind of evaluator a service policy runs. The
// options are a union in which exactly one evaluator is set.
func serviceEvaluatorOf(s *catalog.ServiceOptions) string {
	if s == nil {
		return ""
	}
	switch {
	case s.Builtin != nil && s.Builtin.LlmJudge != nil:
		return "builtin_llm_judge"
	case s.Builtin != nil && s.Builtin.SensitiveData != nil:
		return "builtin_sensitive_data"
	case s.Custom != nil && s.Custom.LlmJudge != nil:
		return "custom_llm_judge"
	case s.Custom != nil && s.Custom.PythonFunction != nil:
		return "custom_python_function"
	case s.Custom != nil && s.Custom.SqlFunction != nil:
		return "custom_sql_function"
	case s.External != nil:
		return "external"
	}
	return ""
}

// policyFields maps one ABAC policy to its MQL fields.
func policyFields(p catalog.PolicyInfo) map[string]*llx.RawData {
	matchColumns := make([]any, 0, len(p.MatchColumns))
	for i := range p.MatchColumns {
		entry := map[string]any{"condition": p.MatchColumns[i].Condition}
		if p.MatchColumns[i].Alias != "" {
			entry["alias"] = p.MatchColumns[i].Alias
		}
		matchColumns = append(matchColumns, entry)
	}

	governedTags := make([]any, 0, len(p.GovernedTags))
	for i := range p.GovernedTags {
		entry := map[string]any{"tagKey": p.GovernedTags[i].TagKey}
		if p.GovernedTags[i].TagValue != "" {
			entry["tagValue"] = p.GovernedTags[i].TagValue
		}
		governedTags = append(governedTags, entry)
	}

	maskedColumn := ""
	var using []catalog.FunctionArgument
	switch {
	case p.RowFilter != nil:
		using = p.RowFilter.Using
	case p.ColumnMask != nil:
		maskedColumn = p.ColumnMask.OnColumn
		using = p.ColumnMask.Using
	}

	granted := []any{}
	if p.Grant != nil {
		granted = strSlice(p.Grant.Privileges)
	}
	denied := []any{}
	if p.Deny != nil {
		denied = strSlice(p.Deny.Privileges)
	}

	serviceMode := ""
	servicePhases := []any{}
	serviceRank := llx.NilData
	if s := p.Service; s != nil {
		serviceMode = string(s.Mode)
		for _, ph := range s.Phases {
			servicePhases = append(servicePhases, string(ph))
		}
		if s.Rank > 0 {
			serviceRank = llx.IntData(int64(s.Rank))
		}
	}

	return map[string]*llx.RawData{
		"__id":                llx.StringData("databricks.policy/" + p.Id),
		"id":                  llx.StringData(p.Id),
		"name":                llx.StringData(p.Name),
		"policyType":          llx.StringData(string(p.PolicyType)),
		"comment":             llx.StringData(p.Comment),
		"onSecurableType":     llx.StringData(string(p.OnSecurableType)),
		"onSecurableFullName": llx.StringData(p.OnSecurableFullname),
		"forSecurableType":    llx.StringData(string(p.ForSecurableType)),
		"toPrincipals":        llx.ArrayData(strSlice(p.ToPrincipals), types.String),
		"exceptPrincipals":    llx.ArrayData(strSlice(p.ExceptPrincipals), types.String),
		"whenCondition":       llx.StringData(p.WhenCondition),
		"matchColumns":        llx.ArrayData(matchColumns, types.Dict),
		"governedTags":        llx.ArrayData(governedTags, types.Dict),
		"maskedColumn":        llx.StringData(maskedColumn),
		"functionArguments":   llx.ArrayData(functionArgumentDicts(using), types.Dict),
		"grantedPrivileges":   llx.ArrayData(granted, types.String),
		"deniedPrivileges":    llx.ArrayData(denied, types.String),
		"serviceMode":         llx.StringData(serviceMode),
		"servicePhases":       llx.ArrayData(servicePhases, types.String),
		"serviceRank":         serviceRank,
		"serviceEvaluator":    llx.StringData(serviceEvaluatorOf(p.Service)),
		"createdBy":           llx.StringData(p.CreatedBy),
		"createdAt":           llx.TimeDataPtr(epochMsTime(p.CreatedAt)),
		"updatedBy":           llx.StringData(p.UpdatedBy),
		"updatedAt":           llx.TimeDataPtr(epochMsTime(p.UpdatedAt)),
	}
}

// policySecurableIs reports whether the policy is defined on a securable of
// the given type. Securable types arrive in upper case from the API.
func (r *mqlDatabricksPolicy) policySecurableIs(t catalog.SecurableType) bool {
	return strings.EqualFold(r.OnSecurableType.Data, string(t)) && r.OnSecurableFullName.Data != ""
}

func (r *mqlDatabricksPolicy) catalog() (*mqlDatabricksCatalog, error) {
	if !r.policySecurableIs(catalog.SecurableTypeCatalog) {
		r.Catalog.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return databricksCatalogByName(r.MqlRuntime, r.OnSecurableFullName.Data)
}

func (r *mqlDatabricksPolicy) schema() (*mqlDatabricksSchema, error) {
	if !r.policySecurableIs(catalog.SecurableTypeSchema) {
		r.Schema.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	catalogName, schemaName, ok := strings.Cut(r.OnSecurableFullName.Data, ".")
	if !ok {
		r.Schema.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	s, err := databricksSchemaByName(r.MqlRuntime, catalogName, schemaName)
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.Schema.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return s, nil
}

func (r *mqlDatabricksPolicy) table() (*mqlDatabricksTable, error) {
	if !r.policySecurableIs(catalog.SecurableTypeTable) {
		r.Table.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	fullName := r.OnSecurableFullName.Data
	if cached, ok := r.MqlRuntime.Resources.Get("databricks.table\x00databricks.table/" + fullName); ok {
		if t, ok := cached.(*mqlDatabricksTable); ok {
			return t, nil
		}
	}
	t, err := NewResource(r.MqlRuntime, "databricks.table", map[string]*llx.RawData{
		"fullName": llx.StringData(fullName),
	})
	if err != nil {
		return nil, err
	}
	return t.(*mqlDatabricksTable), nil
}

// function resolves the row filter or column mask function against the
// functions its schema lists, one list per schema for the scan.
func (r *mqlDatabricksPolicy) function() (*mqlDatabricksFunction, error) {
	fn, err := resolveFunctionByFullName(r.MqlRuntime, r.cacheFunctionName)
	if err != nil {
		return nil, err
	}
	if fn == nil {
		r.Function.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return fn, nil
}
