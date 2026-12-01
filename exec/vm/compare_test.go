// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package vm_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	. "go.mondoo.com/mql/exec/vm"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/mqlr/lrcore"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
)

// surveyValue makes a result comparable: a resource is what it is called and
// its id, not a pointer.
func surveyValue(v any) any {
	switch x := v.(type) {
	case llx.Resource:
		return "resource " + x.MqlName() + " " + x.MqlID()
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = surveyValue(x[i])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, el := range x {
			out[k] = surveyValue(el)
		}
		return out
	case *llx.RawData:
		// An entry of a block. What failed is compared as having failed.
		if x.Error != nil {
			return "failed"
		}
		return []any{"value", surveyValue(x.Value)}
	case *Record:
		return surveyValue(ClassicValue(x))
	}
	return v
}

// surveyVerdict is what a scan makes of a result.
func surveyVerdict(d *llx.RawData) string {
	holds, judged := d.IsSuccess()
	switch {
	case !judged:
		return "nothing to say"
	case holds:
		return "holds"
	}
	return "fails"
}

// surveySchema is the schema of every provider in this repository, plus the
// schemas of installed providers found under extra (a providers directory with
// <name>/<name>.resources.json) for providers that are not in the repository.
func surveySchema(t *testing.T, extra []string) *resources.Schema {
	schema := &resources.Schema{Resources: map[string]*resources.ResourceInfo{}}
	have := map[string]bool{}
	lrs, _ := filepath.Glob("../../providers/*/resources/*.lr")
	sort.Strings(lrs)
	for _, path := range lrs {
		name := strings.TrimSuffix(filepath.Base(path), ".lr")
		if filepath.Base(filepath.Dir(filepath.Dir(path))) != name {
			continue
		}
		ast, err := lrcore.Resolve(path, func(p string) ([]byte, error) { return os.ReadFile(p) })
		if err != nil {
			t.Logf("schema %s: %v", name, err)
			continue
		}
		s, err := lrcore.Schema(ast)
		if err != nil {
			t.Logf("schema %s: %v", name, err)
			continue
		}
		schema.Add(s)
		have[name] = true
	}
	for _, dir := range extra {
		files, _ := filepath.Glob(filepath.Join(dir, "*", "*.resources.json"))
		sort.Strings(files)
		for _, path := range files {
			name := strings.TrimSuffix(filepath.Base(path), ".resources.json")
			if have[name] {
				continue
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			s := &resources.Schema{}
			if err := json.Unmarshal(raw, s); err != nil {
				t.Logf("schema %s: %v", path, err)
				continue
			}
			schema.Add(s)
			have[name] = true
		}
	}
	t.Logf("schema: %d providers, %d resources", len(have), len(schema.Resources))
	return schema
}
