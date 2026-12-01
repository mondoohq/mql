// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package vm_test

import (
	"encoding/json"
	"errors"
	"fmt"
	. "go.mondoo.com/mql/exec/vm"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/exec"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/mqlr/lrcore"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
	"go.mondoo.com/mql/types"
	"gopkg.in/yaml.v3"
)

// surveyQuery is one piece of MQL found in a bundle file.
type surveyQuery struct {
	file, uid, kind string // kind: check, filter, prop
	mql             string
	props           map[string]string // name -> MQL of the properties it declares
}

// surveyCollect finds every piece of MQL in the *.mql.yaml files under the
// given paths. It does not interpret the bundle format beyond that: any
// mapping with an `mql` key is a query, a `filters` string is a filter.
func surveyCollect(t *testing.T, paths []string) []surveyQuery {
	var out []surveyQuery
	for _, root := range paths {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".mql.yaml") {
				return err
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var doc any
			if err := yaml.Unmarshal(raw, &doc); err != nil {
				t.Logf("skip %s: %v", path, err)
				return nil
			}
			fileProps := map[string]string{}
			var found []surveyQuery
			var walk func(n any, kind string)
			walk = func(n any, kind string) {
				switch v := n.(type) {
				case []any:
					for _, el := range v {
						walk(el, kind)
					}
				case map[string]any:
					uid, _ := v["uid"].(string)
					var props map[string]string
					if list, ok := v["props"].([]any); ok {
						for _, p := range list {
							pm, _ := p.(map[string]any)
							name, _ := pm["uid"].(string)
							code, _ := pm["mql"].(string)
							if name != "" && code != "" {
								if props == nil {
									props = map[string]string{}
								}
								props[name], fileProps[name] = code, code
							}
						}
					}
					if code, ok := v["mql"].(string); ok && strings.TrimSpace(code) != "" {
						found = append(found, surveyQuery{file: filepath.Base(path), uid: uid, kind: kind, mql: code, props: props})
					}
					for key, child := range v {
						switch key {
						case "props":
							walk(child, "prop")
						case "filters":
							if code, ok := child.(string); ok && strings.TrimSpace(code) != "" {
								found = append(found, surveyQuery{file: filepath.Base(path), uid: uid, kind: "filter", mql: code})
							}
							walk(child, "filter")
						default:
							walk(child, kind)
						}
					}
				}
			}
			walk(doc, "check")
			for i := range found {
				// A property declared elsewhere in the file is still known.
				if found[i].props == nil {
					found[i].props = fileProps
				}
			}
			out = append(out, found...)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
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

// surveyCompile compiles a query the way a policy bundle is compiled: its
// properties first, to learn their types.
func surveyCompile(q surveyQuery, conf mqlc.CompilerConfig) (*llx.CodeBundle, error) {
	props := mqlc.SimpleProps{}
	for name, code := range q.props {
		if !strings.Contains(q.mql, "props."+name) {
			continue
		}
		bundle, err := mqlc.Compile(code, nil, conf)
		if err != nil {
			return nil, fmt.Errorf("property %s: %w", name, err)
		}
		typ := types.Any
		if eps := bundle.CodeV2.Entrypoints(); len(eps) == 1 {
			typ = bundle.CodeV2.Chunk(eps[0]).Type()
		}
		props[name] = &llx.Primitive{Type: string(typ)}
	}
	return mqlc.Compile(q.mql, props, conf)
}

var surveyResourceName = regexp.MustCompile(`on resource \S+`)

// surveyReason turns a refusal into a class of refusals.
func surveyReason(err error) string {
	msg := strings.TrimPrefix(err.Error(), ErrUnsupported.Error()+": ")
	return surveyResourceName.ReplaceAllString(msg, "on a resource")
}

func surveyClass(t types.Type) string {
	switch {
	case t.IsResource():
		return "resource"
	case t.IsArray():
		return "array"
	case t.IsMap():
		return "map"
	case t.IsFunction():
		return "block"
	}
	return t.Label()
}

// surveyFeatures lists what a piece of compiled code is made of: every call,
// by what it is called on. `users.where(...)` and `groups.where(...)` are the
// same feature; `string == string` and `int == int` are not.
func surveyFeatures(code *llx.CodeV2, schema resources.ResourcesSchema) map[string]bool {
	c := NewInspector(code, schema)
	out := map[string]bool{}

	// Only code a result depends on counts; the vm does not emit the rest.
	reached := map[uint64]bool{}
	var reach func(ref uint64)
	reachArg := func(p *llx.Primitive) {
		var visit func(p *llx.Primitive)
		visit = func(p *llx.Primitive) {
			if p == nil {
				return
			}
			t := types.Type(p.Type)
			if ref, ok := p.RefV2(); ok && t == types.Ref {
				reach(ref)
			} else if ok && t.IsFunction() {
				if index := ref >> 32; index != 0 && index <= uint64(len(code.Blocks)) {
					for _, ep := range code.Blocks[index-1].Entrypoints {
						reach(ep)
					}
				}
			}
			for _, el := range p.Array {
				visit(el)
			}
			for _, el := range p.Map {
				visit(el)
			}
		}
		visit(p)
	}
	reach = func(ref uint64) {
		if reached[ref] {
			return
		}
		chunk, err := c.Chunk(ref)
		if err != nil {
			return
		}
		reached[ref] = true
		if chunk.Call == llx.Chunk_PRIMITIVE {
			reachArg(chunk.Primitive)
			return
		}
		if f := chunk.Function; f != nil {
			if f.Binding != 0 {
				reach(f.Binding)
			}
			for _, a := range f.Args {
				reachArg(a)
			}
		}
	}
	for _, ep := range code.Blocks[0].Entrypoints {
		reach(ep)
	}

	for bi, block := range code.Blocks {
		for ci, chunk := range block.Chunks {
			if !reached[uint64(bi+1)<<32|uint64(ci+1)] {
				continue
			}
			if chunk.Call == llx.Chunk_PRIMITIVE {
				if p := chunk.Primitive; p != nil && types.Type(p.Type).IsMap() {
					out["literal map"] = true
				}
				continue
			}
			f := chunk.Function
			if f == nil || f.Binding == 0 {
				if schema.Lookup(chunk.Id) != nil {
					out["create resource"] = true
				} else {
					out["call "+chunk.Id] = true
				}
				continue
			}
			bt := c.TypeOf(f.Binding)
			op, rt := SplitOp(chunk.Id)
			switch {
			case bt.IsResource():
				info := schema.Lookup(bt.ResourceName())
				if info != nil && info.Fields[chunk.Id] != nil && len(f.Args) == 0 {
					out["resource.field"] = true
				} else {
					out["resource."+op] = true
				}
			case rt != types.Unset:
				out[surveyClass(bt)+" "+op+" "+surveyClass(rt)] = true
			default:
				out[surveyClass(bt)+"."+op] = true
			}
			for _, a := range f.Args {
				if at := types.Type(a.Type); at.IsFunction() && op != "where" && op != "$whereNot" && op != "map" {
					out["block passed to "+op] = true
				}
			}
		}
	}
	return out
}

// TestSurvey reports how much of a body of MQL the vm takes and what keeps
// the rest out. It needs MQL_SURVEY, a list of files or directories with
// *.mql.yaml bundles. MQL_SURVEY_SCHEMAS may list directories of installed
// providers to take further schemas from. MQL_SURVEY_OUT names a file the
// per-query result is written to.
func TestSurvey(t *testing.T) {
	where := os.Getenv("MQL_SURVEY")
	if where == "" {
		t.Skip("set MQL_SURVEY to a directory of *.mql.yaml bundles")
	}
	schema := surveySchema(t, filepath.SplitList(os.Getenv("MQL_SURVEY_SCHEMAS")))
	conf := mqlc.NewConfig(schema, mql.DefaultFeatures)
	all := surveyCollect(t, filepath.SplitList(where))

	// The same text is often in several bundles; it is counted once.
	seen := map[string]bool{}
	var queries []surveyQuery
	for _, q := range all {
		key := q.kind + "\x00" + q.mql
		if !seen[key] {
			seen[key] = true
			queries = append(queries, q)
		}
	}

	type outcome struct {
		q        surveyQuery
		status   string // vm, refused, mqlc
		reason   string
		features map[string]bool
	}
	var results []outcome
	known := map[string]bool{}
	withoutDatapointsOnly, datapointReasons := map[string]int{}, map[string]int{}
	for _, q := range queries {
		bundle, err := surveyCompile(q, conf)
		if err != nil {
			results = append(results, outcome{q: q, status: "mqlc", reason: err.Error()})
			continue
		}
		o := outcome{q: q, features: surveyFeatures(bundle.CodeV2, schema)}
		if _, err := Compile(bundle.CodeV2, schema); err == nil {
			o.status = "vm"
			if _, err := CompileWith(bundle.CodeV2, schema, Options{Datapoints: true}); err != nil {
				withoutDatapointsOnly[q.kind]++
				datapointReasons[surveyReason(err)]++
			}
			for f := range o.features {
				known[f] = true
			}
		} else if errors.Is(err, ErrUnsupported) {
			o.status, o.reason = "refused", surveyReason(err)
		} else {
			o.status, o.reason = "refused", "error: "+err.Error()
		}
		results = append(results, o)
	}

	var sb strings.Builder
	kinds := []string{"check", "filter", "prop"}
	count := map[string]map[string]int{}
	for _, o := range results {
		if count[o.q.kind] == nil {
			count[o.q.kind] = map[string]int{}
		}
		count[o.q.kind][o.status]++
	}
	fmt.Fprintf(&sb, "%d pieces of MQL, %d distinct\n\n", len(all), len(queries))
	fmt.Fprintf(&sb, "%-8s %8s %8s %8s %8s %7s\n", "kind", "distinct", "vm", "refused", "no-mqlc", "share")
	for _, k := range kinds {
		c := count[k]
		compiled := c["vm"] + c["refused"]
		share := 0.0
		if compiled != 0 {
			share = 100 * float64(c["vm"]) / float64(compiled)
		}
		fmt.Fprintf(&sb, "%-8s %8d %8d %8d %8d %6.1f%%\n", k, compiled+c["mqlc"], c["vm"], c["refused"], c["mqlc"], share)
	}

	fmt.Fprintf(&sb, "\naccepted, but refused with datapoints: %v\n", withoutDatapointsOnly)

	top := func(title string, m map[string]int, n int) {
		type kv struct {
			k string
			v int
		}
		var list []kv
		for k, v := range m {
			list = append(list, kv{k, v})
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].v != list[j].v {
				return list[i].v > list[j].v
			}
			return list[i].k < list[j].k
		})
		fmt.Fprintf(&sb, "\n%s\n", title)
		for i, e := range list {
			if i == n {
				fmt.Fprintf(&sb, "  ... %d more\n", len(list)-n)
				break
			}
			fmt.Fprintf(&sb, "%7d  %s\n", e.v, e.k)
		}
	}

	for _, kind := range []string{"check", "filter"} {
		first := map[string]int{}
		missing := map[string]int{}
		alone := map[string]int{}
		var sets []map[string]bool
		nothingMissing := map[string]int{}
		for _, o := range results {
			if o.q.kind != kind || o.status != "refused" {
				continue
			}
			first[o.reason]++
			need := map[string]bool{}
			for f := range o.features {
				if !known[f] {
					need[f] = true
					missing[f]++
				}
			}
			if len(need) == 1 {
				for f := range need {
					alone[f]++
				}
			}
			if len(need) == 0 {
				nothingMissing[o.reason]++
			}
			sets = append(sets, need)
		}
		if len(sets) == 0 {
			continue
		}
		top(fmt.Sprintf("[%s] first thing the compiler refused", kind), first, 40)
		top(fmt.Sprintf("[%s] features no accepted query uses: refused queries that use them", kind), missing, 60)
		top(fmt.Sprintf("[%s] ... and queries where it is the only such feature", kind), alone, 30)
		top(fmt.Sprintf("[%s] refused although every feature is used by an accepted query", kind), nothingMissing, 20)

		// What adding features in the order of their frequency would unlock.
		type kv struct {
			k string
			v int
		}
		var order []kv
		for k, v := range missing {
			order = append(order, kv{k, v})
		}
		sort.Slice(order, func(i, j int) bool {
			if order[i].v != order[j].v {
				return order[i].v > order[j].v
			}
			return order[i].k < order[j].k
		})
		fmt.Fprintf(&sb, "\n[%s] refused queries whose missing features are all among the first n\n", kind)
		added := map[string]bool{}
		for i, e := range order {
			added[e.k] = true
			n := 0
			for _, need := range sets {
				if len(need) == 0 {
					continue
				}
				ok := true
				for f := range need {
					if !added[f] {
						ok = false
						break
					}
				}
				if ok {
					n++
				}
			}
			if i < 40 || i == len(order)-1 {
				fmt.Fprintf(&sb, "%4d %6d  + %s\n", i+1, n, e.k)
			}
		}
	}

	if len(datapointReasons) != 0 {
		top("what keeps a query out only when its datapoints are wanted", datapointReasons, 15)
	}

	mqlcErrs := map[string]int{}
	for _, o := range results {
		if o.status == "mqlc" {
			msg := o.reason
			if len(msg) > 90 {
				msg = msg[:90]
			}
			mqlcErrs[o.q.file+": "+msg]++
		}
	}
	top("did not compile with mqlc (schema missing here, or outdated content)", mqlcErrs, 15)
	t.Log("\n" + sb.String())

	if out := os.Getenv("MQL_SURVEY_OUT"); out != "" {
		var lines strings.Builder
		for _, o := range results {
			feats := make([]string, 0, len(o.features))
			for f := range o.features {
				if !known[f] {
					feats = append(feats, f)
				}
			}
			sort.Strings(feats)
			fmt.Fprintf(&lines, "%s\t%s\t%s\t%s\t%s\t%s\n", o.status, o.q.kind, o.q.file, o.q.uid, o.reason, strings.Join(feats, "; "))
		}
		if err := os.WriteFile(out, []byte(lines.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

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

// TestSurveyDifferential runs every query of MQL_SURVEY the vm accepts with
// both executors on recorded systems and reports where they differ.
func TestSurveyDifferential(t *testing.T) {
	where := os.Getenv("MQL_SURVEY")
	if where == "" {
		t.Skip("set MQL_SURVEY to a directory of *.mql.yaml bundles")
	}
	all := surveyCollect(t, filepath.SplitList(where))
	seen := map[string]bool{}
	var queries []surveyQuery
	for _, q := range all {
		if q.kind != "prop" && !seen[q.mql] {
			seen[q.mql] = true
			queries = append(queries, q)
		}
	}

	recordings := []struct {
		name string
		rt   func() llx.Runtime
	}{
		{"linux", testutils.LinuxMock},
		{"windows", testutils.WindowsMock},
		{"kubelet", testutils.KubeletMock},
		{"kubelet-aks", testutils.KubeletAKSMock},
		{"kubelet-eks", testutils.KubeletEKSMock},
	}
	var report strings.Builder
	for _, rec := range recordings {
		rt := rec.rt()
		conf := mqlc.NewConfigFrom(rt, mql.DefaultFeatures)
		data := FromRuntime(rt)
		machine := &Machine{}

		tally := map[string]int{}
		answers := map[string]int{}
		var classicTime, vmTime time.Duration
		var diffs []string
		for _, q := range queries {
			// The properties a query reads are computed first, as a scan
			// does, and both executors are given the same values.
			types, props := mqlc.SimpleProps{}, map[string]*llx.Primitive{}
			usable := true
			for name, code := range q.props {
				if !strings.Contains(q.mql, "props."+name) {
					continue
				}
				bundle, err := mqlc.Compile(code, nil, conf)
				if err != nil {
					usable = false
					break
				}
				raw, err := exec.ExecuteCode(rt, bundle, nil, mql.DefaultFeatures)
				results := llx.ReturnValuesV2(bundle, func(checksum string) (*llx.RawResult, bool) {
					res, ok := raw[checksum]
					return res, ok
				})
				if err != nil || len(results) != 1 || results[0].Data.Error != nil {
					usable = false
					break
				}
				value := results[0].Data.Result().Data
				types[name], props[name] = &llx.Primitive{Type: value.Type}, value
			}
			if !usable {
				tally["its properties cannot be computed here"]++
				continue
			}
			machine.Props = props

			bundle, err := mqlc.Compile(q.mql, types, conf)
			if err != nil {
				tally["not for this schema"]++
				continue
			}
			// The program is compiled the way a caller that wants the classic
			// executor's report compiles it: with datapoints.
			program, err := CompileWith(bundle.CodeV2, rt.Schema(), Options{Datapoints: true})
			if err != nil {
				tally["refused by the vm"]++
				continue
			}
			plain, err := Compile(bundle.CodeV2, rt.Schema())
			if err != nil {
				tally["DIFF refused without datapoints only"]++
				continue
			}

			// Everything the classic executor reports, by checksum.
			runClassic := func() (map[string]*llx.RawData, error) {
				raw, err := exec.ExecuteCode(rt, bundle, props, mql.DefaultFeatures)
				if err != nil {
					return nil, err
				}
				out := make(map[string]*llx.RawData, len(raw))
				for checksum, res := range raw {
					out[checksum] = res.Data
				}
				return out, nil
			}

			// The first run of each fills the runtime's caches; the second is
			// the one that is timed.
			want, wantErr := runClassic()
			results, gotErr := machine.Run(program, data)
			got := program.Classic(results)
			start := time.Now()
			_, _ = runClassic()
			classicTime += time.Since(start)
			start = time.Now()
			_, _ = machine.Run(program, data)
			vmTime += time.Since(start)
			// Without datapoints the statements have to give the same.
			plainResults, plainErr := machine.Run(plain, data)

			outcome := "same"
			describe := func(format string, args ...any) {
				diffs = append(diffs, strings.TrimSpace(q.mql)+"\n    "+fmt.Sprintf(format, args...))
			}
			switch {
			case wantErr != nil && gotErr != nil:
				outcome = "neither runs"
			case wantErr != nil:
				outcome = "DIFF only classic does not run"
				describe("classic: %v", wantErr)
			case gotErr != nil || plainErr != nil:
				outcome = "DIFF only the vm does not run"
				describe("vm: %v %v", gotErr, plainErr)
			default:
				failed := 0
				for i, checksum := range program.Checksums {
					kind := "result"
					if i >= program.Entrypoints {
						kind = "datapoint"
					}
					w, g := want[checksum], got[checksum].Data
					if w == nil {
						outcome = "DIFF classic does not report a " + kind
						describe("%s %d\n    vm: %v", kind, i, surveyValue(g))
						break
					}
					if i < program.Entrypoints && !HasRecord(plainResults[i].Value) && !HasRecord(results[i].Value) {
						p := plainResults[i]
						if (p.Err != nil) != (g.Error != nil) || (p.Err == nil && !assert.ObjectsAreEqual(surveyValue(p.Value), surveyValue(g.Value))) {
							outcome = "DIFF the vm gives another result without datapoints"
							describe("result %d\n    with: %v %v\n    without: %v %v", i, surveyValue(g.Value), g.Error, surveyValue(p.Value), p.Err)
							break
						}
					}
					switch {
					case w.Error != nil && g.Error != nil:
						if i < program.Entrypoints {
							failed++
						}
						continue
					case w.Error != nil:
						outcome = "DIFF only classic fails a " + kind
						describe("%s %d\n    classic: %v\n    vm: %v", kind, i, w.Error, surveyValue(g.Value))
					case g.Error != nil:
						outcome = "DIFF only the vm fails a " + kind
						describe("%s %d\n    classic: %v\n    vm: %v", kind, i, surveyValue(w.Value), g.Error)
					case !assert.ObjectsAreEqual(surveyValue(w.Value), surveyValue(g.Value)):
						outcome = "DIFF value of a " + kind
						describe("%s %d\n    classic: %v\n    vm: %v", kind, i, surveyValue(w.Value), surveyValue(g.Value))
					case surveyVerdict(w) != surveyVerdict(g):
						// What a scan makes of the result: pass, fail, or
						// nothing to say.
						outcome = "DIFF verdict on a " + kind
						describe("%s %d\n    classic: %s\n    vm: %s", kind, i, surveyVerdict(w), surveyVerdict(g))
					default:
						if i < program.Entrypoints {
							switch v := g.Value.(type) {
							case bool:
								answers[map[bool]string{true: "true", false: "false"}[v]]++
							case nil:
								answers["null"]++
							case map[string]any:
								answers["block"]++
							default:
								answers["other value"]++
							}
						}
						continue
					}
					break
				}
				if outcome == "same" && failed == program.Entrypoints {
					outcome = "same: every result fails in both"
				} else if outcome == "same" && failed != 0 {
					outcome = "same: some results fail in both"
				}
			}
			tally[outcome]++
		}

		fmt.Fprintf(&report, "\n%s\n", rec.name)
		keys := make([]string, 0, len(tally))
		for k := range tally {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&report, "%7d  %s\n", tally[k], k)
		}
		fmt.Fprintf(&report, "         answers where both agree: %v\n", answers)
		fmt.Fprintf(&report, "         second run of everything: classic %v, vm %v\n", classicTime.Round(time.Millisecond), vmTime.Round(time.Millisecond))
		for i, d := range diffs {
			if i == 25 {
				fmt.Fprintf(&report, "  ... %d more differences\n", len(diffs)-i)
				break
			}
			fmt.Fprintf(&report, "  %s\n", d)
		}
	}
	t.Log(report.String())
}
