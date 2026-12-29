// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build debugtest

package vm_test

import (
	"fmt"
	"math/rand"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/exec"
	. "go.mondoo.com/mql/exec/vm"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
	"go.mondoo.com/mql/types"
)

// The queries of policies are the shapes people write. This makes up
// queries nobody wrote: expressions put together at random from values of
// every type, the operators, and the functions on strings, lists and dicts,
// with the types meeting in whatever pairs chance gives. Each one the
// compiler accepts is run by both executors on the recorded Linux system,
// and what they report has to be the same.

const fuzzDoc = `parse.json(content: '{"n": 1, "z": 0, "fl": 1.5, "s": "Text", "num": "5", "e": "", "t": true, "f": false, ` +
	`"zero": null, "m": {"k": "v", "n": 2}, "em": {}, "l": [1, 2, 3], "ls": ["a", "b"], "el": [], ` +
	`"objs": [{"name": "a", "on": true}, {"name": "b", "on": false}]}').params`

// fuzzList is a list of resources of a recorded system, with the fields of
// its elements a query can ask for, by kind.
type fuzzList struct {
	list                 string
	ints, strings, bools []string
}

// fuzzSystem is a recorded system: what there is to ask it.
type fuzzSystem struct {
	runtime func() llx.Runtime
	lists   []fuzzList
	// atoms are values of the system by kind, next to the ones every
	// system has.
	atoms map[string][]string
}

var fuzzSystems = map[string]fuzzSystem{
	"linux": {
		runtime: testutils.LinuxMock,
		lists: []fuzzList{
			{"users", []string{"uid", "gid"}, []string{"name", "shell", "home"}, []string{"enabled"}},
			{"groups", []string{"gid"}, []string{"name"}, nil},
			{"packages", nil, []string{"name", "version", "arch"}, []string{"installed"}},
			{"services", nil, []string{"name", "type"}, []string{"running", "enabled", "installed"}},
			{"processes", []string{"pid"}, []string{"executable", "command", "state"}, nil},
			{"mount.list", nil, []string{"device", "path", "fstype"}, nil},
			{"kernel.modules", nil, []string{"name", "size"}, []string{"loaded"}},
		},
		atoms: map[string][]string{
			"bool":   {"user(uid: 0).enabled", `package("bash").installed`, `service("sshd").running`, `file("/etc/passwd").exists`},
			"int":    {"user(uid: 0).uid", "users.length", "packages.length", `file("/etc/passwd").size`},
			"string": {"user(uid: 0).name", `sshd.config.params["Port"]`, `sshd.config.params["Missing"]`, "user(uid: 0).shell", `package("bash").version`, `file("/etc/passwd").permissions.mode`},
			"list":   {"users.map(name)", "users.map(uid)", "users.list", "sshd.config.ciphers", "groups.map(name)", "packages.map(name)"},
			"dict":   nil,
		},
	},
	"kubelet": {
		runtime: testutils.KubeletMock,
		lists: []fuzzList{
			{"processes", []string{"pid"}, []string{"executable", "command", "state"}, nil},
		},
		atoms: map[string][]string{
			"bool":   {"kubelet.anonymousAuthEnabled", "kubelet.protectKernelDefaults", "kubelet.configFile.exists"},
			"int":    {"kubelet.readOnlyPort", "processes.length", "kubelet.process.pid"},
			"string": {"kubelet.authorizationMode", "kubelet.clientCAFile", "kubelet.version", "kubelet.configFile.path", "kubelet.process.executable"},
			"dict": {`kubelet.configuration`, `kubelet.configuration["authentication"]`, `kubelet.configuration["authentication"]["anonymous"]["enabled"]`,
				`kubelet.configuration["readOnlyPort"]`, `kubelet.configuration["missing"]`, `kubelet.configuration["tlsCipherSuites"]`},
			"list": {"processes.map(pid)", "processes.list"},
		},
	},
	"kubelet-aks": {runtime: testutils.KubeletAKSMock, atoms: map[string][]string{
		"bool": {"kubelet.anonymousAuthEnabled"}, "string": {"kubelet.authorizationMode", "kubelet.version"},
		"dict": {`kubelet.configuration`, `kubelet.configuration["authentication"]`, `kubelet.configuration["missing"]`},
	}},
	"kubelet-eks": {runtime: testutils.KubeletEKSMock, atoms: map[string][]string{
		"bool": {"kubelet.anonymousAuthEnabled"}, "string": {"kubelet.authorizationMode", "kubelet.version"},
		"dict": {`kubelet.configuration`, `kubelet.configuration["authentication"]`, `kubelet.configuration["missing"]`},
	}},
	// The Windows recording holds two commands and nothing else: what is
	// asked of it is the values every system has.
	"windows": {runtime: testutils.WindowsMock},
}

// fuzzProps are the properties a made-up query may use, and their values.
var fuzzProps = map[string]*llx.Primitive{
	"n":     llx.IntPrimitive(2),
	"zero":  llx.IntPrimitive(0),
	"s":     llx.StringPrimitive("root"),
	"empty": llx.StringPrimitive(""),
	"flag":  llx.BoolPrimitive(true),
	"names": llx.ArrayPrimitiveT([]string{"root", "bin"}, llx.StringPrimitive, types.String),
}

type fuzzer struct {
	r   *rand.Rand
	sys fuzzSystem
}

func (f *fuzzer) pick(options ...string) string { return options[f.r.Intn(len(options))] }

var fuzzKinds = []string{"bool", "int", "float", "string", "regex", "dict", "list", "null", "time", "version"}

var fuzzAtoms = map[string][]string{
	"bool":    {"true", "false", fuzzDoc + `["t"]`, fuzzDoc + `["f"]`, "props.flag"},
	"int":     {"0", "1", "2", "5", "22", "-1", fuzzDoc + `["n"]`, fuzzDoc + `["z"]`, "props.n", "props.zero"},
	"float":   {"0.5", "1.0", "1.5", "2.5", fuzzDoc + `["fl"]`},
	"string":  {`""`, `"a"`, `"root"`, `"Text"`, `"22"`, `"5"`, `"05"`, `"1.5"`, `"true"`, fuzzDoc + `["s"]`, fuzzDoc + `["num"]`, fuzzDoc + `["e"]`, "props.s", "props.empty", "asset.platform", "asset.version"},
	"regex":   {`/a/`, `/^r/`, `/\d+/`, `/^$/`, `/T.xt/`, `/true/`},
	"list":    {"[1, 2, 3]", "[1]", "[]", `["a", "b"]`, `["root"]`, "[true, false]", "[1.5, 2.5]", fuzzDoc + `["l"]`, fuzzDoc + `["ls"]`, "props.names", "asset.family"},
	"time":    {`parse.date("2021-03-04T05:06:07Z")`, `parse.date("1999-12-31T23:59:59Z")`, "time.day", "time.hour", "2 * time.day", "time.day * 0"},
	"version": {`version("1.2.3")`, `version("1.10.0")`, `version("2.0.0-rc1")`, `semver("1.2.3")`},
}

// atom is a value of the kind that needs nothing else.
func (f *fuzzer) atom(kind string) string {
	if kind == "dict" {
		options := []string{`["n"]`, `["s"]`, `["t"]`, `["zero"]`, `["missing"]`, `["m"]`, `["em"]`, `["l"]`, `["ls"]`,
			`["el"]`, `["objs"]`, `["m"]["k"]`, `["m"]["n"]`, `["m"]["missing"]`, `["num"]`, `["fl"]`, `["e"]`}
		if own := f.sys.atoms["dict"]; len(own) != 0 && f.r.Intn(3) == 0 {
			return f.pick(own...)
		}
		return fuzzDoc + f.pick(options...)
	}
	options := fuzzAtoms[kind]
	if own := f.sys.atoms[kind]; len(own) != 0 && f.r.Intn(2) == 0 {
		options = own
	}
	if len(options) == 0 {
		return "null"
	}
	return f.pick(options...)
}

var fuzzCompare = []string{"==", "!=", "<", "<=", ">", ">="}

// expr is an expression that is meant to give a value of the kind. Meant to:
// what the pieces really are is the compiler's to judge, and a query it
// refuses is not a finding.
func (f *fuzzer) expr(kind string, depth int) string {
	if depth <= 0 || f.r.Intn(4) == 0 {
		return f.atom(kind)
	}
	any := func() string { return f.expr(f.pick(fuzzKinds...), depth-1) }
	sub := func(k string) string { return f.expr(k, depth-1) }
	element := func() string {
		return f.pick("_", "_", "_", "_.length", `_["name"]`, `_["on"]`) + " " + f.pick(fuzzCompare...) + " " + any()
	}
	// A list of resources of the system, and something to ask of one of
	// its elements.
	list := fuzzList{list: "[]"}
	if len(f.sys.lists) != 0 {
		list = f.sys.lists[f.r.Intn(len(f.sys.lists))]
	}
	field := func(of []string, fallback string) string {
		if len(of) == 0 {
			return fallback
		}
		return f.pick(of...)
	}
	member := func() string {
		switch f.r.Intn(6) {
		case 0:
			return field(list.ints, "length") + " " + f.pick(fuzzCompare...) + " " + sub("int")
		case 1:
			return field(list.strings, "length") + " " + f.pick(fuzzCompare...) + " " + sub("string")
		case 2:
			return field(list.bools, "true")
		case 3:
			return field(list.strings, "length") + " == " + sub("regex")
		case 4:
			return field(list.strings, "length") + " == null"
		}
		return field(append(append([]string{}, list.ints...), list.strings...), "length") + " " + f.pick(fuzzCompare...) + " " + any()
	}
	switch kind {
	case "bool":
		switch f.r.Intn(18) {
		case 0, 1, 2, 3:
			return any() + " " + f.pick(fuzzCompare...) + " " + any()
		case 4:
			return any() + " " + f.pick("&&", "||") + " " + any()
		case 5:
			return "(" + sub("bool") + ") " + f.pick("&&", "||") + " (" + sub("bool") + ")"
		case 6:
			return sub("string") + ".contains(" + f.pick(sub("string"), sub("regex"), sub("list"), any()) + ")"
		case 7:
			return sub("list") + "." + f.pick("all", "any", "none", "one") + "(" + element() + ")"
		case 8:
			return sub("list") + ".contains(" + f.pick(element(), any()) + ")"
		case 9:
			return any() + " " + f.pick("==", "!=") + " " + f.pick("null", "empty", "[]", `""`)
		case 10:
			return list.list + "." + f.pick("all", "any", "none", "one") + "(" + member() + ")"
		case 11:
			return list.list + ".where(" + member() + ")" + f.pick(".length "+f.pick(fuzzCompare...)+" "+sub("int"), " == empty", " != empty", ".list == []", ".list != []")
		case 12:
			return sub("string") + ".in(" + sub("list") + ")"
		case 13:
			return sub("dict") + "." + f.pick("all", "any", "none", "one", "contains") + "(" + element() + ")"
		case 14:
			return "!(" + sub("bool") + ")"
		case 15:
			return sub("time") + " " + f.pick(fuzzCompare...) + " " + f.pick(sub("time"), any())
		case 16:
			return sub("version") + " " + f.pick(fuzzCompare...) + " " + f.pick(sub("version"), sub("string"), any())
		default:
			return any() + ".length " + f.pick(fuzzCompare...) + " " + sub("int")
		}
	case "int":
		switch f.r.Intn(4) {
		case 0:
			return sub("int") + " " + f.pick("+", "-", "*") + " " + f.pick(sub("int"), any())
		case 1:
			return f.pick(sub("string"), sub("list"), sub("dict")) + ".length"
		case 2:
			return list.list + ".where(" + member() + ").length"
		default:
			return "int(" + any() + ")"
		}
	case "string":
		switch f.r.Intn(5) {
		case 0:
			return sub("string") + " + " + f.pick(sub("string"), any())
		case 1:
			return sub("string") + "." + f.pick("downcase", "upcase", "trim", "camelcase")
		case 2:
			return sub("list") + "." + f.pick("first", "last")
		case 3:
			return sub("string") + `.split("` + f.pick(",", "e", "") + `").` + f.pick("first", "last")
		default:
			return "string(" + any() + ")"
		}
	case "list":
		switch f.r.Intn(7) {
		case 0:
			return sub("list") + ".where(" + element() + ")"
		case 1:
			return sub("list") + ".map(" + f.pick("_", "_.length", "_ + 1", `_ + "x"`, "_ == "+any()) + ")"
		case 2:
			return sub("list") + " + " + sub("list")
		case 3:
			return sub("list") + "." + f.pick("unique", "duplicates", "flat")
		case 4:
			return list.list + ".where(" + member() + ").map(" + field(append(append([]string{}, list.strings...), list.ints...), "_") + ")"
		case 5:
			return sub("string") + `.split("` + f.pick(",", "e", "x") + `")`
		default:
			return sub("dict") + "." + f.pick("keys", "values", "where("+element()+")")
		}
	case "dict":
		switch f.r.Intn(3) {
		case 0:
			return sub("dict") + ".where(" + element() + ")"
		case 1:
			return sub("dict") + "." + f.pick("first", "last", "keys", "values", "length")
		default:
			return sub("dict") + f.pick(`["k"]`, `["name"]`, `[0]`, `["missing"]`)
		}
	case "time":
		switch f.r.Intn(3) {
		case 0:
			return sub("time") + " " + f.pick("+", "-") + " " + sub("time")
		case 1:
			return sub("int") + " * " + sub("time")
		}
	}
	return f.atom(kind)
}

// query is one or two statements, now and then a block or a condition.
func (f *fuzzer) query() string {
	depth := 1 + f.r.Intn(3)
	list := fuzzList{list: "[1, 2]"}
	if len(f.sys.lists) != 0 {
		list = f.sys.lists[f.r.Intn(len(f.sys.lists))]
	}
	fields := append(append(append([]string{}, list.strings...), list.ints...), list.bools...)
	if len(fields) == 0 {
		fields = []string{"_"}
	}
	switch f.r.Intn(12) {
	case 0:
		return f.expr(f.pick(fuzzKinds...), depth)
	case 1:
		return f.expr("bool", depth) + "\n" + f.expr(f.pick(fuzzKinds...), depth)
	case 2:
		return list.list + " { " + f.pick(fields...) + " " + f.pick("", f.pick(fuzzCompare...)+" "+f.expr(f.pick("int", "string"), 1)) + " }"
	case 3:
		return "if (" + f.expr("bool", depth-1) + ") { " + f.expr("bool", 1) + " } else { " + f.expr("bool", 1) + " }"
	case 4:
		return list.list + ".where(" + f.pick(fields...) + " " + f.pick("== null", "!= null", "== "+f.expr("string", 1)) + ") { " +
			f.pick(fields...) + "\n" + f.pick(fields...) + " }"
	}
	return f.expr("bool", depth)
}

var fuzzLiteral = regexp.MustCompile(`"[^"]*"|'[^']*'|/[^/ ]+/|-?\b\d+(\.\d+)?\b`)

// fuzzShape is a query with what it is asked about left out, so that the
// same difference found a hundred times is reported once.
func fuzzShape(query string) string {
	shape := strings.ReplaceAll(query, fuzzDoc, "doc")
	return fuzzLiteral.ReplaceAllString(shape, "·")
}

// elementErrorsAsked says whether the differential tests run with the
// ElementErrors feature.
func elementErrorsAsked() bool { return os.Getenv("MQL_ELEMENT_ERRORS") == "1" }

// differentialFeatures are the features the differential tests run with.
func differentialFeatures() mql.Features {
	features := append(mql.Features{}, mql.DefaultFeatures...)
	if elementErrorsAsked() {
		features = append(features, byte(mql.ElementErrors))
	}
	return features
}

// fuzzRun runs a compiled query on both executors and says what came of it:
// "same", or what differs.
func fuzzRun(rt llx.Runtime, machine *Machine, bundle *llx.CodeBundle) (outcome, detail string) {
	program, err := CompileWith(bundle.CodeV2, rt.Schema(), Options{Datapoints: true})
	if err != nil {
		return "refused by the vm", surveyReason(err)
	}
	var want map[string]*llx.RawResult
	var wantErr error
	func() {
		defer func() {
			if r := recover(); r != nil {
				wantErr = fmt.Errorf("panic: %v", r)
			}
		}()
		want, wantErr = exec.ExecuteCode(rt, bundle, fuzzProps, differentialFeatures())
	}()
	results, gotErr := machine.Run(program, FromRuntime(rt))
	switch {
	case wantErr != nil && gotErr != nil:
		return "neither runs", ""
	case wantErr != nil:
		return "DIFF only classic does not run", wantErr.Error()
	case gotErr != nil:
		return "DIFF only the vm does not run", gotErr.Error()
	}
	got := program.Classic(results)
	// A builtin that panics ends the query in the classic executor: what was
	// not reported yet fails with the panic. The vm fails the step and goes
	// on. So where classic panicked there is nothing to compare, only a
	// builtin to note.
	for _, res := range want {
		if res.Data.Error != nil && strings.Contains(res.Data.Error.Error(), "panic during query execution") {
			return "a builtin panics in classic", strings.TrimPrefix(res.Data.Error.Error(), "panic during query execution: ")
		}
	}
	// Likewise where the classic executor fails a step that the vm has an
	// answer for: every such case found so far is a builtin of the classic
	// executor handing on a value of a type it cannot go on with. What comes
	// after that step is not comparable either.
	for _, checksum := range program.Checksums {
		if w := want[checksum]; w != nil && w.Data.Error != nil && got[checksum].Data.Error == nil {
			return "classic fails where the vm answers", w.Data.Error.Error()
		}
	}
	for i, checksum := range program.Checksums {
		kind := "result"
		if i >= program.Entrypoints {
			kind = "datapoint"
		}
		g := got[checksum].Data
		if want[checksum] == nil {
			return "DIFF classic does not report a " + kind, fmt.Sprint(surveyValue(g.Value))
		}
		w := want[checksum].Data
		switch {
		case w.Error != nil && g.Error != nil:
		case w.Error != nil:
			return "DIFF only classic fails a " + kind, fmt.Sprintf("classic: %v | vm: %v", w.Error, surveyValue(g.Value))
		case g.Error != nil:
			return "DIFF only the vm fails a " + kind, fmt.Sprintf("classic: %v | vm: %v", surveyValue(w.Value), g.Error)
		case !assert.ObjectsAreEqual(surveyValue(w.Value), surveyValue(g.Value)):
			return "DIFF value of a " + kind, fmt.Sprintf("classic: %v | vm: %v", surveyValue(w.Value), surveyValue(g.Value))
		case surveyVerdict(w) != surveyVerdict(g):
			return "DIFF verdict on a " + kind, fmt.Sprintf("classic: %s | vm: %s", surveyVerdict(w), surveyVerdict(g))
		}
	}
	return "same", ""
}

// TestFuzzDifferential makes up queries and holds the two executors to the
// same report for each. MQL_FUZZ says how many to make up (100,000 if not
// set); MQL_FUZZ_SEED picks which (1 if not set), so a finding can be had
// again. Every difference fails the test, once per shape of query.
// MQL_FUZZ_SYSTEM picks the recorded system the queries are asked of: linux
// (the default), kubelet, kubelet-aks, kubelet-eks or windows.
// MQL_ELEMENT_ERRORS=1 runs both executors with the ElementErrors feature.
func TestFuzzDifferential(t *testing.T) {
	count, _ := strconv.Atoi(os.Getenv("MQL_FUZZ"))
	if count == 0 {
		count = 100_000
	}
	seed := int64(1)
	if s, err := strconv.ParseInt(os.Getenv("MQL_FUZZ_SEED"), 10, 64); err == nil {
		seed = s
	}
	name := os.Getenv("MQL_FUZZ_SYSTEM")
	if name == "" {
		name = "linux"
	}
	sys, ok := fuzzSystems[name]
	require.True(t, ok, "MQL_FUZZ_SYSTEM is one of linux, kubelet, kubelet-aks, kubelet-eks, windows")
	f := &fuzzer{r: rand.New(rand.NewSource(seed)), sys: sys}
	rt := sys.runtime()
	conf := mqlc.NewConfigFrom(rt, mql.DefaultFeatures)
	machine := &Machine{Props: fuzzProps, ElementErrors: elementErrorsAsked()}
	declared := mqlc.SimpleProps{}
	for name, value := range fuzzProps {
		declared[name] = &llx.Primitive{Type: value.Type}
	}

	type finding struct {
		count          int
		query, detail  string
		outcome, shape string
	}
	tally := map[string]int{}
	refused := map[string]int{}
	panics := map[string]string{}       // what was panicked with -> the shortest query that does it
	classicFails := map[string]string{} // the error -> the shortest query that gets it
	findings := map[string]*finding{}
	seen := map[string]bool{}
	for i := 0; i < count; i++ {
		query := f.query()
		if seen[query] {
			continue
		}
		seen[query] = true
		var bundle *llx.CodeBundle
		var err error
		outcome, detail := "", ""
		func() {
			defer func() {
				if r := recover(); r != nil {
					msg := fmt.Sprint(r)
					if i := strings.LastIndex(msg, ": "); i >= 0 {
						msg = msg[i+2:]
					}
					outcome, detail = "DIFF the compiler panics", msg
				}
			}()
			bundle, err = mqlc.Compile(query, declared, conf)
		}()
		if outcome == "" && err != nil {
			tally["does not compile"]++
			continue
		}
		if outcome == "" {
			outcome, detail = fuzzRun(rt, machine, bundle)
		}
		tally[outcome]++
		switch {
		case outcome == "a builtin panics in classic":
			if panics[detail] == "" || len(query) < len(panics[detail]) {
				panics[detail] = query
			}
		case outcome == "classic fails where the vm answers":
			detail = fuzzLiteral.ReplaceAllString(detail, "·")
			if classicFails[detail] == "" || len(query) < len(classicFails[detail]) {
				classicFails[detail] = query
			}
		case outcome == "refused by the vm":
			refused[detail]++
		case strings.HasPrefix(outcome, "DIFF"):
			key := outcome + "\x00" + fuzzShape(query)
			if findings[key] == nil || len(query) < len(findings[key].query) {
				n := 0
				if findings[key] != nil {
					n = findings[key].count
				}
				findings[key] = &finding{count: n, query: query, detail: detail, outcome: outcome, shape: fuzzShape(query)}
			}
			findings[key].count++
		}
	}

	keys := make([]string, 0, len(tally))
	for k := range tally {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Logf("%7d  %s", tally[k], k)
	}
	for reason, n := range refused {
		t.Logf("         refused: %d  %s", n, reason)
	}
	for what, query := range panics {
		t.Logf("         classic panics: %s\n             %s", what, strings.ReplaceAll(query, fuzzDoc, "doc"))
	}
	for what, query := range classicFails {
		t.Logf("         classic fails: %s\n             %s", what, strings.ReplaceAll(query, fuzzDoc, "doc"))
	}
	ordered := make([]*finding, 0, len(findings))
	for _, fd := range findings {
		ordered = append(ordered, fd)
	}
	sort.Slice(ordered, func(a, b int) bool {
		if ordered[a].outcome != ordered[b].outcome {
			return ordered[a].outcome < ordered[b].outcome
		}
		return len(ordered[a].query) < len(ordered[b].query)
	})
	limit := 40
	if n, err := strconv.Atoi(os.Getenv("MQL_FUZZ_SHOW")); err == nil {
		limit = n
	}
	for i, fd := range ordered {
		if i == limit {
			t.Logf("... %d more shapes", len(ordered)-i)
			break
		}
		t.Logf("%s (%d)\n    %s\n    %s", fd.outcome, fd.count, strings.ReplaceAll(fd.query, fuzzDoc, "doc"), fd.detail)
	}
	if len(ordered) != 0 {
		t.Errorf("%d shapes of query on which the executors differ", len(ordered))
	}
}
