// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package llx

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// What a builtin may do with the executor it is handed and still run
// detached: read its arguments, and look at the block it is in.
var detachedAllowed = map[string]bool{
	"resolveValue":       true,
	"resolveRef":         true,
	"ensureArgsResolved": true,
	"cache":              true,
	"block":              true,
	"elementErrors":      true,
}

// executorUsers reads this package's source and returns the functions that
// take an executor and do more with it than detachedAllowed says, directly or
// through a function they hand it to.
func executorUsers(t *testing.T) (takes map[string]bool, needs map[string]bool) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}

	isExecutor := func(expr ast.Expr) bool {
		star, ok := expr.(*ast.StarExpr)
		if !ok {
			return false
		}
		id, ok := star.X.(*ast.Ident)
		return ok && id.Name == "blockExecutor"
	}

	takes, needs = map[string]bool{}, map[string]bool{}
	passes := map[string][]string{} // function -> functions it hands its executor to
	for _, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			var param string
			for _, field := range fn.Type.Params.List {
				if isExecutor(field.Type) && len(field.Names) == 1 {
					param = field.Names[0].Name
				}
			}
			if param == "" {
				continue
			}
			name := fn.Name.Name
			takes[name] = true

			// Selectors on the executor, and the calls that receive it whole.
			selected := map[*ast.Ident]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					if id, ok := x.X.(*ast.Ident); ok && id.Name == param {
						selected[id] = true
						if !detachedAllowed[x.Sel.Name] {
							needs[name] = true
						}
					}
				case *ast.BinaryExpr:
					// Asking whether there is an executor at all is fine.
					for _, pair := range [][2]ast.Expr{{x.X, x.Y}, {x.Y, x.X}} {
						id, ok := pair[0].(*ast.Ident)
						other, isIdent := pair[1].(*ast.Ident)
						if ok && id.Name == param && isIdent && other.Name == "nil" {
							selected[id] = true
						}
					}
				case *ast.CallExpr:
					for _, arg := range x.Args {
						if id, ok := arg.(*ast.Ident); ok && id.Name == param {
							selected[id] = true
							switch callee := x.Fun.(type) {
							case *ast.Ident:
								passes[name] = append(passes[name], callee.Name)
							case *ast.IndexExpr: // a generic function
								if id, ok := callee.X.(*ast.Ident); ok {
									passes[name] = append(passes[name], id.Name)
								} else {
									needs[name] = true
								}
							default:
								needs[name] = true
							}
						}
					}
				}
				return true
			})
			// Any other mention of the executor (stored, compared, captured)
			// is taken as needing it.
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Name == param && !selected[id] {
					needs[name] = true
				}
				return true
			})
		}
	}

	for changed := true; changed; {
		changed = false
		for name, callees := range passes {
			if needs[name] {
				continue
			}
			for _, callee := range callees {
				if needs[callee] || !takes[callee] {
					needs[name], changed = true, true
					break
				}
			}
		}
	}
	return takes, needs
}

func handlerName(h chunkHandlerV2) string {
	full := runtime.FuncForPC(reflect.ValueOf(h.f).Pointer()).Name()
	return full[strings.LastIndex(full, "/")+1:][strings.Index(full[strings.LastIndex(full, "/")+1:], ".")+1:]
}

// The list of builtins that cannot run detached is kept by hand next to the
// code that uses it. This test derives the same list from the source, so a
// builtin that starts to use the executor cannot be forgotten.
func TestDetachedNeedsExecutorIsComplete(t *testing.T) {
	_, needs := executorUsers(t)

	var missing, stale []string
	seen := map[string]bool{}
	for _, table := range BuiltinFunctionsV2 {
		for _, h := range table {
			name := handlerName(h)
			if seen[name] {
				continue
			}
			seen[name] = true
			switch {
			case needs[name] && !detachedNeedsExecutor[name]:
				missing = append(missing, name)
			case !needs[name] && detachedNeedsExecutor[name]:
				stale = append(stale, name)
			}
		}
	}
	for id := range detachedGlobals {
		full := runtime.FuncForPC(reflect.ValueOf(globalFunctionsV2[id]).Pointer()).Name()
		if name := full[strings.LastIndex(full, ".")+1:]; needs[name] {
			t.Errorf("%s is in detachedGlobals, but %s uses the executor", id, name)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	if len(missing) != 0 {
		t.Errorf("builtins that use the executor and are not in detachedNeedsExecutor:\n\t%q", missing)
	}
	if len(stale) != 0 {
		t.Errorf("builtins in detachedNeedsExecutor that no longer use the executor:\n\t%q", stale)
	}
}
