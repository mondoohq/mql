// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/azure/connection"
	"go.mondoo.com/mql/types"
)

const (
	testClusterA = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.ContainerService/managedClusters/aks-a"
	testClusterB = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.ContainerService/managedClusters/aks-b"
)

// runtimeWithTagFilters is a runtime whose connection carries the parsed
// --filters tag:... and --filters exclude:tag:... options, and reads data
// through the GetData those filters select, as the provider builds it.
func runtimeWithTagFilters(t *testing.T, include, exclude map[string]string) *plugin.Runtime {
	t.Helper()
	runtime := runtimeForAsset(t, nil)
	conn := runtime.Connection.(*connection.AzureConnection)
	conn.Filters.General.Tags = include
	conn.Filters.General.ExcludeTags = exclude
	runtime.GetData = GetDataFunc(conn.Filters.General)
	return runtime
}

func taggedCluster(t *testing.T, runtime *plugin.Runtime, id string, tags map[string]any) *mqlAzureSubscriptionAksServiceCluster {
	t.Helper()
	res, err := CreateResource(runtime, ResourceAzureSubscriptionAksServiceCluster, map[string]*llx.RawData{
		"id":   llx.StringData(id),
		"tags": llx.MapData(tags, types.String),
	})
	require.NoError(t, err)
	return res.(*mqlAzureSubscriptionAksServiceCluster)
}

// aksServiceWithClusters puts the AKS service in the cache with its clusters
// field resolved the way the lister resolves it: every cluster in the
// subscription.
func aksServiceWithClusters(t *testing.T, runtime *plugin.Runtime, clusters ...any) *mqlAzureSubscriptionAksService {
	t.Helper()
	svcRes, err := NewResource(runtime, ResourceAzureSubscriptionAksService, map[string]*llx.RawData{
		"subscriptionId": llx.StringData("sub-1"),
	})
	require.NoError(t, err)
	svc := svcRes.(*mqlAzureSubscriptionAksService)
	svc.Clusters = plugin.TValue[[]any]{Data: clusters, State: plugin.StateIsSet}
	return svc
}

// listedIDs reads a list field through the runtime's GetData, the way MQL
// reads it, and returns the ids of the resources it holds.
func listedIDs(t *testing.T, runtime *plugin.Runtime, resource plugin.Resource, field string) []string {
	t.Helper()
	res := runtime.GetData(resource, field, nil)
	require.Empty(t, res.Error)
	require.NotNil(t, res.Data)
	ids := []string{}
	for _, entry := range res.Data.Array {
		ids = append(ids, string(entry.Value))
	}
	return ids
}

// Synthetic: clusters tagged env=a and env=b, one with an empty tag map and
// one whose list call set no tags; no target showed this.
func TestKeepTagMatches(t *testing.T) {
	runtime := runtimeForAsset(t, nil)
	a := taggedCluster(t, runtime, testClusterA, map[string]any{"env": "a"})
	b := taggedCluster(t, runtime, testClusterB, map[string]any{"env": "b"})
	untagged := taggedCluster(t, runtime, testClusterB+"-untagged", map[string]any{})
	noTags := taggedCluster(t, runtime, testClusterB+"-notags", nil)

	t.Run("include filter keeps only matching entries", func(t *testing.T) {
		filters := connection.GeneralDiscoveryFilters{Tags: map[string]string{"env": "a"}}
		assert.Equal(t, []any{a}, keepTagMatches(filters, []any{a, b, untagged, noTags}))
	})

	t.Run("include filter values are a CSV list", func(t *testing.T) {
		filters := connection.GeneralDiscoveryFilters{Tags: map[string]string{"env": "a,b"}}
		assert.Equal(t, []any{a, b}, keepTagMatches(filters, []any{a, b, untagged}))
	})

	t.Run("exclude filter drops matching entries", func(t *testing.T) {
		filters := connection.GeneralDiscoveryFilters{ExcludeTags: map[string]string{"env": "b"}}
		assert.Equal(t, []any{a, untagged, noTags}, keepTagMatches(filters, []any{a, b, untagged, noTags}))
	})

	t.Run("exclude wins over include", func(t *testing.T) {
		filters := connection.GeneralDiscoveryFilters{
			Tags:        map[string]string{"env": "a,b"},
			ExcludeTags: map[string]string{"env": "b"},
		}
		assert.Equal(t, []any{a}, keepTagMatches(filters, []any{a, b}))
	})
}

func TestGetDataFuncNarrowsListsForMQLOnly(t *testing.T) {
	runtime := runtimeWithTagFilters(t, map[string]string{"env": "a"}, nil)
	a := taggedCluster(t, runtime, testClusterA, map[string]any{"env": "a"})
	b := taggedCluster(t, runtime, testClusterB, map[string]any{"env": "b"})
	svc := aksServiceWithClusters(t, runtime, a, b)

	assert.Equal(t, []string{a.MqlID()}, listedIDs(t, runtime, svc, "clusters"))
	assert.Equal(t, []any{a, b}, svc.GetClusters().Data, "Go code still sees the whole list")

	// A reference to the cluster the filter left out resolves through the same
	// list, so a resource that passed the filter keeps it.
	_, res, err := initAzureSubscriptionAksServiceCluster(runtime, map[string]*llx.RawData{"id": llx.StringData(testClusterB)})
	require.NoError(t, err)
	assert.Same(t, b, res)

	_, res, err = initAzureSubscriptionAksServiceCluster(runtime, map[string]*llx.RawData{"id": llx.StringData(testClusterB + "-gone")})
	require.Error(t, err)
	assert.Nil(t, res)
}

func TestGetDataFuncWithoutTagFilterIsGetData(t *testing.T) {
	runtime := runtimeWithTagFilters(t, nil, nil)
	a := taggedCluster(t, runtime, testClusterA, map[string]any{"env": "a"})
	b := taggedCluster(t, runtime, testClusterB, map[string]any{"env": "b"})
	svc := aksServiceWithClusters(t, runtime, a, b)

	assert.Equal(t, []string{a.MqlID(), b.MqlID()}, listedIDs(t, runtime, svc, "clusters"))
}

func TestGetDataFuncPassesListErrorsThrough(t *testing.T) {
	runtime := runtimeWithTagFilters(t, map[string]string{"env": "a"}, nil)
	svc := aksServiceWithClusters(t, runtime)
	svc.Clusters = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull, Error: llx.Forbidden(assert.AnError)}

	res := runtime.GetData(svc, "clusters", nil)
	assert.Contains(t, res.Error, assert.AnError.Error())
	require.NotNil(t, res.ErrorDetail)
}

// Under staged discovery a discovered asset's runtime shares its parent's
// resource cache, so both read the same service resource. Each narrows by the
// filters of its own connection.
func TestGetDataFuncNarrowsByTheReadingConnection(t *testing.T) {
	parent := runtimeWithTagFilters(t, map[string]string{"env": "a"}, nil)
	a := taggedCluster(t, parent, testClusterA, map[string]any{"env": "a"})
	b := taggedCluster(t, parent, testClusterB, map[string]any{"env": "b"})
	svc := aksServiceWithClusters(t, parent, a, b)

	child := runtimeWithTagFilters(t, map[string]string{"env": "b"}, nil)
	child.Resources = parent.Resources

	assert.Equal(t, []string{a.MqlID()}, listedIDs(t, parent, svc, "clusters"))
	assert.Equal(t, []string{b.MqlID()}, listedIDs(t, child, svc, "clusters"))
}

// Every list in the registry narrows, and reads the field its key names. Each
// list gets one entry the filter keeps and one it drops; a getter wired to the
// wrong field would read a list that was never set.
func TestEveryTagFilteredListNarrows(t *testing.T) {
	elements := tagFilteredListElements(t)

	for key := range tagFilteredLists {
		t.Run(key, func(t *testing.T) {
			element, ok := elements[key]
			require.True(t, ok, "not a list of tagged resources in azure.lr")
			runtime := runtimeWithTagFilters(t, map[string]string{"env": "keep"}, nil)
			dot := strings.LastIndex(key, ".")
			ownerName, field := key[:dot], key[dot+1:]

			owner, err := CreateResource(runtime, ownerName, map[string]*llx.RawData{
				"__id":           llx.StringData("/subscriptions/sub-1"),
				"subscriptionId": llx.StringData("sub-1"),
			})
			require.NoError(t, err)

			entry := func(name, env string) plugin.Resource {
				id := "/subscriptions/sub-1/resourceGroups/rg/providers/Test/" + name
				res, err := CreateResource(runtime, element, map[string]*llx.RawData{
					"__id": llx.StringData(id),
					"id":   llx.StringData(id),
					"tags": llx.MapData(map[string]any{"env": env}, types.String),
				})
				require.NoError(t, err)
				return res
			}
			kept, dropped := entry("kept", "keep"), entry("dropped", "drop")
			require.NoError(t, SetData(owner, field, llx.ArrayData([]any{kept, dropped}, types.Resource(element))))

			assert.Equal(t, []string{kept.MqlID()}, listedIDs(t, runtime, owner, field))
			assert.Equal(t, []any{kept, dropped}, tagFilteredLists[key](owner).Data)
		})
	}
}

// tagFilteredListElements derives from the schema every list a tag filter has
// to narrow: the fields of azure.subscription and of its services whose
// entries are resources carrying tags. It maps each to its entry's resource
// name. It reads the field types from azure.lr.go, which codegen writes from
// azure.lr and CI keeps current.
func tagFilteredListElements(t *testing.T) map[string]string {
	t.Helper()
	src, err := os.ReadFile("azure.lr.go")
	require.NoError(t, err)

	fieldTypes := regexp.MustCompile(`(?m)^\t"([^"]+)": func\(r plugin\.Resource\) \*plugin\.DataRes \{\n\t\treturn \(r\.\(\*\w+\)\.Get\w+\(\)\)\.ToDataRes\((.+)\)\n`)
	listOf := regexp.MustCompile(`^types\.Array\(types\.Resource\("([^"]+)"\)\)$`)
	fields := map[string]string{}
	for _, m := range fieldTypes.FindAllStringSubmatch(string(src), -1) {
		fields[m[1]] = m[2]
	}
	require.Greater(t, len(fields), 1000, "found almost no fields in azure.lr.go, so the pattern no longer matches the generated code")

	isListOwner := func(name string) bool {
		if name == "azure.subscription" {
			return true
		}
		rest, ok := strings.CutPrefix(name, "azure.subscription.")
		return ok && !strings.Contains(rest, ".") && strings.HasSuffix(rest, "Service")
	}
	carriesTags := func(name string) bool {
		_, tags := fields[name+".tags"]
		_, id := fields[name+".id"]
		return tags && id
	}

	res := map[string]string{}
	for key, typ := range fields {
		m := listOf.FindStringSubmatch(typ)
		if m == nil {
			continue
		}
		dot := strings.LastIndex(key, ".")
		if isListOwner(key[:dot]) && carriesTags(m[1]) {
			res[key] = m[1]
		}
	}
	require.Greater(t, len(res), 100, "found almost no tagged lists, so the scan reads the wrong file")
	return res
}

// A new list of tagged resources on the subscription or one of its services
// has to be in tagFilteredLists, or a tag filter would not narrow it.
func TestTagFilteredListsCoverTheSchema(t *testing.T) {
	want := []string{}
	for key := range tagFilteredListElements(t) {
		want = append(want, key)
	}
	got := []string{}
	for key := range tagFilteredLists {
		got = append(got, key)
	}
	sort.Strings(want)
	sort.Strings(got)
	assert.Equal(t, want, got, "tagFilteredLists in tag_filter.go must hold every list the schema declares of tagged resources")
}

// keepTagMatches reads each entry's tags as the list built it. A list call
// that left them unset would make an include filter drop every entry, so each
// resource that a filtered list holds has to set tags wherever it is created.
func TestTagFilteredListsSetTagsFromTheList(t *testing.T) {
	sites := resourceCreateSites(t)

	missing := []string{}
	for _, element := range tagFilteredListElements(t) {
		sites := sites[element]
		if len(sites) == 0 {
			missing = append(missing, element+": no CreateResource site found")
			continue
		}
		for _, c := range sites {
			if !c.tags {
				missing = append(missing, element+": "+c.pos+" does not set tags")
			}
		}
	}
	sort.Strings(missing)
	assert.Empty(t, slices.Compact(missing), "every tag-filtered list must set tags on its entries")
}

type createSite struct {
	pos  string
	tags bool
}

// resourceCreateSites finds, by resource, every place in the package's sources
// that creates a resource: a CreateResource call, or a call to a package
// function that is handed the resource's name. A site sets tags when the
// function it sits in, or a package function that one calls (to a depth of
// three), sets a "tags" key: in a map literal, or by assigning args["tags"].
func resourceCreateSites(t *testing.T) map[string][]createSite {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)

	parsed := []*ast.File{}
	consts := map[string]string{}
	funcs := map[string]*ast.FuncDecl{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, err)
		parsed = append(parsed, f)
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Body != nil {
				funcs[fn.Name.Name] = fn
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			spec, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, id := range spec.Names {
				if i >= len(spec.Values) {
					continue
				}
				if lit, ok := spec.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if v, err := strconv.Unquote(lit.Value); err == nil && strings.HasPrefix(v, "azure.") {
						consts[id.Name] = v
					}
				}
			}
			return true
		})
	}
	require.NotEmpty(t, consts, "found no resource name constants, so the scan reads the wrong files")

	isTagsKey := func(e ast.Expr) bool {
		lit, ok := e.(*ast.BasicLit)
		return ok && lit.Value == `"tags"`
	}
	var setsTags func(body ast.Node, depth int, seen map[string]bool) bool
	setsTags = func(body ast.Node, depth int, seen map[string]bool) bool {
		found := false
		ast.Inspect(body, func(n ast.Node) bool {
			if found {
				return false
			}
			switch n := n.(type) {
			case *ast.KeyValueExpr:
				found = isTagsKey(n.Key)
			case *ast.IndexExpr:
				found = isTagsKey(n.Index)
			case *ast.CallExpr:
				if id, ok := n.Fun.(*ast.Ident); ok && depth > 0 && !seen[id.Name] {
					if fn, ok := funcs[id.Name]; ok {
						seen[id.Name] = true
						found = setsTags(fn.Body, depth-1, seen)
					}
				}
			}
			return !found
		})
		return found
	}
	resourceName := func(e ast.Expr) string {
		switch arg := e.(type) {
		case *ast.Ident:
			return consts[arg.Name]
		case *ast.BasicLit:
			if v, err := strconv.Unquote(arg.Value); err == nil && strings.HasPrefix(v, "azure.") {
				return v
			}
		}
		return ""
	}

	// The package functions that call CreateResource themselves. A call to one
	// that is handed a resource's name creates that resource; a call to any
	// other function (a NewResource lookup) only resolves a reference.
	creates := map[string]bool{}
	for name, fn := range funcs {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "CreateResource" {
					creates[name] = true
				}
			}
			return !creates[name]
		})
	}

	sites := map[string][]createSite{}
	for _, f := range parsed {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				id, ok := call.Fun.(*ast.Ident)
				if !ok || (id.Name != "CreateResource" && !creates[id.Name]) {
					return true
				}
				for _, arg := range call.Args {
					name := resourceName(arg)
					if name == "" {
						continue
					}
					p := fset.Position(call.Pos())
					sites[name] = append(sites[name], createSite{
						pos:  p.Filename + ":" + strconv.Itoa(p.Line),
						tags: setsTags(fn.Body, 3, map[string]bool{}),
					})
				}
				return true
			})
		}
	}
	return sites
}
