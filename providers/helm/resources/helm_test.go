// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/helm/connection"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
)

func TestNewMqlHelmChart_KubeVersionAndAnnotations(t *testing.T) {
	t.Run("populated fields surface verbatim", func(t *testing.T) {
		c := &chart.Chart{Metadata: &chart.Metadata{
			Name:        "mychart",
			Version:     "1.2.3",
			KubeVersion: ">=1.27.0-0",
			Annotations: map[string]string{
				"artifacthub.io/license": "Apache-2.0",
				"artifacthub.io/changes": "Initial release",
			},
		}}

		mqlChart, err := newMqlHelmChart(newTestRuntime(), c, "", nil)
		require.NoError(t, err)
		assert.Equal(t, ">=1.27.0-0", mqlChart.KubeVersion.Data)
		assert.Equal(t, map[string]any{
			"artifacthub.io/license": "Apache-2.0",
			"artifacthub.io/changes": "Initial release",
		}, mqlChart.Annotations.Data)
	})

	t.Run("missing fields stay empty / nil", func(t *testing.T) {
		c := &chart.Chart{Metadata: &chart.Metadata{
			Name:    "mychart",
			Version: "1.2.3",
		}}

		mqlChart, err := newMqlHelmChart(newTestRuntime(), c, "", nil)
		require.NoError(t, err)
		assert.Equal(t, "", mqlChart.KubeVersion.Data)
		// A chart without `annotations:` parses to nil; the resource layer
		// passes NilData so audits can distinguish "no annotations" from
		// "explicitly empty annotations".
		assert.Nil(t, mqlChart.Annotations.Data)
	})
}

// loader.LoadFile can return a chart with a nil Metadata pointer when
// fed a malformed .tgz; newMqlHelmChart must refuse to dereference it.
func TestNewMqlHelmChart_NilMetadataReturnsError(t *testing.T) {
	t.Run("nil metadata", func(t *testing.T) {
		c := &chart.Chart{Metadata: nil}
		_, err := newMqlHelmChart(newTestRuntime(), c, "", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "metadata")
	})

	t.Run("nil chart", func(t *testing.T) {
		_, err := newMqlHelmChart(newTestRuntime(), nil, "", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "metadata")
	})
}

// A chart that lists two maintainers with the same name (permitted by
// the Helm spec — e.g., the same person appearing in two roles) used
// to silently dedupe through the CreateResource cache because the
// __id was `helm.maintainer:<chart>:<name>`. Indexing fixes that.
func TestMaintainersDoNotDedupeOnDuplicateName(t *testing.T) {
	c := &chart.Chart{Metadata: &chart.Metadata{
		Name:    "mychart",
		Version: "1.0.0",
		Maintainers: []*chart.Maintainer{
			{Name: "Alex", Email: "alex-primary@example.com"},
			{Name: "Alex", Email: "alex-secondary@example.com"},
		},
	}}
	mqlChart, err := newMqlHelmChart(newTestRuntime(), c, "", nil)
	require.NoError(t, err)

	mqlChart.chartObj = c
	maints, err := mqlChart.maintainers()
	require.NoError(t, err)
	require.Len(t, maints, 2, "both Alex entries should materialize as distinct resources")

	// Different emails should be reachable through the typed resources.
	emails := map[string]bool{}
	for _, m := range maints {
		emails[m.(*mqlHelmMaintainer).Email.Data] = true
	}
	assert.True(t, emails["alex-primary@example.com"], "first Alex email kept")
	assert.True(t, emails["alex-secondary@example.com"], "second Alex email kept")
}

// A chart with a vendored subchart under charts/ should surface that
// subchart as a fully recursive helm.chart through subcharts(), with
// isSubchart set on the child, parent() linking back to the top chart,
// and nested fields (values/templates) resolving per-subchart.
func TestSubchartRecursion(t *testing.T) {
	c, err := loader.LoadDir("../testdata/with-subchart")
	require.NoError(t, err)

	mqlChart, err := newMqlHelmChart(newTestRuntime(), c, "../testdata/with-subchart", nil)
	require.NoError(t, err)

	// Top-level chart is not a subchart and has no parent.
	assert.False(t, mqlChart.IsSubchart.Data, "top-level chart is not a subchart")
	parent, err := mqlChart.parent()
	require.NoError(t, err)
	assert.Nil(t, parent, "top-level chart has no parent")
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, mqlChart.Parent.State)

	subs, err := mqlChart.subcharts()
	require.NoError(t, err)
	require.Len(t, subs, 1, "the vendored subchart should be returned")

	sub := subs[0].(*mqlHelmChart)
	assert.Equal(t, "mysubchart", sub.Name.Data)
	assert.Equal(t, "0.2.0", sub.Version.Data)
	assert.True(t, sub.IsSubchart.Data, "the subchart must be flagged isSubchart")

	// parent() on the subchart links back to the top chart.
	subParent, err := sub.parent()
	require.NoError(t, err)
	require.NotNil(t, subParent)
	assert.Equal(t, "with-subchart", subParent.Name.Data)

	// Parent-qualified __id keeps the subchart distinct from the parent.
	assert.NotEqual(t, mqlChart.__id, sub.__id)
	assert.Contains(t, sub.__id, mqlChart.__id, "subchart id is parent-qualified")

	// Nested fields resolve per-subchart: the subchart's own values.yaml.
	vals, err := sub.values()
	require.NoError(t, err)
	valsMap, ok := vals.(map[string]any)
	require.True(t, ok)
	assert.Contains(t, valsMap, "subImage", "subchart values.yaml should resolve")

	// And the subchart's own template renders.
	tmpls, err := sub.templates()
	require.NoError(t, err)
	require.Len(t, tmpls, 1)
	assert.Equal(t, "templates/service.yaml", tmpls[0].(*mqlHelmTemplate).Name.Data)
}

// Two charts that share name + version (real for feature-branch forks
// in a multi-chart directory) used to collide on the CreateResource
// cache because the __id ignored their path. Including ChartFullPath
// makes them coexist.
func TestChartIDIncludesPathToDeduplicate(t *testing.T) {
	runtime := newTestRuntime()
	a := &chart.Chart{Metadata: &chart.Metadata{Name: "shared", Version: "1.0.0"}}
	b := &chart.Chart{Metadata: &chart.Metadata{Name: "shared", Version: "1.0.0"}}

	// Two charts with identical name+version at distinct paths is the
	// real-world case for feature-branch forks in a multi-chart
	// directory. The connection layer passes each chart's load path
	// into newMqlHelmChart so the __id stays unique.
	mqlA, err := newMqlHelmChart(runtime, a, "/repo/charts/a", nil)
	require.NoError(t, err)
	mqlB, err := newMqlHelmChart(runtime, b, "/repo/charts/b", nil)
	require.NoError(t, err)

	// CreateResource dedupes by __id; identical names would land both
	// pointers on the cached first instance. Distinct paths must keep
	// them separate.
	assert.NotSame(t, mqlA, mqlB, "charts at distinct paths must not dedupe")

	// And the path-less fallback still produces a stable id when no
	// path is available — the failure mode is then "two same-name
	// charts collide" but that matches prior behavior.
	mqlNoPath, err := newMqlHelmChart(runtime, &chart.Chart{
		Metadata: &chart.Metadata{Name: "lone", Version: "1.0.0"},
	}, "", nil)
	require.NoError(t, err)
	assert.NotEmpty(t, mqlNoPath.__id)
}

const conditionalDepsChart = "../testdata/conditional-deps"

// newConditionalDepsChart loads testdata/conditional-deps through a real
// connection, so render options (--set) reach the chart as they do in a scan.
func newConditionalDepsChart(t *testing.T, set ...string) *mqlHelmChart {
	t.Helper()
	opts := map[string]string{"path": conditionalDepsChart}
	if len(set) > 0 {
		opts[connection.OptionSet] = connection.EncodeStringList(set)
	}
	asset := &inventory.Asset{Connections: []*inventory.Config{{Options: opts}}}
	conn, err := connection.NewHelmConnection(1, asset, &inventory.Config{})
	require.NoError(t, err)
	rt := plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
	charts := conn.Charts()
	require.Len(t, charts, 1)
	c, err := newMqlHelmChart(rt, charts[0].Chart, charts[0].Path, nil)
	require.NoError(t, err)
	return c
}

func renderedResourceNames(t *testing.T, c *mqlHelmChart) map[string]string {
	t.Helper()
	res, err := c.resources()
	require.NoError(t, err)
	out := map[string]string{}
	for _, r := range res {
		hr := r.(*mqlHelmResource)
		role := ""
		if m, ok := hr.Manifest.Data.(map[string]any); ok {
			if data, ok := m["data"].(map[string]any); ok {
				role, _ = data["role"].(string)
			}
		}
		out[hr.Name.Data] = role
	}
	return out
}

type depView struct {
	name    string
	alias   string
	enabled any
}

func dependencyViews(t *testing.T, c *mqlHelmChart) ([]depView, []any) {
	t.Helper()
	deps, err := c.dependencies()
	require.NoError(t, err)
	var out []depView
	for _, d := range deps {
		hd := d.(*mqlHelmDependency)
		var enabled any
		if hd.Enabled.Error == nil {
			enabled = hd.Enabled.Data
		}
		out = append(out, depView{hd.Name.Data, hd.Alias.Data, enabled})
	}
	return out, deps
}

// Measured: `helm template conditional-deps` (helm v4.3.3, 2026-12-10) renders
// only conditional-deps-app, conditional-deps-primary (role "primary") and
// conditional-deps-replica (role "replica"): postgresql is disabled by its
// condition, metrics by its tag, and redis renders once per alias.
func TestDependencyConditionsTagsAndAliases(t *testing.T) {
	c := newConditionalDepsChart(t)

	assert.Equal(t, map[string]string{
		"conditional-deps-app":     "",
		"conditional-deps-primary": "primary",
		"conditional-deps-replica": "replica",
	}, renderedResourceNames(t, c))

	views, deps := dependencyViews(t, c)
	assert.Equal(t, []depView{
		{"postgresql", "", false},
		{"redis", "primary", true},
		{"redis", "replica", true},
		{"metrics", "", false},
	}, views)
	// Two aliases of one chart are two resources, not one cached instance.
	assert.NotSame(t, deps[1], deps[2])

	// The loaded chart is untouched by dependency processing: subcharts
	// still lists the disabled ones and declared names keep the chart name.
	subs, err := c.subcharts()
	require.NoError(t, err)
	var subNames []string
	for _, s := range subs {
		subNames = append(subNames, s.(*mqlHelmChart).Name.Data)
	}
	assert.ElementsMatch(t, []string{"postgresql", "redis", "metrics"}, subNames)
	require.Len(t, c.chartObj.Metadata.Dependencies, 4)
	assert.Equal(t, "redis", c.chartObj.Metadata.Dependencies[1].Name)
}

// Measured: `helm template conditional-deps --set postgresql.enabled=true
// --set tags.monitoring=true` (helm v4.3.3, 2026-12-10) adds
// conditional-deps-postgresql (a StatefulSet) and conditional-deps-metrics.
func TestDependencyConditionsFollowOverrides(t *testing.T) {
	c := newConditionalDepsChart(t, "postgresql.enabled=true", "tags.monitoring=true")

	names := renderedResourceNames(t, c)
	assert.Contains(t, names, "conditional-deps-postgresql")
	assert.Contains(t, names, "conditional-deps-metrics")
	assert.Len(t, names, 5)

	views, _ := dependencyViews(t, c)
	for _, v := range views {
		assert.Equal(t, true, v.enabled, "%s/%s", v.name, v.alias)
	}
}

// Synthetic: a dependency whose parent chart shares its name with another
// chart at a different path keeps its own entry.
func TestDependencyIDIncludesParentPath(t *testing.T) {
	runtime := newTestRuntime()
	mk := func(version string) *chart.Chart {
		return &chart.Chart{Metadata: &chart.Metadata{
			Name: "app", Version: "1.0.0",
			Dependencies: []*chart.Dependency{{Name: "redis", Version: version}},
		}}
	}
	a, err := newMqlHelmChart(runtime, mk("1.0.0"), "/repo/a", nil)
	require.NoError(t, err)
	b, err := newMqlHelmChart(runtime, mk("2.0.0"), "/repo/b", nil)
	require.NoError(t, err)

	depsA, err := a.dependencies()
	require.NoError(t, err)
	depsB, err := b.dependencies()
	require.NoError(t, err)
	assert.Equal(t, "1.0.0", depsA[0].(*mqlHelmDependency).Version.Data)
	assert.Equal(t, "2.0.0", depsB[0].(*mqlHelmDependency).Version.Data)
}

// Synthetic: two charts that share name + version at different paths (forks
// in a multi-chart directory) keep their own templates, rendered resources,
// files and maintainers instead of the first chart's.
func TestSameNamedChartsKeepOwnChildren(t *testing.T) {
	runtime := newTestRuntime()
	mk := func(cmName, maintainer, readme string) *chart.Chart {
		return &chart.Chart{
			Metadata: &chart.Metadata{
				Name: "app", Version: "1.0.0", APIVersion: "v2",
				Maintainers: []*chart.Maintainer{{Name: maintainer}},
			},
			Templates: []*chart.File{{
				Name: "templates/cm.yaml",
				Data: []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: " + cmName + "\n"),
			}},
			Files: []*chart.File{{Name: "README.md", Data: []byte(readme)}},
		}
	}
	a, err := newMqlHelmChart(runtime, mk("cm-a", "alice", "a"), "/repo/a", nil)
	require.NoError(t, err)
	b, err := newMqlHelmChart(runtime, mk("cm-b", "bob", "bb"), "/repo/b", nil)
	require.NoError(t, err)

	tmplA, err := a.templates()
	require.NoError(t, err)
	tmplB, err := b.templates()
	require.NoError(t, err)
	assert.Contains(t, tmplB[0].(*mqlHelmTemplate).Raw.Data, "cm-b")
	assert.Contains(t, tmplA[0].(*mqlHelmTemplate).Raw.Data, "cm-a")

	resA, err := a.resources()
	require.NoError(t, err)
	resB, err := b.resources()
	require.NoError(t, err)
	require.Len(t, resA, 1)
	require.Len(t, resB, 1)
	assert.Equal(t, "cm-a", resA[0].(*mqlHelmResource).Name.Data)
	assert.Equal(t, "cm-b", resB[0].(*mqlHelmResource).Name.Data)

	mB, err := b.maintainers()
	require.NoError(t, err)
	assert.Equal(t, "bob", mB[0].(*mqlHelmMaintainer).Name.Data)

	fB, err := b.files()
	require.NoError(t, err)
	assert.Equal(t, int64(2), fB[0].(*mqlHelmFile).Size.Data)
}

// Measured: `helm template ./testdata/conditional-deps` (helm v4.3.3,
// 2026-12-10) renders no image; with `--set postgresql.enabled=true` it
// renders the postgresql StatefulSet with image "postgres:16.4". The
// disabled dependency must not contribute its image.
func TestChartImagesFollowDependencyConditions(t *testing.T) {
	disabled := newConditionalDepsChart(t)
	got, err := disabled.images()
	require.NoError(t, err)
	assert.Equal(t, []any{}, got)

	enabled := newConditionalDepsChart(t, "postgresql.enabled=true")
	got, err = enabled.images()
	require.NoError(t, err)
	assert.Equal(t, []any{"postgres:16.4"}, got)
}

// Synthetic: images from several resources are listed once, in resource
// order (templates sorted by name).
func TestChartImagesDeduplicateAcrossResources(t *testing.T) {
	c := &chart.Chart{
		Metadata: &chart.Metadata{Name: "imgs", Version: "1.0.0", APIVersion: "v2"},
		Templates: []*chart.File{
			{Name: "templates/b-job.yaml", Data: []byte("apiVersion: batch/v1\nkind: Job\nmetadata: {name: j}\nspec: {template: {spec: {containers: [{name: a, image: \"app:1\"}, {name: m, image: \"migrate:1\"}]}}}\n")},
			{Name: "templates/a-deploy.yaml", Data: []byte("apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d}\nspec: {template: {spec: {containers: [{name: a, image: \"app:1\"}]}}}\n")},
			{Name: "templates/c-svc.yaml", Data: []byte("apiVersion: v1\nkind: Service\nmetadata: {name: s}\n")},
		},
	}
	mqlChart, err := newMqlHelmChart(newTestRuntime(), c, "", nil)
	require.NoError(t, err)
	got, err := mqlChart.images()
	require.NoError(t, err)
	assert.Equal(t, []any{"app:1", "migrate:1"}, got)
}

func TestChartSourceArgs(t *testing.T) {
	t.Run("nil source leaves every field null", func(t *testing.T) {
		for k, v := range chartSourceArgs(nil) {
			assert.Nil(t, v.Value, k)
		}
	})

	t.Run("fetched repository chart", func(t *testing.T) {
		args := chartSourceArgs(&connection.ChartSource{
			Type:             connection.SourceRepository,
			RepositoryURL:    "https://charts.example.com",
			ArchiveURL:       "https://charts.example.com/app-1.2.0.tgz",
			RequestedVersion: "1.2.0",
			ArchiveDigest:    "sha256:abc",
		})
		assert.Equal(t, "repository", args["sourceType"].Value)
		assert.Equal(t, "https://charts.example.com", args["repositoryUrl"].Value)
		assert.Equal(t, "https://charts.example.com/app-1.2.0.tgz", args["archiveUrl"].Value)
		assert.Equal(t, "1.2.0", args["requestedVersion"].Value)
		assert.Equal(t, "sha256:abc", args["archiveDigest"].Value)
		assert.Nil(t, args["ociReference"].Value)
	})
}

func TestChartSourceFieldsAndRegistryRef(t *testing.T) {
	meta := &chart.Metadata{Name: "redis", Version: "19.0.0"}

	t.Run("oci chart parses its reference", func(t *testing.T) {
		c, err := createMqlHelmChart(newTestRuntime(), &chart.Chart{Metadata: meta}, "/tmp/chart.tgz", nil, &connection.ChartSource{
			Type:             connection.SourceOCI,
			OCIReference:     "oci://ghcr.io/acme/charts/redis",
			RequestedVersion: "19.0.0",
			ArchiveDigest:    "sha256:abc",
		})
		require.NoError(t, err)
		assert.Equal(t, "oci", c.SourceType.Data)
		assert.Equal(t, "sha256:abc", c.ArchiveDigest.Data)
		ref, err := c.registryRef()
		require.NoError(t, err)
		require.NotNil(t, ref)
		assert.Equal(t, "ghcr.io", ref.Registry.Data)
		assert.Equal(t, "acme/charts/redis", ref.Repository.Data)
		assert.Equal(t, "19.0.0", ref.Tag.Data)
	})

	t.Run("local chart has a null registryRef and archiveDigest", func(t *testing.T) {
		c, err := createMqlHelmChart(newTestRuntime(), &chart.Chart{Metadata: meta}, "/src/redis", nil, &connection.ChartSource{Type: connection.SourceLocal})
		require.NoError(t, err)
		assert.Equal(t, "local", c.SourceType.Data)
		assert.True(t, c.ArchiveDigest.IsNull())
		ref, err := c.registryRef()
		require.NoError(t, err)
		assert.Nil(t, ref)
		assert.True(t, c.RegistryRef.IsNull())
	})

	t.Run("subchart has a null sourceType", func(t *testing.T) {
		c, err := newMqlHelmChart(newTestRuntime(), &chart.Chart{Metadata: meta}, "", nil)
		require.NoError(t, err)
		assert.True(t, c.SourceType.IsNull())
	})
}

// newSubchartTree builds a parent chart with two subcharts: "sub", enabled,
// whose values the parent overrides, and "off", disabled by its condition.
// The parent and "sub" both ship crds/same.yaml.
func newSubchartTree() *chart.Chart {
	crd := func(name string) []byte {
		return []byte("apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: " + name + "\n")
	}
	sub := &chart.Chart{
		Metadata: &chart.Metadata{Name: "sub", Version: "1.0.0", APIVersion: "v2"},
		Values:   map[string]any{"msg": "sub-default", "image": "sub:1"},
		Templates: []*chart.File{{
			Name: "templates/cm.yaml",
			Data: []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-sub\ndata:\n  msg: {{ .Values.msg | quote }}\n  global: {{ .Values.global.region | quote }}\n  revision: {{ .Release.Revision | quote }}\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Release.Name }}-sub-pod\nspec:\n  containers:\n    - name: c\n      image: {{ .Values.image }}\n"),
		}, {
			Name: "templates/NOTES.txt",
			Data: []byte("sub notes for {{ .Release.Name }}"),
		}},
		Files: []*chart.File{{Name: "crds/same.yaml", Data: crd("subs.example.com")}},
	}
	off := &chart.Chart{
		Metadata: &chart.Metadata{Name: "off", Version: "1.0.0", APIVersion: "v2"},
		Values:   map[string]any{"msg": "off-default"},
		Templates: []*chart.File{{
			Name: "templates/cm.yaml",
			Data: []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: off\n"),
		}},
		Files: []*chart.File{{Name: "crds/off.yaml", Data: crd("offs.example.com")}},
	}
	parent := &chart.Chart{
		Metadata: &chart.Metadata{
			Name: "parent", Version: "1.0.0", APIVersion: "v2",
			Dependencies: []*chart.Dependency{
				{Name: "sub", Version: "1.0.0"},
				{Name: "off", Version: "1.0.0", Condition: "off.enabled"},
			},
		},
		Values: map[string]any{
			"global": map[string]any{"region": "eu"},
			"sub":    map[string]any{"msg": "from-parent"},
			"off":    map[string]any{"enabled": false},
		},
		Templates: []*chart.File{{
			Name: "templates/cm.yaml",
			Data: []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-parent\n"),
		}},
		Files: []*chart.File{{Name: "crds/same.yaml", Data: crd("parents.example.com")}},
	}
	parent.SetDependencies(sub, off)
	return parent
}

func subchartsByName(t *testing.T, c *mqlHelmChart) map[string]*mqlHelmChart {
	t.Helper()
	subs, err := c.subcharts()
	require.NoError(t, err)
	out := map[string]*mqlHelmChart{}
	for _, s := range subs {
		out[s.(*mqlHelmChart).Name.Data] = s.(*mqlHelmChart)
	}
	return out
}

// Synthetic: a subchart renders as part of its parent, with the values the
// parent passes down, the globals and the parent's release; no target
// showed this. Rendering it as a chart of its own gave it its own defaults
// and its own name as the release name.
func TestSubchartRendersWithParentValues(t *testing.T) {
	parent, err := newMqlHelmChart(newTestRuntime(), newSubchartTree(), "/repo/parent", nil)
	require.NoError(t, err)
	subs := subchartsByName(t, parent)
	sub := subs["sub"]

	vals, err := sub.renderedValues()
	require.NoError(t, err)
	valsMap := vals.(map[string]any)
	assert.Equal(t, "from-parent", valsMap["msg"])
	assert.Equal(t, map[string]any{"region": "eu"}, valsMap["global"])

	res, err := sub.resources()
	require.NoError(t, err)
	require.Len(t, res, 2)
	cm := res[0].(*mqlHelmResource)
	assert.Equal(t, "parent-sub", cm.Name.Data)
	data := cm.Manifest.Data.(map[string]any)["data"].(map[string]any)
	assert.Equal(t, "from-parent", data["msg"])
	assert.Equal(t, "eu", data["global"])
	assert.Equal(t, "1", data["revision"], "helm renders revision 1")

	images, err := sub.images()
	require.NoError(t, err)
	assert.Equal(t, []any{"sub:1"}, images)

	notes, err := sub.notes()
	require.NoError(t, err)
	assert.Equal(t, "sub notes for parent", notes)

	tmpls, err := sub.templates()
	require.NoError(t, err)
	var rendered []string
	for _, tpl := range tmpls {
		r, err := tpl.(*mqlHelmTemplate).rendered()
		require.NoError(t, err)
		rendered = append(rendered, r)
	}
	assert.Contains(t, rendered[0], "from-parent")

	// A disabled subchart renders nothing.
	off := subs["off"]
	offRes, err := off.resources()
	require.NoError(t, err)
	assert.Empty(t, offRes)
	offVals, err := off.renderedValues()
	require.NoError(t, err)
	assert.Equal(t, map[string]any{}, offVals)
}

// Measured: `helm template with-subchart ./testdata/with-subchart` (helm
// v4.3.3, 2026-12-11) renders the subchart's Service as
// "with-subchart-mysubchart": the parent's release name. The provider
// releases a chart under its own name when no release name is given.
func TestSubchartTestdataRendersUnderParentRelease(t *testing.T) {
	c, err := loader.LoadDir("../testdata/with-subchart")
	require.NoError(t, err)
	parent, err := newMqlHelmChart(newTestRuntime(), c, "../testdata/with-subchart", nil)
	require.NoError(t, err)
	sub := subchartsByName(t, parent)["mysubchart"]

	res, err := sub.resources()
	require.NoError(t, err)
	require.Len(t, res, 1)
	assert.Equal(t, "with-subchart-mysubchart", res[0].(*mqlHelmResource).Name.Data)

	vals, err := sub.renderedValues()
	require.NoError(t, err)
	// enabled comes from the parent's values.yaml, subImage from the subchart's.
	assert.Equal(t, true, vals.(map[string]any)["enabled"])
	assert.Contains(t, vals.(map[string]any), "subImage")
}

// Synthetic: a resource the parent's chart-wide list renders from a
// subchart template links back to that template; no target showed this.
func TestResourceTemplateResolvesSubchartTemplate(t *testing.T) {
	parent, err := newMqlHelmChart(newTestRuntime(), newSubchartTree(), "/repo/parent", nil)
	require.NoError(t, err)
	res, err := parent.resources()
	require.NoError(t, err)

	var fromSub *mqlHelmResource
	for _, r := range res {
		if hr := r.(*mqlHelmResource); hr.Name.Data == "parent-sub" {
			fromSub = hr
		}
	}
	require.NotNil(t, fromSub)
	tpl, err := fromSub.template()
	require.NoError(t, err)
	require.NotNil(t, tpl)
	assert.Equal(t, "templates/cm.yaml", tpl.Name.Data)

	subTemplates, err := subchartsByName(t, parent)["sub"].templates()
	require.NoError(t, err)
	assert.Same(t, subTemplates[0], tpl)
}

// Synthetic: CRDs follow the dependency conditions and keep one resource per
// file even when a parent and a subchart ship the same crds/ path; no
// target showed this.
func TestChartCRDsFollowConditionsAndStayDistinct(t *testing.T) {
	parent, err := newMqlHelmChart(newTestRuntime(), newSubchartTree(), "/repo/parent", nil)
	require.NoError(t, err)

	crds, err := parent.crds()
	require.NoError(t, err)
	var names []string
	for _, r := range crds {
		names = append(names, r.(*mqlHelmResource).Name.Data)
	}
	assert.ElementsMatch(t, []string{"parents.example.com", "subs.example.com"}, names)

	subCRDs, err := subchartsByName(t, parent)["sub"].crds()
	require.NoError(t, err)
	require.Len(t, subCRDs, 1)
	assert.Equal(t, "subs.example.com", subCRDs[0].(*mqlHelmResource).Name.Data)
}

// Synthetic: a NOTES.txt whose text happens to read as a manifest; no target
// showed this. Helm prints NOTES.txt and never applies it.
func TestChartResourcesSkipNotes(t *testing.T) {
	c := &chart.Chart{
		Metadata: &chart.Metadata{Name: "notes", Version: "1.0.0", APIVersion: "v2"},
		Templates: []*chart.File{
			{Name: "templates/NOTES.txt", Data: []byte("kind: Notice\nmetadata:\n  name: n\n")},
			{Name: "templates/cm.yaml", Data: []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n")},
		},
	}
	mqlChart, err := newMqlHelmChart(newTestRuntime(), c, "", nil)
	require.NoError(t, err)
	res, err := mqlChart.resources()
	require.NoError(t, err)
	require.Len(t, res, 1)
	assert.Equal(t, "ConfigMap", res[0].(*mqlHelmResource).Kind.Data)

	tmpls, err := mqlChart.templates()
	require.NoError(t, err)
	for _, tpl := range tmpls {
		if mt := tpl.(*mqlHelmTemplate); mt.Name.Data == "templates/NOTES.txt" {
			notesRes, err := mt.resources()
			require.NoError(t, err)
			assert.Empty(t, notesRes)
		}
	}
}

// Synthetic: Chart.lock entries as Helm writes them for aliased and
// same-named dependencies, plus a null entry; no target showed this.
func TestDependencyResolvedVersion(t *testing.T) {
	c := &chart.Chart{
		Metadata: &chart.Metadata{Name: "app", Version: "1.0.0", Dependencies: []*chart.Dependency{
			{Name: "redis", Version: "^1", Repository: "https://b.example.com", Alias: "cache"},
		}},
		Lock: &chart.Lock{Dependencies: []*chart.Dependency{
			nil,
			{Name: "redis", Version: "1.0.0", Repository: "https://a.example.com"},
			{Name: "redis", Version: "1.4.2", Repository: "https://b.example.com"},
		}},
	}
	mqlChart, err := newMqlHelmChart(newTestRuntime(), c, "/repo/app", nil)
	require.NoError(t, err)
	deps, err := mqlChart.dependencies()
	require.NoError(t, err)
	v, err := deps[0].(*mqlHelmDependency).resolvedVersion()
	require.NoError(t, err)
	assert.Equal(t, "1.4.2", v)
}
