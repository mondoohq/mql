// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/helm/connection"
	"go.mondoo.com/mql/types"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/engine"
)

func (r *mqlHelm) id() (string, error) {
	return "helm", nil
}

func (r *mqlHelm) charts() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.HelmConnection)
	charts := conn.Charts()

	var mqlCharts []any
	for _, lc := range charts {
		mqlChart, err := newTopLevelMqlHelmChart(r.MqlRuntime, lc)
		if err != nil {
			return nil, err
		}
		mqlCharts = append(mqlCharts, mqlChart)
	}
	return mqlCharts, nil
}

// newTopLevelMqlHelmChart materializes a chart loaded from the connection
// path, with its source and provenance. Every path that reaches a top-level
// chart goes through it, because all of them share one __id: a chart built
// without its source would leave the source fields null on the cached
// instance.
func newTopLevelMqlHelmChart(runtime *plugin.Runtime, lc connection.LoadedChart) (*mqlHelmChart, error) {
	src := lc.Source
	mqlChart, err := createMqlHelmChart(runtime, lc.Chart, lc.Path, nil, &src)
	if err != nil {
		return nil, err
	}
	// Provenance only exists for a chart fetched from a remote source
	// that ships a .prov; it stays nil for local charts and subcharts.
	mqlChart.provData = lc.ProvenanceData
	mqlChart.archiveSHA256 = lc.ArchiveSHA256
	return mqlChart, nil
}

type mqlHelmChartInternal struct {
	chartObj        *chart.Chart
	chartPath       string
	parentChart     *mqlHelmChart
	idKey           string
	renderedOnce    sync.Once
	rendered        map[string]string // full render output; set on the root chart only
	renderValues    map[string]any    // coalesced .Values of the root chart
	renderedErr     error
	resourcesOnce   sync.Once
	cachedResources []any
	resourcesErr    error
	provData        []byte // raw .prov contents; nil unless fetched with provenance
	archiveSHA256   string // hex sha256 of the fetched archive; "" for local charts

	// Where this chart's output sits in the root chart's render.
	pathsOnce sync.Once
	paths     []renderPath
	pathsErr  error

	// Dependency processing (condition, tags, import-values) runs on a copy
	// of chartObj, because Helm's processing removes disabled subcharts and
	// rewrites aliased dependency names in place. chartObj stays the chart
	// as loaded, so subcharts and dependencies still list disabled entries.
	depsOnce    sync.Once
	depChart    *chart.Chart               // processed copy that gets rendered
	depUserVals map[string]any             // -f/--set overrides
	depEnabled  map[*chart.Dependency]bool // keyed by the loaded (unprocessed) entry
	depErr      error
}

// newMqlHelmChart materializes a *chart.Chart as a helm.chart resource.
// parent is nil for a top-level chart and points at the vendoring chart
// for a subchart reached through subcharts(). The cache key (__id) is
// parent-qualified so that sibling subcharts sharing name+version under
// different parents don't collapse onto one cached instance.
func newMqlHelmChart(runtime *plugin.Runtime, c *chart.Chart, chartPath string, parent *mqlHelmChart) (*mqlHelmChart, error) {
	return createMqlHelmChart(runtime, c, chartPath, parent, nil)
}

// createMqlHelmChart is newMqlHelmChart with the chart's source. src is nil
// for a subchart and for a chart whose source is unknown; every source field
// is then null.
func createMqlHelmChart(runtime *plugin.Runtime, c *chart.Chart, chartPath string, parent *mqlHelmChart, src *connection.ChartSource) (*mqlHelmChart, error) {
	// Guard against archives that load with a nil Metadata pointer.
	// loader.LoadDir always populates Metadata for a valid chart, but
	// loader.LoadFile (the .tgz path) can return a chart with nil
	// Metadata on a truncated/malformed archive.
	if c == nil || c.Metadata == nil {
		return nil, errors.New("helm chart has no metadata")
	}
	meta := c.Metadata

	keywords := convert.SliceAnyToInterface(meta.Keywords)
	sources := convert.SliceAnyToInterface(meta.Sources)

	// Parent-qualify the cache key for subcharts. Sibling subcharts can
	// share name+version across different parents (and a vendored subchart
	// carries no filesystem path of its own), so without the parent chain
	// in the id distinct subcharts would collapse onto one cached instance.
	idKey := topLevelChartID(meta, chartPath)
	if parent != nil {
		idKey = parent.idKey + "/" + chartKey(meta, chartPath)
	}

	args := map[string]*llx.RawData{
		"__id":        llx.StringData(idKey),
		"isSubchart":  llx.BoolData(parent != nil),
		"name":        llx.StringData(meta.Name),
		"version":     llx.StringData(meta.Version),
		"apiVersion":  llx.StringData(meta.APIVersion),
		"type":        llx.StringData(string(meta.Type)),
		"appVersion":  llx.StringData(meta.AppVersion),
		"description": llx.StringData(meta.Description),
		"keywords":    llx.ArrayData(keywords, types.String),
		"home":        llx.StringData(meta.Home),
		"sources":     llx.ArrayData(sources, types.String),
		"icon":        llx.StringData(meta.Icon),
		"deprecated":  llx.BoolData(meta.Deprecated),
		"kubeVersion": llx.StringData(meta.KubeVersion),
	}
	if meta.Annotations == nil {
		args["annotations"] = llx.NilData
	} else {
		annotations := make(map[string]any, len(meta.Annotations))
		for k, v := range meta.Annotations {
			annotations[k] = v
		}
		args["annotations"] = llx.MapData(annotations, types.String)
	}
	maps.Copy(args, chartSourceArgs(src))

	res, err := CreateResource(runtime, "helm.chart", args)
	if err != nil {
		return nil, err
	}
	mqlChart := res.(*mqlHelmChart)
	mqlChart.chartObj = c
	mqlChart.chartPath = chartPath
	mqlChart.parentChart = parent
	mqlChart.idKey = idKey
	return mqlChart, nil
}

// chartSourceArgs turns a chart's source into the helm.chart source fields.
// A field that does not apply to the source type is null, as is every field
// when src is nil.
func chartSourceArgs(src *connection.ChartSource) map[string]*llx.RawData {
	strOrNil := func(v string) *llx.RawData {
		if v == "" {
			return llx.NilData
		}
		return llx.StringData(v)
	}
	if src == nil {
		src = &connection.ChartSource{}
	}
	return map[string]*llx.RawData{
		"sourceType":       strOrNil(src.Type),
		"repositoryUrl":    strOrNil(src.RepositoryURL),
		"archiveUrl":       strOrNil(src.ArchiveURL),
		"requestedVersion": strOrNil(src.RequestedVersion),
		"ociReference":     strOrNil(src.OCIReference),
		"archiveDigest":    strOrNil(src.ArchiveDigest),
	}
}

// registryRef parses the OCI reference a top-level chart was pulled from.
func (c *mqlHelmChart) registryRef() (*mqlHelmOciRef, error) {
	if c.OciReference.IsNull() || c.OciReference.Data == "" {
		c.RegistryRef.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parsed := parseOciRef(c.OciReference.Data, c.RequestedVersion.Data)
	res, err := CreateResource(c.MqlRuntime, "helm.ociRef", map[string]*llx.RawData{
		"__id":       llx.StringData(c.idKey + "/ociRef"),
		"reference":  llx.StringData(parsed.reference),
		"registry":   llx.StringData(parsed.registry),
		"repository": llx.StringData(parsed.repository),
		"tag":        llx.StringData(parsed.tag),
		"digest":     llx.StringData(parsed.digest),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlHelmOciRef), nil
}

// images lists the container images across the chart's rendered resources,
// each once, in resource order.
func (c *mqlHelmChart) images() ([]any, error) {
	resources, err := c.fetchResources()
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, r := range resources {
		res, ok := r.(*mqlHelmResource)
		if !ok {
			continue
		}
		out = appendUnique(out, manifestImages(res.Manifest.Data))
	}
	return out, nil
}

// chartKey includes the chart's filesystem path so two distinct charts that
// happen to share name + version (common for feature-branch forks in a
// multi-chart directory) don't collide on CreateResource's cache.
func chartKey(meta *chart.Metadata, chartPath string) string {
	key := meta.Name + ":" + meta.Version
	if chartPath != "" {
		key += ":" + chartPath
	}
	return key
}

// topLevelChartID is the __id of a chart loaded directly from the
// connection path. Resources owned by a chart (templates, files,
// maintainers, dependencies, rendered resources) are prefixed with it.
func topLevelChartID(meta *chart.Metadata, chartPath string) string {
	return "helm.chart:" + chartKey(meta, chartPath)
}

func (c *mqlHelmChart) id() (string, error) {
	if c.idKey != "" {
		return c.idKey, nil
	}
	key := c.Name.Data + ":" + c.Version.Data
	if c.chartPath != "" {
		key += ":" + c.chartPath
	}
	return "helm.chart:" + key, nil
}

// processDependencies evaluates the chart's dependency conditions, tags and
// import-values against the values the render uses, the way `helm install`
// and `helm template` do before rendering. It works on a deep copy of the
// chart tree and records, for every dependency entry in the loaded tree,
// whether Helm enabled it.
func (c *mqlHelmChart) processDependencies() (*chart.Chart, map[string]any, error) {
	c.depsOnce.Do(func() {
		// The -f/--set overrides, merged on top of the chart's bundled
		// values by the render, exactly as `helm install` does.
		userVals := c.userValues()
		c.depUserVals = userVals

		copies := map[*chart.Dependency]*chart.Dependency{}
		processed := copyChartTree(c.chartObj, copies)
		if err := chartutil.ProcessDependenciesWithMerge(processed, userVals); err != nil {
			c.depErr = err
			return
		}
		c.depChart = processed
		c.depEnabled = make(map[*chart.Dependency]bool, len(copies))
		for loaded, cp := range copies {
			c.depEnabled[loaded] = cp.Enabled
		}
	})
	return c.depChart, c.depUserVals, c.depErr
}

// rootChart returns the top-level chart this chart was reached from.
func (c *mqlHelmChart) rootChart() *mqlHelmChart {
	root := c
	for root.parentChart != nil {
		root = root.parentChart
	}
	return root
}

// copyChartTree deep-copies the parts of a chart tree that Helm's dependency
// processing mutates: metadata, dependency entries, values and the subchart
// list. Templates and files are shared, since rendering only reads them.
// copies maps every dependency entry of the original tree to its copy.
func copyChartTree(c *chart.Chart, copies map[*chart.Dependency]*chart.Dependency) *chart.Chart {
	out := &chart.Chart{
		Raw:       c.Raw,
		Lock:      c.Lock,
		Templates: c.Templates,
		Values:    copyValueMap(c.Values),
		Schema:    c.Schema,
		Files:     c.Files,
	}
	if c.Metadata != nil {
		md := *c.Metadata
		if c.Metadata.Dependencies != nil {
			md.Dependencies = make([]*chart.Dependency, 0, len(c.Metadata.Dependencies))
			for _, dep := range c.Metadata.Dependencies {
				if dep == nil {
					continue
				}
				cp := *dep
				copies[dep] = &cp
				md.Dependencies = append(md.Dependencies, &cp)
			}
		}
		out.Metadata = &md
	}
	subs := c.Dependencies()
	subCopies := make([]*chart.Chart, 0, len(subs))
	for _, sub := range subs {
		if sub == nil {
			continue
		}
		subCopies = append(subCopies, copyChartTree(sub, copies))
	}
	out.SetDependencies(subCopies...)
	return out
}

func copyValueMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = copyValue(v)
	}
	return out
}

func copyValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return copyValueMap(t)
	case chartutil.Values:
		return chartutil.Values(copyValueMap(t))
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = copyValue(e)
		}
		return out
	default:
		return v
	}
}

// renderRoot renders the whole chart tree once, from the top-level chart,
// the way `helm template` does: dependency conditions and import-values are
// applied first, and every subchart renders with the values its parent
// passes down, the globals and the release. Only called on a root chart.
func (c *mqlHelmChart) renderRoot() (map[string]string, error) {
	c.renderedOnce.Do(func() {
		ro := c.renderOptions()

		processed, userVals, err := c.processDependencies()
		if err != nil {
			c.renderedErr = err
			return
		}

		name := ro.ReleaseName
		if name == "" {
			name = c.chartObj.Name()
		}
		options := chartutil.ReleaseOptions{
			Name:      name,
			Namespace: ro.Namespace,
			// `helm template` and `helm install` render revision 1.
			Revision:  1,
			IsInstall: !ro.IsUpgrade,
			IsUpgrade: ro.IsUpgrade,
		}

		caps, err := renderCapabilities(ro)
		if err != nil {
			c.renderedErr = err
			return
		}

		vals, err := chartutil.ToRenderValues(processed, userVals, options, caps)
		if err != nil {
			c.renderedErr = err
			return
		}
		// Stash the coalesced values (defaults + overrides) so
		// renderedValues() can expose exactly what drove the render.
		if cv, ok := vals["Values"].(chartutil.Values); ok {
			c.renderValues = map[string]any(cv)
		}

		e := engine.Engine{Strict: false}
		c.rendered, c.renderedErr = e.Render(processed, vals)
	})
	return c.rendered, c.renderedErr
}

// fetchRendered returns the render output of this chart and its subcharts,
// keyed as Helm keys it: "<chart path>/templates/<file>", where the chart
// path of a subchart is "<parent path>/charts/<name or alias>". A subchart's
// output is taken from its root chart's render; a disabled subchart has
// none.
func (c *mqlHelmChart) fetchRendered() (map[string]string, error) {
	all, err := c.rootChart().renderRoot()
	if err != nil {
		return nil, err
	}
	if c.parentChart == nil {
		return all, nil
	}
	paths, err := c.renderPaths()
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for k, v := range all {
		for _, p := range paths {
			if strings.HasPrefix(k, p.prefix+"/") {
				out[k] = v
				break
			}
		}
	}
	return out, nil
}

// renderPath is one place a chart's output sits in its root chart's render.
// A subchart has one per alias it renders under (and none when disabled).
type renderPath struct {
	prefix     string   // render key prefix, "app/charts/redis"
	valuesPath []string // keys of its .Values table in the root's values
}

// renderPaths lists where this chart renders in its root chart's render.
func (c *mqlHelmChart) renderPaths() ([]renderPath, error) {
	c.pathsOnce.Do(func() {
		if c.parentChart == nil {
			c.paths = []renderPath{{prefix: c.chartObj.Name()}}
			return
		}
		parentPaths, err := c.parentChart.renderPaths()
		if err != nil {
			c.pathsErr = err
			return
		}
		names, err := c.renderNames()
		if err != nil {
			c.pathsErr = err
			return
		}
		for _, pp := range parentPaths {
			for _, n := range names {
				c.paths = append(c.paths, renderPath{
					prefix:     pp.prefix + "/charts/" + n,
					valuesPath: append(slices.Clone(pp.valuesPath), n),
				})
			}
		}
	})
	return c.paths, c.pathsErr
}

// renderNames lists the names a subchart renders under in its parent, as
// Helm's dependency processing decides them: every enabled dependency entry
// that the subchart satisfies (by name and version range) renders it, under
// the entry's alias when it has one. A subchart that no entry declares
// renders under its own name.
func (c *mqlHelmChart) renderNames() ([]string, error) {
	root := c.rootChart()
	if _, _, err := root.processDependencies(); err != nil {
		return nil, err
	}
	var names []string
	declared := false
	for _, dep := range c.parentChart.chartObj.Metadata.Dependencies {
		if dep == nil || dep.Name != c.chartObj.Name() || !chartutil.IsCompatibleRange(dep.Version, c.chartObj.Metadata.Version) {
			continue
		}
		declared = true
		if !root.depEnabled[dep] {
			continue
		}
		name := dep.Name
		if dep.Alias != "" {
			name = dep.Alias
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if !declared {
		names = []string{c.chartObj.Name()}
	}
	return names, nil
}

// renderedValuesAt reads a chart's .Values table out of the root chart's
// coalesced values. Empty when the table is missing.
func renderedValuesAt(root map[string]any, valuesPath []string) map[string]any {
	cur := root
	for _, key := range valuesPath {
		switch next := cur[key].(type) {
		case map[string]any:
			cur = next
		case chartutil.Values:
			cur = next
		default:
			return map[string]any{}
		}
	}
	if cur == nil {
		return map[string]any{}
	}
	return cur
}

// renderOptions reads the connection's parsed render configuration. A
// subchart shares its parent connection, so this works at any depth.
func (c *mqlHelmChart) renderOptions() connection.RenderOptions {
	conn, ok := c.MqlRuntime.Connection.(*connection.HelmConnection)
	if !ok {
		return connection.RenderOptions{Namespace: "default"}
	}
	return conn.RenderOptions()
}

// userValues returns a copy of the connection's merged -f/--set overrides.
func (c *mqlHelmChart) userValues() map[string]any {
	conn, ok := c.MqlRuntime.Connection.(*connection.HelmConnection)
	if !ok || conn.UserValues() == nil {
		return map[string]any{}
	}
	return copyValueMap(conn.UserValues())
}

// renderCapabilities builds the .Capabilities object from a target kube
// version and any --api-versions, falling back to helm's defaults.
func renderCapabilities(ro connection.RenderOptions) (*chartutil.Capabilities, error) {
	caps := chartutil.DefaultCapabilities.Copy()
	if ro.KubeVersion != "" {
		kv, err := chartutil.ParseKubeVersion(ro.KubeVersion)
		if err != nil {
			return nil, err
		}
		caps.KubeVersion = *kv
	}
	for _, av := range ro.APIVersions {
		caps.APIVersions = append(caps.APIVersions, av)
	}
	return caps, nil
}

func (c *mqlHelmChart) dependencies() ([]any, error) {
	deps := c.chartObj.Metadata.Dependencies
	var mqlDeps []any
	for i, dep := range deps {
		if dep == nil {
			continue
		}
		mqlDep, err := newMqlHelmDependency(c, dep, "dep", i)
		if err != nil {
			return nil, err
		}
		mqlDeps = append(mqlDeps, mqlDep)
	}
	return mqlDeps, nil
}

// subcharts wraps chart.Dependencies() — the subchart bodies actually
// loaded from charts/ — as fully recursive helm.chart resources, reusing
// newMqlHelmChart so every chart field works per-subchart. This is the
// loaded subchart objects, distinct from dependencies() which reads the
// declared dependency entries from Chart.yaml.
func (c *mqlHelmChart) subcharts() ([]any, error) {
	subs := c.chartObj.Dependencies()
	mqlSubs := make([]any, 0, len(subs))
	for _, sub := range subs {
		// A vendored subchart has no filesystem path of its own; the
		// parent-qualified id keeps siblings distinct.
		mqlSub, err := newMqlHelmChart(c.MqlRuntime, sub, "", c)
		if err != nil {
			return nil, err
		}
		mqlSubs = append(mqlSubs, mqlSub)
	}
	return mqlSubs, nil
}

func (c *mqlHelmChart) parent() (*mqlHelmChart, error) {
	if c.parentChart == nil {
		c.Parent.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return c.parentChart, nil
}

func (c *mqlHelmChart) maintainers() ([]any, error) {
	maintainers := c.chartObj.Metadata.Maintainers
	var mqlMaintainers []any
	for i, m := range maintainers {
		mqlM, err := newMqlHelmMaintainer(c.MqlRuntime, c.idKey, i, m)
		if err != nil {
			return nil, err
		}
		mqlMaintainers = append(mqlMaintainers, mqlM)
	}
	return mqlMaintainers, nil
}

// templates lists the chart's own templates with their rendered output. A
// render failure is attached to every template, where rendered() and
// resources() return it; the raw source stays readable.
func (c *mqlHelmChart) templates() ([]any, error) {
	rendered, renderErr := c.fetchRendered()
	var paths []renderPath
	if renderErr == nil {
		paths, renderErr = c.renderPaths()
	}
	if renderErr != nil {
		log.Warn().Err(renderErr).Str("chart", c.chartObj.Name()).Msg("failed to render helm chart templates")
	}
	// A subchart that renders under several aliases shows the output of the
	// first; a disabled subchart renders nothing.
	prefix := c.chartObj.Name()
	if len(paths) > 0 {
		prefix = paths[0].prefix
	}

	var mqlTemplates []any
	for _, t := range c.chartObj.Templates {
		renderKey := prefix + "/" + t.Name
		mqlT, err := newMqlHelmTemplate(c.MqlRuntime, c.idKey, renderKey, t, rendered[renderKey], renderErr)
		if err != nil {
			return nil, err
		}
		mqlTemplates = append(mqlTemplates, mqlT)
	}
	return mqlTemplates, nil
}

// templateForKey finds the template, in this chart or one of its subcharts,
// that produced the render output under key.
func (c *mqlHelmChart) templateForKey(key string) (*mqlHelmTemplate, error) {
	paths, err := c.renderPaths()
	if err != nil {
		return nil, err
	}
	templates, err := c.templates()
	if err != nil {
		return nil, err
	}
	for _, p := range paths {
		name, ok := strings.CutPrefix(key, p.prefix+"/")
		if !ok {
			continue
		}
		for _, t := range templates {
			if mqlT, ok := t.(*mqlHelmTemplate); ok && mqlT.Name.Data == name {
				return mqlT, nil
			}
		}
	}
	subs, err := c.subcharts()
	if err != nil {
		return nil, err
	}
	for _, s := range subs {
		if t, err := s.(*mqlHelmChart).templateForKey(key); err != nil || t != nil {
			return t, err
		}
	}
	return nil, nil
}

func (c *mqlHelmChart) values() (any, error) {
	dict, err := convert.JsonToDict(c.chartObj.Values)
	if err != nil {
		return nil, err
	}
	return dict, nil
}

func (c *mqlHelmChart) resources() ([]any, error) {
	return c.fetchResources()
}

// notesFileSuffix marks the NOTES.txt templates, which Helm prints after an
// install instead of applying them.
const notesFileSuffix = "NOTES.txt"

// fetchResources parses every rendered template into K8s resources
// and caches the result on the chart's Internal struct so repeated
// reads of helm.chart.resources don't reparse the same YAML on
// every access. helm.template.resources parses its own rendered
// string directly (scoped to a single template), so it doesn't go
// through this cache.
//
// A render failure is returned as the error: an empty list would let a
// policy over the resources pass without anything having been checked.
func (c *mqlHelmChart) fetchResources() ([]any, error) {
	c.resourcesOnce.Do(func() {
		rendered, err := c.fetchRendered()
		if err != nil {
			c.resourcesErr = err
			return
		}
		c.cachedResources = []any{}
		// Walk templates in name order so resources (and the images
		// collected from them) come back in the same order on every scan.
		for _, templateKey := range slices.Sorted(maps.Keys(rendered)) {
			if strings.HasSuffix(templateKey, notesFileSuffix) {
				continue
			}
			content := rendered[templateKey]
			resources, err := parseK8sResources(c.MqlRuntime, c.idKey, templateKey, content, false)
			if err != nil {
				continue
			}
			// Wire each resource back to this chart so helm.resource.template
			// resolves to the real, materialized helm.template (never a husk).
			for _, r := range resources {
				if res, ok := r.(*mqlHelmResource); ok {
					res.ownerChart = c
				}
			}
			c.cachedResources = append(c.cachedResources, resources...)
		}
	})
	return c.cachedResources, c.resourcesErr
}

func (c *mqlHelmChart) files() ([]any, error) {
	var mqlFiles []any
	for _, f := range c.chartObj.Files {
		mqlF, err := newMqlHelmFile(c.MqlRuntime, c.idKey, f)
		if err != nil {
			return nil, err
		}
		mqlFiles = append(mqlFiles, mqlF)
	}
	return mqlFiles, nil
}

type mqlHelmDependencyInternal struct {
	parentChart *mqlHelmChart
}

// renderedValues exposes the coalesced values (chart defaults merged
// with -f/--set overrides) that drove the render, distinct from values()
// which is always the bundled values.yaml. A subchart reports the .Values
// it rendered with: the table its parent passes down, with the globals.
func (c *mqlHelmChart) renderedValues() (any, error) {
	root := c.rootChart()
	// renderRoot stores the coalesced values before engine.Render runs, so
	// they are available even when rendering later fails (a missing
	// `required` value). Without them the error is the answer.
	if _, err := root.renderRoot(); err != nil && root.renderValues == nil {
		return nil, err
	}
	paths, err := c.renderPaths()
	if err != nil {
		return nil, err
	}
	vals := map[string]any{}
	if len(paths) > 0 {
		vals = renderedValuesAt(root.renderValues, paths[0].valuesPath)
	}
	return convert.JsonToDict(vals)
}

// notes returns the chart's rendered templates/NOTES.txt, or empty when
// the chart ships none.
func (c *mqlHelmChart) notes() (string, error) {
	rendered, err := c.fetchRendered()
	if err != nil {
		return "", err
	}
	paths, err := c.renderPaths()
	if err != nil {
		return "", err
	}
	if len(paths) == 0 {
		return "", nil
	}
	return rendered[paths[0].prefix+"/templates/"+notesFileSuffix], nil
}

// crds parses the CustomResourceDefinition YAML under the crds/ directory of
// the chart and of its enabled subcharts, as Helm installs them. Helm never
// templates these, so they're parsed verbatim and flagged isCRD.
func (c *mqlHelmChart) crds() ([]any, error) {
	processed, _, err := c.rootChart().processDependencies()
	if err != nil {
		return nil, err
	}
	paths, err := c.renderPaths()
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, crd := range processed.CRDObjects() {
		if crd.File == nil {
			continue
		}
		// Filename is the CRD's path in the processed chart tree,
		// "app/charts/sub/crds/x.yaml", so the same crds/x.yaml in a
		// parent and a subchart stays two resources.
		filename := filepath.ToSlash(crd.Filename)
		if !slices.ContainsFunc(paths, func(p renderPath) bool { return strings.HasPrefix(filename, p.prefix+"/") }) {
			continue
		}
		resources, err := parseK8sResources(c.MqlRuntime, c.idKey, filename, string(crd.File.Data), true)
		if err != nil {
			continue
		}
		out = append(out, resources...)
	}
	return out, nil
}

// valuesSchema returns the parsed values.schema.json, or null when the
// chart ships no schema.
func (c *mqlHelmChart) valuesSchema() (any, error) {
	if len(c.chartObj.Schema) == 0 {
		return nil, nil
	}
	var parsed any
	if err := json.Unmarshal(c.chartObj.Schema, &parsed); err != nil {
		return nil, err
	}
	return convert.JsonToDict(parsed)
}

// hooks returns the rendered resources carrying a helm.sh/hook annotation.
func (c *mqlHelmChart) hooks() ([]any, error) {
	resources, err := c.fetchResources()
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, r := range resources {
		if res, ok := r.(*mqlHelmResource); ok && res.IsHook.Data {
			out = append(out, res)
		}
	}
	return out, nil
}

type mqlHelmChartDependencyLockInternal struct {
	parentChart *mqlHelmChart
	lockObj     *chart.Lock
}

// lock exposes the chart's Chart.lock, or null when the chart has none.
func (c *mqlHelmChart) lock() (*mqlHelmChartDependencyLock, error) {
	lock := c.chartObj.Lock
	if lock == nil {
		c.Lock.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := CreateResource(c.MqlRuntime, "helm.chart.dependencyLock", map[string]*llx.RawData{
		"__id":      llx.StringData(c.idKey + "/lock"),
		"digest":    llx.StringData(lock.Digest),
		"generated": llx.TimeData(lock.Generated),
	})
	if err != nil {
		return nil, err
	}
	mqlLock := res.(*mqlHelmChartDependencyLock)
	mqlLock.parentChart = c
	mqlLock.lockObj = lock
	return mqlLock, nil
}

func (l *mqlHelmChartDependencyLock) dependencies() ([]any, error) {
	out := []any{}
	if l.lockObj == nil || l.parentChart == nil {
		return out, nil
	}
	for i, dep := range l.lockObj.Dependencies {
		if dep == nil {
			continue
		}
		mqlDep, err := newMqlHelmDependency(l.parentChart, dep, "lock", i)
		if err != nil {
			return nil, err
		}
		out = append(out, mqlDep)
	}
	return out, nil
}

// newMqlHelmDependency materializes a chart.Dependency. parent is the
// chart that declared (or locked) it, used by resolvedVersion() and
// chart() to reach the parent's lock file and vendored subcharts.
// idScope ("dep" for declared dependencies, "lock" for Chart.lock
// entries) keeps a declared dependency and its locked counterpart from
// colliding on the resource cache. The id is qualified by the parent
// chart's id (which carries its path) and the entry's position, so two
// aliases of one chart, or same-named parents at different paths, stay
// distinct.
func newMqlHelmDependency(parent *mqlHelmChart, dep *chart.Dependency, idScope string, idx int) (*mqlHelmDependency, error) {
	tags := convert.SliceAnyToInterface(dep.Tags)

	importValues := make([]any, 0, len(dep.ImportValues))
	for _, iv := range dep.ImportValues {
		d, err := convert.JsonToDict(iv)
		if err != nil {
			continue
		}
		importValues = append(importValues, d)
	}

	res, err := CreateResource(parent.MqlRuntime, "helm.dependency", map[string]*llx.RawData{
		"__id":         llx.StringData(parent.idKey + "/" + idScope + "/" + strconv.Itoa(idx) + ":" + dep.Name + ":" + dep.Alias),
		"name":         llx.StringData(dep.Name),
		"version":      llx.StringData(dep.Version),
		"repository":   llx.StringData(dep.Repository),
		"condition":    llx.StringData(dep.Condition),
		"tags":         llx.ArrayData(tags, types.String),
		"enabled":      dependencyEnabled(parent, dep, idScope),
		"alias":        llx.StringData(dep.Alias),
		"sourceType":   llx.StringData(classifyHelmSource(dep.Repository, dep.Alias)),
		"importValues": llx.ArrayData(importValues, types.Dict),
	})
	if err != nil {
		return nil, err
	}
	mqlDep := res.(*mqlHelmDependency)
	mqlDep.parentChart = parent
	return mqlDep, nil
}

// dependencyEnabled reports whether Helm renders a dependency, evaluated
// against the values the render uses (condition, then tags). A Chart.lock
// entry carries no condition of its own; it's enabled when a declared
// dependency it locks is. Null when the values could not be evaluated or
// no declared dependency matches the lock entry.
func dependencyEnabled(parent *mqlHelmChart, dep *chart.Dependency, idScope string) *llx.RawData {
	root := parent.rootChart()
	if _, _, err := root.processDependencies(); err != nil {
		log.Warn().Err(err).Str("chart", parent.chartObj.Name()).Str("dependency", dep.Name).Msg("helm: could not evaluate dependency conditions")
		return llx.NilData
	}
	if idScope != "lock" {
		enabled, ok := root.depEnabled[dep]
		if !ok {
			return llx.NilData
		}
		return llx.BoolData(enabled)
	}
	matched := false
	for _, declared := range parent.chartObj.Metadata.Dependencies {
		if declared == nil || declared.Name != dep.Name || declared.Repository != dep.Repository {
			continue
		}
		enabled, ok := root.depEnabled[declared]
		if !ok {
			continue
		}
		if enabled {
			return llx.BoolData(true)
		}
		matched = true
	}
	if !matched {
		return llx.NilData
	}
	return llx.BoolData(false)
}

// resolvedVersion returns the concrete version Helm locked for this
// dependency, read from the parent chart's Chart.lock. Empty when there
// is no lock file or the dependency isn't locked.
func (d *mqlHelmDependency) resolvedVersion() (string, error) {
	if d.parentChart == nil || d.parentChart.chartObj.Lock == nil {
		return "", nil
	}
	// Chart.lock records the chart name, never the alias, so the aliases of
	// one chart share its locked entry. The repository tells apart two
	// entries of the same name from different repositories.
	version := ""
	for _, locked := range d.parentChart.chartObj.Lock.Dependencies {
		if locked == nil || locked.Name != d.Name.Data {
			continue
		}
		if locked.Repository == d.Repository.Data {
			return locked.Version, nil
		}
		if version == "" {
			version = locked.Version
		}
	}
	return version, nil
}

// chart links to the vendored subchart that satisfies this dependency,
// matched by name or alias against the parent's loaded subcharts. Null
// when the dependency isn't vendored on disk.
func (d *mqlHelmDependency) chart() (*mqlHelmChart, error) {
	if d.parentChart != nil {
		for _, sub := range d.parentChart.chartObj.Dependencies() {
			if sub.Name() == d.Name.Data || (d.Alias.Data != "" && sub.Name() == d.Alias.Data) {
				return newMqlHelmChart(d.MqlRuntime, sub, "", d.parentChart)
			}
		}
	}
	d.Chart.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// classifyHelmSource categorizes a dependency's source from its
// repository value (offline, no network). An empty repository with an
// alias is a sibling-chart reference; an empty repository with neither
// is unknown.
func classifyHelmSource(repository, alias string) string {
	repo := strings.TrimSpace(repository)
	switch {
	case repo == "":
		if alias != "" {
			return "alias"
		}
		return "unknown"
	case strings.HasPrefix(repo, "oci://"):
		return "oci"
	case strings.HasPrefix(repo, "https://"):
		return "https"
	case strings.HasPrefix(repo, "http://"):
		return "http"
	case strings.HasPrefix(repo, "file://"), strings.HasPrefix(repo, "./"), strings.HasPrefix(repo, "../"), strings.HasPrefix(repo, "/"):
		return "file"
	default:
		return "unknown"
	}
}

func (d *mqlHelmDependency) registryRef() (*mqlHelmOciRef, error) {
	if d.SourceType.Data != "oci" {
		d.RegistryRef.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	parsed := parseOciRef(d.Repository.Data, d.Version.Data)

	res, err := CreateResource(d.MqlRuntime, "helm.ociRef", map[string]*llx.RawData{
		"__id":       llx.StringData(d.__id + "/ociRef"),
		"reference":  llx.StringData(parsed.reference),
		"registry":   llx.StringData(parsed.registry),
		"repository": llx.StringData(parsed.repository),
		"tag":        llx.StringData(parsed.tag),
		"digest":     llx.StringData(parsed.digest),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlHelmOciRef), nil
}

type ociRef struct {
	reference  string
	registry   string
	repository string
	tag        string
	digest     string
}

// parseOciRef decomposes an oci:// reference (and the dependency's
// version constraint) into registry / repository / tag / digest. It is
// defensive: an unparseable reference yields whatever parts could be
// recovered with empty strings for the rest, and never panics.
//
//	oci://ghcr.io/acme/charts/redis        -> registry=ghcr.io repository=acme/charts/redis
//	oci://ghcr.io/acme/redis:1.2.3         -> ... tag=1.2.3
//	oci://ghcr.io/acme/redis@sha256:abc... -> ... digest=sha256:abc...
//
// The tag falls back to the dependency version when it's a concrete
// version (no range operators); the digest falls back to the version
// when the version itself pins a sha256 digest.
func parseOciRef(repository, version string) ociRef {
	ref := ociRef{reference: repository}

	rest := strings.TrimPrefix(strings.TrimSpace(repository), "oci://")

	// A digest pin (@sha256:...) takes precedence over a :tag suffix.
	if before, after, ok := strings.CutLast(rest, "@"); ok {
		ref.digest = after
		rest = before
	}

	// Split host from path. Everything before the first "/" is the
	// registry host; the remainder is the repository path.
	if slash := strings.Index(rest, "/"); slash != -1 {
		ref.registry = rest[:slash]
		repoPath := rest[slash+1:]

		// A :tag suffix on the final path segment (only when no digest
		// was found, and only if the colon isn't part of a host:port —
		// which lives in the registry segment, already split off).
		if ref.digest == "" {
			if before, after, ok := strings.CutLast(repoPath, ":"); ok {
				ref.tag = after
				repoPath = before
			}
		}
		ref.repository = repoPath
	} else {
		// No path component — treat the whole thing as the registry.
		ref.registry = rest
	}

	// Fall back to the version constraint for tag/digest when the
	// reference itself didn't carry one.
	v := strings.TrimSpace(version)
	if ref.digest == "" && strings.HasPrefix(v, "sha256:") {
		ref.digest = v
	} else if ref.tag == "" && v != "" && isConcreteVersion(v) {
		ref.tag = v
	}

	return ref
}

// isConcreteVersion reports whether a version string is a single
// concrete version rather than a SemVer range/constraint. OCI tags are
// concrete, so only a concrete version maps onto a tag.
// A wildcard is a whole x, X or * segment of the version core (1.x, 1.2.X);
// an x elsewhere is part of a concrete version (0.1.0-next, 1.0.0-linux).
func isConcreteVersion(v string) bool {
	if strings.ContainsAny(v, "^~*><= |,") {
		return false
	}
	core, _, _ := strings.Cut(v, "-")
	core, _, _ = strings.Cut(core, "+")
	for seg := range strings.SplitSeq(core, ".") {
		if seg == "x" || seg == "X" {
			return false
		}
	}
	return true
}

func newMqlHelmMaintainer(runtime *plugin.Runtime, chartID string, idx int, m *chart.Maintainer) (*mqlHelmMaintainer, error) {
	// Include the loop index so a chart that declares two maintainers
	// with the same name doesn't silently dedupe through the resource
	// cache. (The Helm spec permits duplicate maintainer names.) chartID
	// is the owning chart's id, so same-named charts at different paths
	// keep their own maintainers.
	id := chartID + "/maintainer/" + strconv.Itoa(idx) + ":" + m.Name
	res, err := CreateResource(runtime, "helm.maintainer", map[string]*llx.RawData{
		"__id":  llx.StringData(id),
		"name":  llx.StringData(m.Name),
		"email": llx.StringData(m.Email),
		"url":   llx.StringData(m.URL),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlHelmMaintainer), nil
}

// newMqlHelmFile materializes a chart file. chartID is the owning chart's
// id, so same-named charts at different paths keep their own files.
func newMqlHelmFile(runtime *plugin.Runtime, chartID string, f *chart.File) (*mqlHelmFile, error) {
	res, err := CreateResource(runtime, "helm.file", map[string]*llx.RawData{
		"__id":     llx.StringData(chartID + "/file:" + f.Name),
		"path":     llx.StringData(f.Name),
		"size":     llx.IntData(int64(len(f.Data))),
		"isBinary": llx.BoolData(!utf8.Valid(f.Data)),
	})
	if err != nil {
		return nil, err
	}
	mqlFile := res.(*mqlHelmFile)
	mqlFile.cacheData = f.Data
	return mqlFile, nil
}

type mqlHelmFileInternal struct {
	cacheData []byte
}

func (f *mqlHelmFile) content() (string, error) {
	return string(f.cacheData), nil
}
