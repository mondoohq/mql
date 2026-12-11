// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
	"gopkg.in/yaml.v3"
	"sigs.k8s.io/kustomize/api/krusty"
	"sigs.k8s.io/kustomize/api/resmap"
	kustomizeTypes "sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/kustomize/kyaml/filesys"
)

func (k *mqlKustomizeKustomization) resources() ([]any, error) {
	rendered, err := k.fetchRendered()
	if err != nil {
		// Propagate render failures so a broken overlay surfaces in
		// audits rather than silently passing checks that count
		// resources. Matches the helm.template.resources contract.
		return nil, err
	}

	allResources := make([]any, 0, len(rendered))
	for idx, obj := range rendered {
		mqlRes, err := newMqlKustomizeResource(k.MqlRuntime, k.kustPath, idx, obj)
		if err != nil {
			return nil, err
		}
		allResources = append(allResources, mqlRes)
	}
	return allResources, nil
}

func (k *mqlKustomizeKustomization) fetchRendered() ([]map[string]any, error) {
	// Trigger the same lazy-resolve path as the other accessors so the
	// rendered fetch works on resources constructed via init (no Internal
	// state set yet).
	if _, _, err := k.resolveEntry(); err != nil {
		return nil, err
	}
	k.renderedOnce.Do(func() {
		k.rendered, k.renderedErr = renderKustomization(k.kustPath, helmCommand())
	})
	return k.rendered, k.renderedErr
}

// helmCommand returns the helm binary used to inflate `helmCharts`: the one
// found on PATH, or plain "helm" when there is none, so that a kustomization
// with charts fails with an error naming the missing binary.
func helmCommand() string {
	if p, err := exec.LookPath("helm"); err == nil {
		return p
	}
	return "helm"
}

// renderOptions returns the krusty options for a render. Helm inflation is
// on, as with `kustomize build --enable-helm`, limited to vendored charts by
// chartGuardFS. With it off, krusty refuses
// every kustomization that declares `helmCharts`, so nothing it renders could
// be read, not even the resources that come from plain manifests.
func renderOptions(helmCmd string) *krusty.Options {
	opts := krusty.MakeDefaultOptions()
	opts.PluginConfig.HelmConfig = kustomizeTypes.HelmConfig{
		Enabled: true,
		Command: helmCmd,
	}
	return opts
}

// renderKustomization runs `kustomize build` on dir. Helm charts are
// inflated only from the chart home; chartGuardFS fails the render before
// krusty would download one. Every failure is
// returned: a resource that can't be read back from the render fails the
// whole render rather than leaving it out, so the resource list is never
// shorter than what kustomize produced.
func renderKustomization(dir, helmCmd string) ([]map[string]any, error) {
	kustomizer := krusty.MakeKustomizer(renderOptions(helmCmd))
	guard := &chartGuardFS{FileSystem: filesys.MakeFsOnDisk()}
	var resMap resmap.ResMap
	err := withHelmEnv(func() error {
		var runErr error
		resMap, runErr = kustomizer.Run(guard, dir)
		return runErr
	})
	if gerr := guard.firstErr(); gerr != nil {
		return nil, gerr
	}
	if err != nil {
		if isHelmNotRunnable(err, helmCmd) {
			return nil, fmt.Errorf("kustomize: cannot inflate helmCharts in %s: helm binary %q not found; "+
				"rendering helmCharts needs helm v3 or v4 on PATH: %w", dir, helmCmd, err)
		}
		return nil, err
	}

	resources := make([]map[string]any, 0, len(resMap.Resources()))
	for _, res := range resMap.Resources() {
		yamlBytes, err := res.AsYAML()
		if err != nil {
			return nil, fmt.Errorf("kustomize: cannot convert rendered %s to YAML: %w", res.CurId(), err)
		}
		var obj map[string]any
		if err := yaml.Unmarshal(yamlBytes, &obj); err != nil {
			return nil, fmt.Errorf("kustomize: cannot decode rendered %s: %w", res.CurId(), err)
		}
		resources = append(resources, obj)
	}
	return resources, nil
}

// isHelmNotRunnable reports whether err comes from starting the helm binary
// itself, as opposed to helm running and failing on a chart. A bare command
// name that PATH doesn't resolve fails with *exec.Error; a path that doesn't
// exist fails to start with a *fs.PathError for that path.
func isHelmNotRunnable(err error, helmCmd string) bool {
	var execErr *exec.Error
	if errors.As(err, &execErr) && execErr.Name == helmCmd {
		return true
	}
	var pathErr *fs.PathError
	return errors.As(err, &pathErr) && pathErr.Path == helmCmd
}

func newMqlKustomizeResource(runtime *plugin.Runtime, kustPath string, idx int, obj map[string]any) (*mqlKustomizeResource, error) {
	kind, _ := obj["kind"].(string)
	apiVersion, _ := obj["apiVersion"].(string)
	name := ""
	namespace := ""
	labels := map[string]any{}
	annotations := map[string]any{}

	if metadata, ok := obj["metadata"].(map[string]any); ok {
		name, _ = metadata["name"].(string)
		namespace, _ = metadata["namespace"].(string)
		if l, ok := metadata["labels"].(map[string]any); ok {
			labels = l
		}
		if a, ok := metadata["annotations"].(map[string]any); ok {
			annotations = a
		}
	}

	// Kubernetes requires label and annotation values to be strings,
	// but the YAML parser can hand us ints/bools/etc. when the
	// manifest is non-compliant (e.g. an unquoted `replicas: 3` under
	// labels). Coerce non-strings via fmt.Sprintf so audits can see
	// the offending value rather than silently dropping it.
	labelsStr := coerceStringMap(labels)
	annotationsStr := coerceStringMap(annotations)

	manifest, err := convert.JsonToDict(obj)
	if err != nil {
		return nil, err
	}

	// idx makes the cache key unique even when two manifests in the
	// same overlay share apiVersion+kind+namespace+name — possible for
	// cluster-scoped resources without `name`, or for malformed
	// overlays. Without it CreateResource silently dedupes them.
	id := "kustomize.resource:" + kustPath + ":" + apiVersion + ":" + kind + ":" + namespace + "/" + name + ":" + strconv.Itoa(idx)

	res, err := CreateResource(runtime, "kustomize.resource", map[string]*llx.RawData{
		"__id":        llx.StringData(id),
		"apiVersion":  llx.StringData(apiVersion),
		"kind":        llx.StringData(kind),
		"name":        llx.StringData(name),
		"namespace":   llx.StringData(namespace),
		"labels":      llx.MapData(labelsStr, types.String),
		"annotations": llx.MapData(annotationsStr, types.String),
		"manifest":    llx.DictData(manifest),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlKustomizeResource), nil
}

// coerceStringMap converts every value in src to a string, preserving
// non-string entries that the YAML parser may have left as ints, bools,
// or nested values. Empty input returns an empty (non-nil) map so
// downstream MapData calls don't get a nil slot.
func coerceStringMap(src map[string]any) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		switch val := v.(type) {
		case string:
			out[k] = val
		case nil:
			out[k] = ""
		default:
			out[k] = fmt.Sprintf("%v", val)
		}
	}
	return out
}
