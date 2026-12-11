// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"
	"strings"
)

// podSpecPaths maps a workload kind to the API groups that define it and the
// path from the manifest root to its pod spec. A kind outside its groups (a
// custom resource that reuses the name "Job", say) has no known pod spec.
var podSpecPaths = map[string]struct {
	groups []string
	path   []string
}{
	"Pod":                   {groups: []string{""}, path: []string{"spec"}},
	"ReplicationController": {groups: []string{""}, path: []string{"spec", "template", "spec"}},
	"Deployment":            {groups: []string{"apps", "extensions"}, path: []string{"spec", "template", "spec"}},
	"StatefulSet":           {groups: []string{"apps"}, path: []string{"spec", "template", "spec"}},
	"DaemonSet":             {groups: []string{"apps", "extensions"}, path: []string{"spec", "template", "spec"}},
	"ReplicaSet":            {groups: []string{"apps", "extensions"}, path: []string{"spec", "template", "spec"}},
	"Job":                   {groups: []string{"batch"}, path: []string{"spec", "template", "spec"}},
	"CronJob":               {groups: []string{"batch"}, path: []string{"spec", "jobTemplate", "spec", "template", "spec"}},
}

// podContainerLists are the pod spec lists whose entries carry an image, in
// the order their images are reported.
var podContainerLists = []string{"initContainers", "containers", "ephemeralContainers"}

// manifestImages returns every container image a rendered manifest
// references, in pod spec order (init containers, containers, ephemeral
// containers), each image listed once. Only the built-in workload kinds are
// read; any other manifest yields an empty list. Images are reported as
// written, without trimming or normalizing the reference.
func manifestImages(manifest any) []string {
	out := []string{}
	obj, ok := manifest.(map[string]any)
	if !ok {
		return out
	}
	kind, _ := obj["kind"].(string)
	spec, ok := podSpecPaths[kind]
	if !ok {
		return out
	}
	apiVersion, _ := obj["apiVersion"].(string)
	group := ""
	if g, _, found := strings.Cut(apiVersion, "/"); found {
		group = g
	}
	if !slices.Contains(spec.groups, group) {
		return out
	}

	var cur any = obj
	for _, key := range spec.path {
		m, ok := cur.(map[string]any)
		if !ok {
			return out
		}
		cur = m[key]
	}
	podSpec, ok := cur.(map[string]any)
	if !ok {
		return out
	}

	for _, list := range podContainerLists {
		containers, _ := podSpec[list].([]any)
		for _, c := range containers {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			image, _ := cm["image"].(string)
			if image == "" || slices.Contains(out, image) {
				continue
			}
			out = append(out, image)
		}
	}
	return out
}

// appendUnique appends each value not already in dst, keeping order.
func appendUnique(dst []any, values []string) []any {
	for _, v := range values {
		if !slices.Contains(dst, any(v)) {
			dst = append(dst, v)
		}
	}
	return dst
}
