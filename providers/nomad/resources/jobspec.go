// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"sort"

	"github.com/hashicorp/nomad/api"
)

// TaskGroup is what the provider reports of a task group of a job.
type TaskGroup struct {
	Name        string
	Count       int64
	NetworkMode string
	Meta        map[string]string
	Volumes     []any
	HostVolumes []string
	Tasks       []Task
}

// Task is what the provider reports of a task. The driver configuration is
// free-form and can hold credentials (a registry password, for example), so
// only the settings below are read out of it; the environment is not read.
type Task struct {
	Name          string
	Driver        string
	User          string
	Image         string
	Privileged    bool
	NetworkMode   string
	CapAdd        []string
	DriverVolumes []string
	VolumeMounts  []any
	Meta          map[string]string
}

// DecodeTaskGroup reads a task group of a job as the API returns it.
func DecodeTaskGroup(tg *api.TaskGroup) TaskGroup {
	group := TaskGroup{
		Name: deref(tg.Name),
		Meta: tg.Meta,
	}
	if tg.Count != nil {
		group.Count = int64(*tg.Count)
	}
	for _, n := range tg.Networks {
		if n != nil && n.Mode != "" {
			group.NetworkMode = n.Mode
			break
		}
	}

	names := make([]string, 0, len(tg.Volumes))
	for name := range tg.Volumes {
		names = append(names, name)
	}
	sort.Strings(names)
	group.Volumes = []any{}
	group.HostVolumes = []string{}
	for _, key := range names {
		v := tg.Volumes[key]
		if v == nil {
			continue
		}
		name := v.Name
		if name == "" {
			name = key
		}
		group.Volumes = append(group.Volumes, map[string]any{
			"name":           name,
			"type":           v.Type,
			"source":         v.Source,
			"readOnly":       v.ReadOnly,
			"accessMode":     v.AccessMode,
			"attachmentMode": v.AttachmentMode,
			"perAlloc":       v.PerAlloc,
		})
		if v.Type == "host" {
			// The name of a volume is local to the group; the host volume
			// of the client node it claims is its source.
			group.HostVolumes = append(group.HostVolumes, v.Source)
		}
	}

	for _, t := range tg.Tasks {
		if t == nil {
			continue
		}
		group.Tasks = append(group.Tasks, decodeTask(t))
	}
	return group
}

func decodeTask(t *api.Task) Task {
	task := Task{
		Name:          t.Name,
		Driver:        t.Driver,
		User:          t.User,
		Meta:          t.Meta,
		Image:         configString(t.Config, "image"),
		Privileged:    configBool(t.Config, "privileged"),
		NetworkMode:   configString(t.Config, "network_mode"),
		CapAdd:        configStrings(t.Config, "cap_add"),
		DriverVolumes: configStrings(t.Config, "volumes"),
		VolumeMounts:  []any{},
	}
	for _, m := range t.VolumeMounts {
		if m == nil {
			continue
		}
		task.VolumeMounts = append(task.VolumeMounts, map[string]any{
			"volume":          deref(m.Volume),
			"destination":     deref(m.Destination),
			"readOnly":        m.ReadOnly != nil && *m.ReadOnly,
			"propagationMode": deref(m.PropagationMode),
		})
	}
	return task
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func configString(cfg map[string]any, key string) string {
	switch v := cfg[key].(type) {
	case string:
		return v
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

// configBool reads a boolean of the driver configuration. The job API
// returns HCL booleans as JSON booleans; a job registered as JSON may carry
// the string "true".
func configBool(cfg map[string]any, key string) bool {
	switch v := cfg[key].(type) {
	case bool:
		return v
	case string:
		return v == "true" || v == "1"
	}
	return false
}

func configStrings(cfg map[string]any, key string) []string {
	res := []string{}
	switch v := cfg[key].(type) {
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				res = append(res, s)
			}
		}
	case []string:
		res = append(res, v...)
	case string:
		if v != "" {
			res = append(res, v)
		}
	}
	return res
}
