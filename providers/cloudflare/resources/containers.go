// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/containers"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/cloudflare/connection"
	"go.mondoo.com/mql/types"
)

// containerApplicationRecord is a Containers application, decoded from the raw
// JSON of the SDK's list entry, which is a union of the scheduled and Durable
// Object application shapes. Environment variable values and SSH authorized
// keys are deliberately not decoded: a value can hold a secret.
type containerApplicationRecord struct {
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	CreatedAt       string  `json:"created_at"`
	UpdatedAt       string  `json:"updated_at"`
	ActiveRolloutID *string `json:"active_rollout_id"`
	Instances       *int64  `json:"instances"`
	MaxInstances    *int64  `json:"max_instances"`
	Configuration   struct {
		Image                string   `json:"image"`
		Command              []string `json:"command"`
		Entrypoint           []string `json:"entrypoint"`
		EnvironmentVariables []struct {
			Name string `json:"name"`
		} `json:"environment_variables"`
		// InstanceType is a string here; older scheduled applications may
		// send an object, which leaves it nil.
		InstanceType json.RawMessage `json:"instance_type"`
		Vcpu         *float64        `json:"vcpu"`
		MemoryMib    *int64          `json:"memory_mib"`
		Disk         *struct {
			SizeMB *int64 `json:"size_mb"`
		} `json:"disk"`
		WranglerSSH *struct {
			Enabled *bool `json:"enabled"`
		} `json:"wrangler_ssh"`
	} `json:"configuration"`
	DurableObjects *struct {
		NamespaceID *string `json:"namespace_id"`
	} `json:"durable_objects"`
}

func decodeContainerApplication(raw string) (containerApplicationRecord, error) {
	var rec containerApplicationRecord
	err := json.Unmarshal([]byte(raw), &rec)
	return rec, err
}

func (r containerApplicationRecord) args(accountID string) map[string]*llx.RawData {
	cfg := r.Configuration
	envNames := make([]any, 0, len(cfg.EnvironmentVariables))
	for _, e := range cfg.EnvironmentVariables {
		envNames = append(envNames, e.Name)
	}
	instanceType := llx.NilData
	var it string
	if err := json.Unmarshal(cfg.InstanceType, &it); err == nil && it != "" {
		instanceType = llx.StringData(it)
	}
	vcpu := llx.NilData
	if cfg.Vcpu != nil {
		vcpu = llx.FloatData(*cfg.Vcpu)
	}
	disk := llx.NilData
	if cfg.Disk != nil {
		disk = llx.IntDataPtr(cfg.Disk.SizeMB)
	}
	ssh := llx.NilData
	if cfg.WranglerSSH != nil {
		ssh = llx.BoolDataPtr(cfg.WranglerSSH.Enabled)
	}
	doNamespace := llx.NilData
	if r.DurableObjects != nil {
		doNamespace = stringPtrOrNil(r.DurableObjects.NamespaceID)
	}
	return map[string]*llx.RawData{
		"__id":                     llx.StringData("cloudflare.containers.application@" + accountID + "/" + r.ID),
		"id":                       llx.StringData(r.ID),
		"name":                     llx.StringData(r.Name),
		"image":                    llx.StringData(cfg.Image),
		"command":                  llx.ArrayData(strAnySlice(cfg.Command), types.String),
		"entrypoint":               llx.ArrayData(strAnySlice(cfg.Entrypoint), types.String),
		"environmentVariableNames": llx.ArrayData(envNames, types.String),
		"instanceType":             instanceType,
		"vcpu":                     vcpu,
		"memoryMib":                llx.IntDataPtr(cfg.MemoryMib),
		"diskMb":                   disk,
		"sshEnabled":               ssh,
		"instances":                llx.IntDataPtr(r.Instances),
		"maxInstances":             llx.IntDataPtr(r.MaxInstances),
		"activeRolloutId":          stringPtrOrNil(r.ActiveRolloutID),
		"durableObjectNamespaceId": doNamespace,
		"createdAt":                cfTimeString(r.CreatedAt),
		"updatedAt":                cfTimeString(r.UpdatedAt),
	}
}

func (c *mqlCloudflareAccount) containerApplications() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.CloudflareConnection)

	result := []any{}
	seen := map[string]struct{}{}
	iter := conn.Cf.Containers.Applications.ListAutoPaging(context.TODO(), containers.ApplicationListParams{
		AccountID: cloudflare.F(c.Id.Data),
	})
	for iter.Next() {
		rec, err := decodeContainerApplication(iter.Current().JSON.RawJSON())
		if err != nil {
			return nil, err
		}
		if _, dup := seen[rec.ID]; dup {
			break
		}
		seen[rec.ID] = struct{}{}

		res, err := CreateResource(c.MqlRuntime, ResourceCloudflareContainersApplication, rec.args(c.Id.Data))
		if err != nil {
			return nil, err
		}
		result = append(result, res)
	}
	if err := iter.Err(); err != nil {
		return degradedList(err)
	}
	return result, nil
}
