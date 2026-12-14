// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sort"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
)

// esSnapshotRepository is one repository from GET /_snapshot. The cluster
// returns repository settings as strings ("true", "false"), so settings are
// decoded loosely and read by key. Only the non-secret settings below are
// read; credentials live in the keystore and are never returned.
type esSnapshotRepository struct {
	Type     string         `json:"type"`
	UUID     string         `json:"uuid"`
	Settings map[string]any `json:"settings"`
}

func (r *mqlElasticsearchCluster) snapshotRepositories() ([]any, error) {
	conn := esConnection(r.MqlRuntime)
	var resp map[string]esSnapshotRepository
	if err := conn.Get("/_snapshot", &resp); err != nil {
		return refusedList(err, "monitor_snapshot")
	}

	names := make([]string, 0, len(resp))
	for name := range resp {
		names = append(names, name)
	}
	sort.Strings(names)

	list := []any{}
	for _, name := range names {
		res, err := CreateResource(r.MqlRuntime, "elasticsearch.snapshotRepository", snapshotRepositoryArgs(r.__id, name, resp[name]))
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// snapshotRepositoryArgs maps one repository to its MQL field values. A
// setting the repository does not carry is null.
func snapshotRepositoryArgs(clusterID, name string, repo esSnapshotRepository) map[string]*llx.RawData {
	str := func(key string) *llx.RawData {
		return nonEmptyString(settingString(repo.Settings, key))
	}
	boolean := func(key string) *llx.RawData {
		return llx.BoolDataPtr(settingBool(repo.Settings, key))
	}
	return map[string]*llx.RawData{
		"__id":                 llx.StringData(clusterID + "/snapshotrepository/" + name),
		"name":                 llx.StringData(name),
		"type":                 nonEmptyString(repo.Type),
		"uuid":                 nonEmptyString(repo.UUID),
		"readonly":             boolean("readonly"),
		"compress":             boolean("compress"),
		"location":             str("location"),
		"bucket":               str("bucket"),
		"container":            str("container"),
		"basePath":             str("base_path"),
		"client":               str("client"),
		"serverSideEncryption": boolean("server_side_encryption"),
		"storageClass":         str("storage_class"),
		"dataAccessTier":       str("data_access_tier"),
		"metadataAccessTier":   str("metadata_access_tier"),
	}
}

// settingString reads a string setting; any other JSON type is ignored.
func settingString(settings map[string]any, key string) string {
	s, _ := settings[key].(string)
	return s
}

// settingBool reads a boolean setting, which the cluster may send as a JSON
// boolean or as the string "true" or "false". Anything else is nil.
func settingBool(settings map[string]any, key string) *bool {
	switch v := settings[key].(type) {
	case bool:
		return &v
	case string:
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return nil
		}
		return &b
	}
	return nil
}
