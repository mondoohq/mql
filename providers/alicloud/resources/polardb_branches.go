// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"sync"

	polardb "github.com/alibabacloud-go/polardb-20170801/v10/client"
	tea "github.com/alibabacloud-go/tea/tea"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
)

// polardbBranchPageSize is the page size for DescribeDBClusterBranches, its
// documented maximum.
const polardbBranchPageSize int32 = 100

// polardbMaxBranchPages bounds the branch walk.
const polardbMaxBranchPages = 1000

// polardbBranchState memoizes DescribeDBClusterBranches, so the branching
// fields of a cluster share one walk.
type polardbBranchState struct {
	branchLock    sync.Mutex
	branchFetched bool
	branchInfo    *polardbBranchInfo
	branchErr     error
}

// polardbBranchInfo is what the branch walk learned about a cluster. Enabled
// and PoolDisabled are nil when PolarDB did not report them.
type polardbBranchInfo struct {
	Enabled      *bool
	PoolDisabled *bool
	Names        []string
}

// polardbBranchingSupported reports whether the engine supports branching,
// which DescribeDBClusterBranches documents for MySQL-compatible clusters only.
func polardbBranchingSupported(dbType string) bool {
	return strings.EqualFold(strings.TrimSpace(dbType), "MySQL")
}

// polardbBranchEnabled reads the branching state. Status is the documented
// switch (ON, OFF or UNKNOWN) and wins when present; UNKNOWN is nil, not off.
// Without a status the BranchEnabled flag is used.
func polardbBranchEnabled(body *polardb.DescribeDBClusterBranchesResponseBody) *bool {
	switch strings.ToUpper(strings.TrimSpace(tea.StringValue(body.Status))) {
	case "ON":
		return new(true)
	case "OFF":
		return new(false)
	case "UNKNOWN":
		return nil
	}
	return body.BranchEnabled
}

// polardbWalkBranches pages through DescribeDBClusterBranches in list mode via
// fetch. The status fields are taken from the first page.
func polardbWalkBranches(fetch func(page int32) (*polardb.DescribeDBClusterBranchesResponseBody, error)) (*polardbBranchInfo, error) {
	info := &polardbBranchInfo{Names: []string{}}
	seen := 0
	for page := int32(1); page <= polardbMaxBranchPages; page++ {
		body, err := fetch(page)
		if err != nil {
			return nil, err
		}
		if body == nil {
			break
		}
		if page == 1 {
			info.Enabled = polardbBranchEnabled(body)
			info.PoolDisabled = body.ConnectionPoolDisabled
		}
		for _, item := range body.Items {
			seen++
			if item == nil || tea.StringValue(item.BranchName) == "" {
				continue
			}
			info.Names = append(info.Names, *item.BranchName)
		}
		if sasPagesDone(seen, len(body.Items), int(polardbBranchPageSize), body.TotalCount) {
			break
		}
	}
	return info, nil
}

// fetchBranches loads the branch state once per cluster. A cluster whose
// engine does not support branching is not asked and yields nil.
func (r *mqlAlicloudPolardbCluster) fetchBranches() (*polardbBranchInfo, error) {
	r.branchLock.Lock()
	defer r.branchLock.Unlock()
	if r.branchFetched {
		return r.branchInfo, r.branchErr
	}
	r.branchFetched = true

	if !polardbBranchingSupported(r.DbType.Data) {
		return nil, nil
	}
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.PolarDBClient(r.region)
	if err != nil {
		r.branchErr = err
		return nil, err
	}
	clusterID := r.dbClusterId
	r.branchInfo, r.branchErr = polardbWalkBranches(func(page int32) (*polardb.DescribeDBClusterBranchesResponseBody, error) {
		resp, err := client.DescribeDBClusterBranches(&polardb.DescribeDBClusterBranchesRequest{
			DBClusterId: tea.String(clusterID),
			StatusOnly:  tea.Bool(false),
			PageNumber:  tea.Int32(page),
			PageSize:    tea.Int32(polardbBranchPageSize),
		})
		if err != nil {
			return nil, classifyAlicloudError(err, "polardb:DescribeDBClusterBranches")
		}
		if resp == nil {
			return nil, nil
		}
		return resp.Body, nil
	})
	return r.branchInfo, r.branchErr
}

func (r *mqlAlicloudPolardbCluster) branchingEnabled() (bool, error) {
	info, err := r.fetchBranches()
	if err != nil {
		return false, err
	}
	if info == nil || info.Enabled == nil {
		r.BranchingEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *info.Enabled, nil
}

func (r *mqlAlicloudPolardbCluster) branches() ([]any, error) {
	info, err := r.fetchBranches()
	if err != nil || info == nil {
		return []any{}, err
	}
	return stringsToAny(info.Names), nil
}

func (r *mqlAlicloudPolardbCluster) connectionPoolDisabledByBranching() (bool, error) {
	info, err := r.fetchBranches()
	if err != nil {
		return false, err
	}
	if info == nil || info.PoolDisabled == nil {
		r.ConnectionPoolDisabledByBranching.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *info.PoolDisabled, nil
}
