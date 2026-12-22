// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/elasticsearch/connection"
)

// esLicense is the subset of GET /_license that is read. The answer also names
// whom the license was issued to, which is left alone.
type esLicense struct {
	License struct {
		Type   string `json:"type"`
		Status string `json:"status"`
	} `json:"license"`
}

type mqlElasticsearchClusterInternal struct {
	licenseLock    sync.Mutex
	licenseFetched bool
	license        esLicense
	licenseErr     error

	statsLock    sync.Mutex
	statsFetched bool
	stats        esClusterStats
	statsErr     error
}

// fetchLicense reads the cluster's license once for all license fields. The
// license is empty when the cluster has none, and without structured errors
// also when the credential may not read it.
func (r *mqlElasticsearchCluster) fetchLicense() (esLicense, error) {
	r.licenseLock.Lock()
	defer r.licenseLock.Unlock()
	if r.licenseFetched {
		return r.license, r.licenseErr
	}
	var resp esLicense
	err := esConnection(r.MqlRuntime).Get("/_license", &resp)
	switch {
	case err == nil:
		r.license = resp
	case connection.IsNotFound(err):
		// The answer of a cluster without a license.
	case connection.IsPermissionError(err) && !plugin.StructuredErrors():
	default:
		r.licenseErr = refusal(err, "monitor")
	}
	r.licenseFetched = true
	return r.license, r.licenseErr
}

func (r *mqlElasticsearchCluster) licenseType() (string, error) {
	l, err := r.fetchLicense()
	if err != nil {
		return "", err
	}
	if l.License.Type == "" {
		r.LicenseType.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return l.License.Type, nil
}

func (r *mqlElasticsearchCluster) licenseStatus() (string, error) {
	l, err := r.fetchLicense()
	if err != nil {
		return "", err
	}
	if l.License.Status == "" {
		r.LicenseStatus.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return l.License.Status, nil
}
