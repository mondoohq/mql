// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "go.mondoo.com/mql/providers-sdk/v1/plugin"

func (r *mqlElasticsearchCluster) negotiatedTlsVersion() (string, error) {
	version, err := esConnection(r.MqlRuntime).TLSVersion()
	if err != nil {
		return "", err
	}
	if version == "" {
		r.NegotiatedTlsVersion.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return version, nil
}
