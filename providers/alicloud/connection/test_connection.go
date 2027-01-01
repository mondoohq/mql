// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

// NewTestConnection returns a connection for tests that answers from the given
// service clients instead of building them. The keys are those the client getters
// use, for example "ram" or "rds/cn-shanghai". Regions limits the region fan-out,
// as the regions option does.
func NewTestConnection(regions []string, clients map[string]any) *AlicloudConnection {
	return &AlicloudConnection{
		region:       DefaultRegion,
		regionFilter: regions,
		clients:      clients,
	}
}
