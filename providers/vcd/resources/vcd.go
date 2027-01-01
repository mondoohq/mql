// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

func (k *mqlVcd) id() (string, error) {
	return "vcd", nil
}

// resourceID returns the cache id of a resource that was read from the API. Two
// resources with the same cache id are the same resource, and VCD lets virtual
// machines, VDCs and more share a name, so the id is the first of ids that the
// API returned. The name is only used if it returned none of them.
func resourceID(resource string, name string, ids ...string) string {
	for _, id := range ids {
		if id != "" {
			return resource + "/" + id
		}
	}
	return resource + "/" + name
}
