// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package tomcat

import "go.mondoo.com/mql/providers/os/resources/javaprops"

// ParseProperties reads a java.util.Properties file — catalina.properties,
// logging.properties, and an application's WEB-INF/classes/logging.properties
// are all in this format — as javaprops.Parse reads it. A repeated key keeps
// its last value. Values are passed through Paths.Expand so that
// ${catalina.base} in a log handler's directory resolves to a real path.
func ParseProperties(content string, paths Paths) map[string]string {
	res := map[string]string{}
	for _, p := range javaprops.Parse(content) {
		res[p.Key] = paths.Expand(p.Value)
	}
	return res
}
