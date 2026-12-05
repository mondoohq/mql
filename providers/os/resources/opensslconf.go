// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "strings"

// opensslConfCmd is one OpenSSL configuration command a web server hands to
// SSL_CONF_cmd, such as nginx's `ssl_conf_command Groups X25519` or httpd's
// `SSLOpenSSLConfCmd Groups X25519`.
type opensslConfCmd struct {
	Name  string
	Value string
}

// opensslConfCmdMap folds commands, in the order the server applies them,
// into command name -> value. A later command replaces an earlier one of the
// same name, as OpenSSL applies them one after another. Both servers read
// the names case-insensitively, so each name keeps the spelling it was first
// written with, and Curves, OpenSSL's other name for Groups, is reported as
// Groups.
func opensslConfCmdMap(cmds []opensslConfCmd) map[string]any {
	res := make(map[string]any, len(cmds))
	spelling := make(map[string]string, len(cmds))
	for _, c := range cmds {
		folded := strings.ToLower(c.Name)
		if folded == "curves" || folded == "groups" {
			folded = "groups"
			spelling[folded] = "Groups"
		}
		name, ok := spelling[folded]
		if !ok {
			name = c.Name
			spelling[folded] = name
		}
		res[name] = c.Value
	}
	return res
}
