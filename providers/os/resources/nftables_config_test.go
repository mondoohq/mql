// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseOpenRCRulesFile(t *testing.T) {
	// Measured: alpine:3.20, nftables-openrc 1.0.9-r2, /etc/conf.d/nftables
	// as installed (2026-12-07). rules_file is commented out, so the service
	// loads its built-in /etc/nftables.nft.
	installed := `# Configuration for /etc/init.d/nftables

# Location of the nftables rules file to load on the service start.
#rules_file="/etc/nftables.nft"

# Whether to save the state of stateful objects (or full ruleset, see
# $save_objects) on the service stopping.
#save_on_stop="no"
save_objects="counters limits quotas"
`
	assert.Equal(t, "", parseOpenRCRulesFile(installed))

	// Synthetic: an admin's override in each quoting style; the last one wins.
	assert.Equal(t, "/etc/fw.nft", parseOpenRCRulesFile(installed+`rules_file="/etc/fw.nft"`+"\n"))
	assert.Equal(t, "/etc/fw.nft", parseOpenRCRulesFile("rules_file='/etc/fw.nft'\n"))
	assert.Equal(t, "/etc/b.nft", parseOpenRCRulesFile("rules_file=/etc/a.nft\nrules_file=/etc/b.nft\n"))
}
