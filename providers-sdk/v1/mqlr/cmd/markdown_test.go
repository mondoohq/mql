// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cmd

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/mqlr/lrcore"
)

func TestSanitizeComments(t *testing.T) {
	comments := []lrcore.CommentToken{
		{Text: ""},
		{Text: "// "},
		{Text: "// normal comment"},
		{Text: "// normal comment | delimiter"},
		{Text: `// normal comment \| pre-escaped delimiter`},
	}
	expected := []string{
		"",
		"",
		"normal comment",
		`normal comment \| delimiter`,
		`normal comment \| pre-escaped delimiter`,
	}

	actual := sanitizeComments(comments)
	assert.ElementsMatch(t, expected, actual)
}

// Synthetic: covers each way a resource is reached: a public resource with an
// alias, a private resource returned by a singular field, a private resource
// reached through a chain of singular fields, a private row type that a list
// returns and a public resource also returns as a single value, a private
// type several resources return as a single value (and one reachable only
// through it), and one nothing returns. Modeled on azure.subscription.keyVault, which returns the private
// azure.subscription.keyVaultService.
const markdownTestLR = `
option provider = "go.mondoo.com/mql/providers/test"

alias os.unix.sshd = sshd

// SSH server
sshd {
  // Server name
  name string
}

// Cloud subscription
cloud {
  // Key Vault service
  keyVault() cloud.keyVaultService
}

// Another entry point
other {
  // Creation metadata
  meta() cloud.systemData
}

// Key Vault service
private cloud.keyVaultService {
  // Vaults
  vaults() []cloud.keyVaultService.vault
  // Settings
  settings() cloud.keyVaultService.settings
}

// Key Vault settings
private cloud.keyVaultService.settings {
  // Setting name
  name string
}

// Key vault
private cloud.keyVaultService.vault {
  // Vault name
  name string
  // Service the vault belongs to
  service() cloud.keyVaultService
}

// Service that references one vault
cloud.batch {
  // Vault the service encrypts with
  keyVault() cloud.keyVaultService.vault
  // Vault the service backs up to
  backupVault() cloud.keyVaultService.vault
  // Creation metadata
  meta() cloud.systemData
}

// Creation metadata shared by several resources
private cloud.systemData {
  // Creator
  createdBy string
  // Details only reachable through the shared type
  details() cloud.systemData.details
}

// Details of the creation metadata
private cloud.systemData.details {
  // Creator type
  createdByType string
}

// Unreachable
private cloud.orphan {
  // Name
  name string
}
`

func parseMarkdownTestLR(t *testing.T) (*lrcore.LR, *lrSchemaRenderer) {
	t.Helper()
	res, err := lrcore.Parse(markdownTestLR)
	require.NoError(t, err)
	hrefs := map[string]bool{}
	for _, r := range res.Resources {
		hrefs[r.ID] = true
	}
	return res, &lrSchemaRenderer{resourceHrefMap: hrefs, names: newQueryNames(res.Resources, res.Aliases)}
}

func TestQueryNames(t *testing.T) {
	res, r := parseMarkdownTestLR(t)
	byID := map[string]*lrcore.Resource{}
	for _, x := range res.Resources {
		byID[x.ID] = x
	}

	tests := []struct {
		id      string
		names   []string
		display string
		toc     []string
	}{
		{"sshd", []string{"sshd", "os.unix.sshd"}, "sshd", []string{"sshd", "os.unix.sshd"}},
		{"cloud", []string{"cloud"}, "cloud", []string{"cloud"}},
		{"cloud.keyVaultService", []string{"cloud.keyVault"}, "cloud.keyVault", []string{"cloud.keyVault"}},
		{"cloud.keyVaultService.settings", []string{"cloud.keyVault.settings"}, "cloud.keyVault.settings", []string{"cloud.keyVault.settings"}},
		// a shared type keeps its ID, and so does what hangs off it
		{"cloud.systemData", nil, "cloud.systemData", []string{"cloud.systemData"}},
		{"cloud.systemData.details", nil, "cloud.systemData.details", []string{"cloud.systemData.details"}},
		// a row type keeps its ID even when a public resource also returns a single one
		{"cloud.keyVaultService.vault", nil, "cloud.keyVaultService.vault", []string{"cloud.keyVaultService.vault"}},
		{"cloud.orphan", nil, "cloud.orphan", []string{"cloud.orphan"}},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			assert.Equal(t, tt.names, r.names.names[tt.id])
			assert.Equal(t, tt.display, r.names.displayName(tt.id))
			assert.Equal(t, tt.toc, r.names.tocNames(byID[tt.id]))
		})
	}
}

func TestRenderTocListsQueryableNames(t *testing.T) {
	res, r := parseMarkdownTestLR(t)
	schema, err := lrcore.Schema(res)
	require.NoError(t, err)

	toc := r.renderToc("Test", "test pack", res.Resources, schema)
	assert.Contains(t, toc, "[cloud.keyVault](cloud.keyvaultservice.md)")
	assert.Contains(t, toc, "[cloud.keyVault.settings](cloud.keyvaultservice.settings.md)")
	assert.Contains(t, toc, "[os.unix.sshd](sshd.md)")
	assert.Contains(t, toc, "[sshd](sshd.md)")
	assert.Contains(t, toc, "[cloud.keyVaultService.vault](cloud.keyvaultservice.vault.md)")
	assert.Contains(t, toc, "[cloud.systemData](cloud.systemdata.md)")
	assert.NotContains(t, toc, "[cloud.keyVaultService]")
	assert.NotContains(t, toc, "[cloud.keyVaultService.settings]")
	// sorted by name, so a resource comes before the ones under it
	assert.Less(t, strings.Index(toc, "[cloud]"), strings.Index(toc, "[cloud.batch]"))
	assert.Less(t, strings.Index(toc, "[cloud.keyVault]"), strings.Index(toc, "[cloud.keyVault.settings]"))
}

func TestRenderResourcePageAccess(t *testing.T) {
	res, r := parseMarkdownTestLR(t)
	schema, err := lrcore.Schema(res)
	require.NoError(t, err)
	byID := map[string]*lrcore.Resource{}
	for _, x := range res.Resources {
		byID[x.ID] = x
	}

	page := r.renderResourcePage(byID["cloud.keyVaultService"], schema)
	assert.Contains(t, page, "title: cloud.keyVault\n")
	assert.Contains(t, page, "id: cloud.keyVaultService\n")
	assert.Contains(t, page, "sidebar_label: cloud.keyVault\n")
	assert.Contains(t, page, "# cloud.keyVault\n")
	assert.Contains(t, page, "**Private**: `cloud.keyVaultService` cannot be queried by this name.")
	assert.Contains(t, page, "**Query as**: `cloud.keyVault`\n")
	assert.Contains(t, page, "**Returned by**: `cloud.keyVaultService.vault.service`\n")

	page = r.renderResourcePage(byID["cloud.keyVaultService.vault"], schema)
	assert.Contains(t, page, "# cloud.keyVaultService.vault\n")
	assert.NotContains(t, page, "**Query as**")
	// backupVault is declared after keyVault, so this order comes from sorting
	assert.Contains(t, page, "**Returned by**: `cloud.batch.backupVault`, `cloud.batch.keyVault`, `cloud.keyVault.vaults`\n")

	page = r.renderResourcePage(byID["cloud.systemData"], schema)
	assert.Contains(t, page, "# cloud.systemData\n")
	assert.NotContains(t, page, "**Query as**")
	assert.Contains(t, page, "**Returned by**: `cloud.batch.meta`, `other.meta`\n")

	page = r.renderResourcePage(byID["sshd"], schema)
	assert.Contains(t, page, "**Also available as**: `os.unix.sshd`")
	assert.NotContains(t, page, "**Private**")

	page = r.renderResourcePage(byID["cloud"], schema)
	assert.NotContains(t, page, "**Also available as**")
	assert.NotContains(t, page, "**Private**")
}
