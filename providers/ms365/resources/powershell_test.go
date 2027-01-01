// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRenderScript(t *testing.T) {
	const script = "$a = %s\n$b = %s\n"

	// Synthetic: values with characters PowerShell treats specially; no target
	// showed these.
	assert.Equal(t, "$a = 'contoso.onmicrosoft.com'\n$b = ''\n", renderScript(script, "contoso.onmicrosoft.com", ""))
	assert.Equal(t, "$a = 'O''Brien'\n$b = 'a’’b'\n", renderScript(script, "O'Brien", "a’b"))
	assert.Equal(t, "$a = '$env:HOME \"x\"'\n$b = '100%s'\n", renderScript(script, `$env:HOME "x"`, "100%s"))
}

// A placeholder inside quotes would put the literal's own quotes next to
// them, which ends the string early.
func TestReportScriptPlaceholders(t *testing.T) {
	scripts := map[string]struct {
		script string
		values int
	}{
		"exchange":                        {exchangeReport, 4},
		"security and compliance":         {securityAndComplianceReport, 4},
		"hosted connection filter policy": {hostedConnectionFilterPolicyScript, 4},
		"sharepoint":                      {sharepointReport, 2},
		"sharepoint sites":                {sharepointSitesReport, 2},
		"teams":                           {teamsReport, 2},
	}
	for name, s := range scripts {
		t.Run(name, func(t *testing.T) {
			values := make([]string, s.values)
			for i := range values {
				values[i] = "it's"
			}
			rendered := renderScript(s.script, values...)
			assert.NotContains(t, rendered, "%!", "placeholders and values differ in number")
			assigned := 0
			for line := range strings.Lines(rendered) {
				if strings.HasSuffix(strings.TrimSpace(line), "= 'it''s'") {
					assigned++
				}
			}
			assert.Equal(t, s.values, assigned)
		})
	}
}
