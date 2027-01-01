// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"

	"go.mondoo.com/mql/providers/os/resources/powershell"
)

// renderScript fills the %s placeholders of a PowerShell script with values,
// each as a single quoted string literal. The placeholders carry no quotes of
// their own: PowerShell takes the values as they are, whatever they contain.
func renderScript(script string, values ...string) string {
	quoted := make([]any, len(values))
	for i, v := range values {
		quoted[i] = powershell.SingleQuote(v)
	}
	return fmt.Sprintf(script, quoted...)
}
