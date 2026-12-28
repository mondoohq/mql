// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package components

import (
	"testing"

	"github.com/muesli/termenv"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/cli/theme"
	"go.mondoo.com/mql/cli/theme/colors"
)

type listItem []string

func (listItem) PrintableKeys() []string       { return []string{"name", "platform-id"} }
func (l listItem) PrintableValue(i int) string { return l[i] }

// Synthetic: values with control characters; no target showed this.
func TestList_controlCharacters(t *testing.T) {
	plain := &theme.Theme{Colors: colors.Theme{Primary: termenv.NoColor{}}}
	got := List(plain, []listItem{{"web\nplatform-id:\tx", "a\x1b[2J"}})
	assert.Equal(t, "name:        web\\nplatform-id:\\tx\nplatform-id: a\\x1b[2J\n\n", got)
}
