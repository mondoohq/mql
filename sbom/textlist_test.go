// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: package data with control characters; no target showed this.
func TestTextList_controlCharacters(t *testing.T) {
	const c = "\x1b[2J\n"
	bom := &Sbom{Packages: []*Package{{
		Type: "npm" + c, Name: "name" + c, Version: "1" + c, Architecture: "arm64" + c,
		Origin: "origin" + c, Location: "/a" + c,
		EvidenceList: []*Evidence{{Value: "/b" + c}},
	}}}
	var buf bytes.Buffer
	require.NoError(t, (&TextList{opts: renderOpts{IncludeEvidence: true}}).Render(&buf, bom))

	const e = `\x1b[2J\n`
	assert.Equal(t, "npm"+e+"/name"+e+"/1"+e+" arm64"+e+" (origin:origin"+e+") /a"+e+"\n  /b"+e+"\n", buf.String())
	assert.Equal(t, "name"+c, bom.Packages[0].Name)
}
